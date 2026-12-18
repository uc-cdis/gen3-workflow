import asyncio
import hashlib
import hmac
import random
import urllib.parse
from datetime import datetime, timezone
from typing import Tuple

from botocore.credentials import Credentials
from fastapi import APIRouter, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials
from starlette.background import BackgroundTask
from starlette.datastructures import Headers
from starlette.responses import Response, StreamingResponse
from starlette.status import (
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
    HTTP_404_NOT_FOUND,
    HTTP_408_REQUEST_TIMEOUT,
    HTTP_429_TOO_MANY_REQUESTS,
    HTTP_500_INTERNAL_SERVER_ERROR,
)

from gen3workflow import logger
from gen3workflow.auth import Auth
from gen3workflow.aws import aws_utils
from gen3workflow.aws.bucket import get_existing_kms_key_for_bucket
from gen3workflow.aws.clients import irsa_session
from gen3workflow.config import config

# Must stay in sync with the `DPOP_PROTECTED_PATHS` key covering the S3 endpoint: the DPoP
# middleware protects the root mount below under this prefix, because a root-mounted path
# matches no prefix of its own.
S3_PATH_PREFIX = "/s3"

s3_root_router = APIRouter(include_in_schema=False)
s3_router = APIRouter(prefix=S3_PATH_PREFIX)


S3_MAX_TRIES = 3  # body-less requests (GET/HEAD/DELETE) can be retried safely
S3_RETRY_BASE_DELAY = 0.5
S3_RETRY_BACKOFF_FACTOR = 2

_DECHUNK_YIELD_SIZE = 1024 * 1024  # 1 MB
CRLF_LEN = 2

# S3 "list buckets" requires a CreationDate, but we don't track the real one
PLACEHOLDER_BUCKET_CREATION_DATE = "1970-01-01T00:00:00.000Z"


def generate_xml_error(status_code: int, er_msg: str):
    """
    Utility function that allows returning errors as XML so details can be parsed by S3 tools and
    returned to users
    """
    code_name = {
        HTTP_400_BAD_REQUEST: "BadRequest",
        HTTP_401_UNAUTHORIZED: "Unauthorized",
        HTTP_403_FORBIDDEN: "Forbidden",
    }.get(status_code, "Error")
    return {
        "status_code": status_code,
        "media_type": "application/xml",
        "content": f"""<?xml version="1.0" encoding="UTF-8"?>
        <Error>
            <Code>{code_name}</Code>
            <Message>{er_msg}</Message>
            <RequestId>12345</RequestId>
            <HostId>67890</HostId>
        </Error>""",
    }


async def _dechunk_stream(stream):
    """Yield de-chunked bytes from an AWS SigV4 streaming chunked body.
    Turn a chunked body into a non-chunked body.

    Each chunk has:
        <chunk-size-in-hex>;chunk-signature=<sig>\r\n
        <chunk-data>\r\n
    Final chunk:
        0;chunk-signature=<sig>\r\n\r\n

    Parse the streaming chunks and remove the chunk headers.

    Accumulates de-chunked data into an output buffer and yields only when it reaches
    _DECHUNK_YIELD_SIZE. This limits peak memory to _DECHUNK_YIELD_SIZE x concurrent_uploads
    while reducing h11/anyio/TLS Python-stack traversals from ~160 to ~20 for a 10 MB upload,
    vs. per-TCP-segment (64 KB) yielding.
    """
    buf = bytearray()
    output_buffer = bytearray()
    chunk_bytes_left = 0  # proceed to the next chunk when this reaches 0
    async for raw in stream:
        buf.extend(raw)
        while buf:
            if chunk_bytes_left == 0:
                header_end = buf.find(b"\r\n")
                if header_end == -1:
                    break  # header split across segments; wait for more data
                chunk_bytes_left = int(buf[:header_end].split(b";")[0], 16)
                if chunk_bytes_left == 0:
                    if output_buffer:
                        yield output_buffer
                    return
                del buf[: header_end + CRLF_LEN]

            consumable_bytes_in_buf = min(chunk_bytes_left, len(buf))
            if consumable_bytes_in_buf == 0:
                break
            chunk_complete = consumable_bytes_in_buf == chunk_bytes_left
            if chunk_complete and len(buf) < consumable_bytes_in_buf + CRLF_LEN:
                break  # trailing \r\n hasn't arrived yet; wait
            output_buffer += buf[:consumable_bytes_in_buf]
            del buf[: consumable_bytes_in_buf + (CRLF_LEN if chunk_complete else 0)]
            chunk_bytes_left -= consumable_bytes_in_buf

            if len(output_buffer) >= _DECHUNK_YIELD_SIZE:
                yield output_buffer
                output_buffer = bytearray()
                # On fast networks the httpx socket write completes without an epoll wait,
                # so the event loop never naturally yields between chunks. This forces a
                # scheduling gap so other coroutines (health probe, task creation) can run.
                await asyncio.sleep(0)

    if output_buffer:
        yield output_buffer


async def set_access_token_and_get_principal_id(
    auth: Auth,
    headers: Headers,
    method: str | None = None,
    path: str | None = None,
    dpop_validated: bool = False,
) -> Tuple[str, str]:
    """
    Extract the user's access token, which should have been provided as the access key ID, from
    the Authorization header, and return the user's ID from the decoded token.
    Also set the provided `auth` instance's `bearer_token` to the extracted access token.

    The Authorization header should be in one of the two following expected formats:
    1. Set by the python boto3 AWS client: `AWS4-HMAC-SHA256 Credential=<key ID>/<date>/
       <region>/<service>/aws4_request, SignedHeaders=<...>, Signature=<...>`
    2. Set by Funnel GenericS3 through the Minio-go client: `AWS <key ID>:<...>`

    The key ID should be an access token: a user's token, or a client's token obtained through
    a `client_credentials` flow, in which case the client itself is the principal. A key ID in
    the `<client's access token>;userId=<user ID>` format, in which a client acts on behalf of
    a user, is rejected.

    Args:
        auth (Auth): Gen3Workflow auth instance
        headers (Headers): request headers
        method (str | None): HTTP method of the request, for logging
        path (str | None): requested path, for logging
        dpop_validated (bool): whether the DPoP middleware validated a proof for this
            request. A DPoP-bound token or a task token is refused without one.

    Returns:
        tuple(str, str): principal ID (the user's ID, or the client's ID if there is no linked
            user) and the client's ID (or None if there is no linked client)
    """
    auth_header = headers.get("authorization")
    if not auth_header:
        err_msg = "No Authorization header"
        logger.error(f"{err_msg}")
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)
    if auth_header.lower().startswith("bearer"):
        err_msg = f"Bearer tokens in the authorization header are not supported by this endpoint, which expects signed S3 requests. The recommended way to use this endpoint is to use an AWS library, SDK or CLI"
        logger.error(err_msg)
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    # extract the key ID from the authorization header
    try:
        access_key_id = get_s3_access_key_id_from_auth_header(auth_header)
    except ValueError as e:
        err_msg = "Unexpected format; unable to extract access token from authorization header"
        logger.error(f"{err_msg}: {e}")
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    if ";userId=" in access_key_id:
        err_msg = (
            f"'{method} {path}' from Funnel worker: rejected - this path is deprecated"
        )
        logger.error(err_msg)
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    # set the token so we can perform authn/authz checks on it
    auth.bearer_token = HTTPAuthorizationCredentials(
        scheme="bearer", credentials=access_key_id
    )

    # ensure token validity
    token_claims = await auth.get_token_claims()

    # a bound token names the key its holder must prove possession of, so accepting one here
    # without a validated proof would make it usable as an ordinary bearer credential (which
    # we do not want - b/c if it's DPoP-Bound, it MUST be used with a proof).
    #
    # The DPoP middleware identifies an S3 request by its
    # Authorization header, so it is checked again here: this endpoint accepts header formats
    # the middleware may not recognize, and it is the one place that knows the token was used.
    cnf = token_claims.get("cnf")
    if (
        config["DPOP_REQUIRED"]
        and not dpop_validated
        and isinstance(cnf, dict)
        and cnf.get("jkt")
    ):
        err_msg = (
            "This access token is DPoP-bound and can only be used with a DPoP proof"
        )
        logger.error(err_msg)
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    # a task token is long-lived, so it is only accepted with a proof of possession
    context = token_claims.get("context")
    if (
        config["DPOP_REQUIRED"]
        and not dpop_validated
        and isinstance(context, dict)
        and "task_token_type" in context
    ):
        err_msg = "Task tokens can only be used DPoP-bound, with a DPoP proof"
        logger.error(err_msg)
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    # tokens obtained through a `client_credentials` flow are not linked to a user and have
    # no `sub`: the client itself is the principal, identified by `azp` (client ID)
    principal_id = token_claims.get("sub") or token_claims.get("azp")
    client_id = token_claims.get("azp")
    if not principal_id:
        err_msg = "No user or client ID in token"
        logger.error(f"{err_msg}. Debug: {token_claims=}")
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    return principal_id, client_id


def get_s3_access_key_id_from_auth_header(auth_header: str) -> str:
    """
    Extract the access key ID from the Authorization header of a signed S3 request.

    The DPoP middleware relies on this too: the access token it validates the proof against
    must be the exact same one this endpoint authorizes.

    Args:
        auth_header (str): value of the Authorization header. See
            `set_access_token_and_get_principal_id` for the 2 expected formats.

    Returns:
        str: the access key ID

    Raises:
        ValueError: if the header is in neither of the 2 expected formats
    """
    try:
        if "Credential=" in auth_header:  # format 1
            return auth_header.split("Credential=")[1].split("/")[0]
        return auth_header.split("AWS ")[1].split(":")[0]  # format 2
    except Exception as e:
        raise ValueError(f"Unable to extract the access key ID: {e}")


async def authorize_s3_request(request: Request, path: str) -> str:
    """
    Authenticate an incoming S3 request and check the caller may make it.

    The user must have access to their own files, and anything but a "list buckets" request must target the user's own bucket.
    Note: sharing task inputs/output is not supported. Currently, users can only access their own
    S3 bucket. Sharing could be supported in the future by hitting the "GET task" endpoint to get
    the list of files for a specific task.

    Args:
        request (Request): the incoming S3 request
        path (str): the requested path, in the `<bucket>[/<key>]` format
        headers (Headers): request headers

    Returns:
        str: the name of the user's bucket

    Raises:
        HTTPException: 401 if the caller cannot be authenticated, 403 if they are not allowed to
            make this request
    """
    auth = Auth(api_request=request)
    dpop_validated = getattr(request.state, "dpop_validated", False)
    principal_id, client_id = await set_access_token_and_get_principal_id(
        auth,
        request.headers,
        method=request.method,
        path=path,
        dpop_validated=dpop_validated,
    )

    # The DPoP middleware enforces this too, but it identifies a root-mounted S3 request by its
    # Authorization header, so this endpoint checks again for header formats it may not recognize.
    if (
        config["DPOP_REQUIRED"]
        and not dpop_validated
        and not s3_request_accepts_bearer_token(request.method, request.url.path)
    ):
        err_msg = f"'{request.method} {path}' can only be made with a DPoP-bound access token, presented with a DPoP proof"
        logger.error(err_msg)
        raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)

    auth_verb = {"GET": "read", "HEAD": "read", "DELETE": "delete"}.get(
        request.method, "create"
    )
    await auth.authorize(
        auth_verb, [f"/services/workflow/gen3-workflow/storage/{principal_id}"]
    )

    logger.info(
        f"Incoming S3 request from user '{principal_id}'{f', client \'{client_id}\'' if client_id else ''}: '{request.method} {request.url}'"
    )
    user_bucket = aws_utils.get_safe_name_from_hostname(principal_id)

    if not is_list_buckets_request(request.method, path):
        request_bucket = path.split("?")[0].split("/")[0]
        if request_bucket != user_bucket:
            err_msg = f"'{path}' (bucket '{request_bucket}') not allowed. You can make calls to your personal bucket, '{user_bucket}'"
            logger.error(err_msg)
            raise HTTPException(HTTP_403_FORBIDDEN, err_msg)

    if "x-amz-copy-source" in request.headers:
        copy_source_bucket = (
            request.headers["x-amz-copy-source"].strip("/").split("/")[0]
        )
        if copy_source_bucket != user_bucket:
            err_msg = f"Copy source '{copy_source_bucket}' not allowed. You can copy from your personal bucket, '{user_bucket}'"
            logger.error(err_msg)
            raise HTTPException(HTTP_403_FORBIDDEN, err_msg)

    return user_bucket


def is_list_buckets_request(method: str, path: str) -> bool:
    """
    Check whether an S3 request is a "list buckets" request.

    Args:
        method (str): the HTTP method of the request
        path (str): the requested path

    Returns:
        bool: True for a "list buckets" request
    """
    return method == "GET" and path in ("", "s3")


def s3_request_accepts_bearer_token(method: str, request_path: str) -> bool:
    """
    Check whether an S3 request may be made without a DPoP proof, when `DPOP_REQUIRED` is set.

    Only requests that expose keys and metadata qualify: `HEAD` on any path, and `GET` on a
    path with no object key (list buckets, list objects, including under a key prefix with the
    `prefix` query parameter, and other bucket-level reads). Anything that reads or writes
    object content, such as `GET` on a key, an upload or `POST ?select`, requires a proof.

    Everything after the first `/` following the bucket name is the object key.

    Args:
        method (str): the HTTP method of the request
        request_path (str): the path of the incoming request, as this service sees it, on
            either the `S3_PATH_PREFIX` mount or the root mount

    Returns:
        bool: True if the request may be made with an access token that is not DPoP-bound
    """
    if method == "HEAD":
        return True
    if method != "GET":
        return False

    # `/s3/<bucket>` and the root-mounted `/<bucket>` name the same bucket, and `/s3` alone is
    # a "list buckets" request
    bucket_and_key = request_path
    if request_path == S3_PATH_PREFIX or request_path.startswith(f"{S3_PATH_PREFIX}/"):
        bucket_and_key = request_path[len(S3_PATH_PREFIX) :]
    return not bucket_and_key[1:].partition("/")[2]


def list_buckets_response(user_bucket: str) -> Response:
    """
    Answer a "list buckets" request with the user's bucket only, since it is the only one they
    can access.

    Note: the `CreationDate` in the response is a placeholder (the Unix epoch), not the bucket's
    real creation date, which we don't track.

    Args:
        user_bucket (str): the name of the user's bucket

    Returns:
        Response: the S3 "list buckets" response
    """
    xml_data = f"""<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://amazonaws.com">
    <Buckets>
        <Bucket>
            <Name>{user_bucket}</Name>
            <CreationDate>{PLACEHOLDER_BUCKET_CREATION_DATE}</CreationDate>

        </Bucket>
    </Buckets>
</ListAllMyBucketsResult>"""
    return Response(content=xml_data, media_type="application/xml")


def get_signature_key(key: str, date: str, region_name: str, service_name: str) -> str:
    """
    Create a signing key using the AWS Signature Version 4 algorithm.
    """
    key_date = hmac.new(
        f"AWS4{key}".encode("utf-8"), date.encode("utf-8"), hashlib.sha256
    ).digest()
    key_region = hmac.new(
        key_date, region_name.encode("utf-8"), hashlib.sha256
    ).digest()
    key_service = hmac.new(
        key_region, service_name.encode("utf-8"), hashlib.sha256
    ).digest()
    key_signing = hmac.new(key_service, b"aws4_request", hashlib.sha256).digest()
    return key_signing


@s3_root_router.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "HEAD"],
)
@s3_router.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "HEAD"],
)
async def s3_endpoint(path: str, request: Request):
    """
    Receive incoming signed S3 requests, re-sign them (AWS Signature Version 4 algorithm) with the
    appropriate credentials to access the current user's AWS S3 bucket, and forward them to
    AWS S3. The recommended way to use this endpoint is to use an AWS library, SDK or CLI.

    The S3 endpoint is exposed at `/s3` as well as at the root `/` to support S3 clients that do
    not support S3 endpoints with a path, such as the Minio-go S3 client.
    """

    try:
        user_bucket = await authorize_s3_request(request, path)
    except HTTPException as e:
        return Response(**generate_xml_error(e.status_code, e.detail))

    if is_list_buckets_request(request.method, path):
        return list_buckets_response(user_bucket)

    in_headers = request.headers

    # if a custom S3 endpoint is configured, assume it is non-AWS and uses path-style addressing
    # (as opposed to virtual-hosted style addressing)
    path_style = bool(config["S3_UPSTREAM_ENDPOINT"])

    # extract the request path (used in the canonical request) and the API endpoint (used to make
    # the request to AWS).
    # Examples of use cases we need to handle:
    # - path = my-bucket//
    #   request_path = //
    #   api_endpoint = /
    # - path = my-bucket
    #   request_path = /
    #   api_endpoint =
    # - path = my-bucket/pre/fix/
    #   request_path = /pre/fix/
    #   api_endpoint = pre/fix/
    # - path = my-bucket/pre/fix/file.txt
    #   request_path = /pre/fix/file.txt
    #   api_endpoint = pre/fix/file.txt
    # - path = my-bucket/pre/fix/file with space.txt
    #   request_path = /pre/fix/file%20with%20space.txt
    #   api_endpoint = pre/fix/file%20with%20space.txt
    if path_style:
        request_path = "/" + path.lstrip("/")
    else:
        # `authorize_s3_request` checked that the path starts with the user's bucket
        request_path = path[len(user_bucket) :] or "/"
    # Fix special characters in path
    request_path = urllib.parse.quote(request_path, safe="/")
    api_endpoint = "/".join(request_path.split("/")[1:])

    region = config["USER_BUCKETS_REGION"]
    service = "s3"

    if path_style:
        host = config["S3_UPSTREAM_ENDPOINT"].split("://")[1]  # remove the protocol
    else:
        host = f"{user_bucket}.s3.{region}.amazonaws.com"

    timestamp = in_headers.get("x-amz-date")
    if not timestamp and in_headers.get("date"):
        # assume RFC 1123 format, convert to ISO 8601 basic YYYYMMDD'T'HHMMSS'Z' format
        dt = datetime.strptime(in_headers["date"], "%a, %d %b %Y %H:%M:%S %Z")
        timestamp = dt.strftime("%Y%m%dT%H%M%SZ")
    if not timestamp:
        # no `x-amz-date` or `date` header, just generate it ourselves
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    date = timestamp[:8]  # the date portion (YYYYMMDD) of the timestamp

    # Generate the request headers
    out_headers = {
        "host": host,
    }

    # - Copy all relevant headers from the incoming request
    #   https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html:
    #   "For the purpose of calculating an authorization signature, only the host and any x-amz-*
    #   headers are required; [...] Do not include hop-by-hop headers that are frequently altered
    #   during transit across a complex system."
    for h in in_headers:
        if h.lower().startswith("x-amz-") or h.lower() in {
            "range",
            "content-type",
            "content-md5",
            "content-length",
            "if-match",
            "if-none-match",
            "if-modified-since",
            "if-unmodified-since",
        }:
            out_headers[h] = in_headers[h]

    # - The Minio-go S3 client sets the `x-amz-server-side-encryption-context` header to
    #   `{"Context":{"Context":{"Context":{}}}}`, triggering this error: "The header
    #   'x-amz-server-side-encryption-context' shall be Base64-encoded UTF-8 string holding JSON
    #   which represents a string-string map". Band-aid fix: drop it
    #   See https://github.com/minio/minio-go/issues/2235
    # TODO: fixed in https://github.com/calypr/funnel/pull/1428 - to be tested
    out_headers.pop("x-amz-server-side-encryption-context", None)

    # - Add the `x-amz-date` header if it wasn't there
    out_headers["x-amz-date"] = timestamp

    # - Chunked payload support:
    #   - The AWS CLI uploads files with the STREAMING-UNSIGNED-PAYLOAD-TRAILER method.
    #     The body includes chunks and checksums. It can be forwarded to AWS without changes as long
    #     as the necessary headers are forwarded as well. The body is streamed directly.
    #   - The Minio-go S3 client uploads files with the STREAMING-AWS4-HMAC-SHA256-PAYLOAD method.
    #     Funnel uses this client.
    #     We overwrite the original `x-amz-content-sha256` header value with the body hash and we
    #     strip the body of the chunk signatures => protocol translation from a chunk-signed
    #     streaming request (SigV4 streaming HTTP PUT) into a single-payload request (Normal SigV4
    #     HTTP PUT). We could also implement chunked signing but it's not straightforward and
    #     likely unnecessary.
    #   - aws-sdk-java used by Nextflow may use the STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER
    #     method, which is treated similarly to the above.
    #   Note: Chunked uploads != multipart uploads.
    is_chunked_streaming = in_headers.get("x-amz-content-sha256") in [
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
    ]
    if is_chunked_streaming:
        # UNSIGNED-PAYLOAD skips the hash requirement, enabling streaming without
        # buffering.
        out_headers["x-amz-content-sha256"] = "UNSIGNED-PAYLOAD"
        decoded_len = out_headers.pop("x-amz-decoded-content-length", None)
        if decoded_len:
            out_headers["content-length"] = decoded_len

        # the outgoing body is no longer chunked, so there's no trailer/checksum in it anymore
        out_headers.pop("x-amz-trailer", None)
        out_headers.pop("x-amz-sdk-checksum-algorithm", None)
        request_content = _dechunk_stream(request.stream())
    else:
        # Non-chunked: the client already computed x-amz-content-sha256 and content-length,
        # so we can stream the body directly without buffering it in memory.
        request_content = request.stream()

    # get AWS credentials from the configuration or the current assumed role session
    if config["S3_ENDPOINTS_AWS_ACCESS_KEY_ID"]:
        credentials = Credentials(
            access_key=config["S3_ENDPOINTS_AWS_ACCESS_KEY_ID"],
            secret_key=config["S3_ENDPOINTS_AWS_SECRET_ACCESS_KEY"],
        )
    else:  # assume the service is running in k8s: get credentials from the assumed role
        credentials = irsa_session.get_credentials()
        assert credentials, "No AWS credentials found"
        out_headers["x-amz-security-token"] = credentials.token

    # If this is a PUT or POST request, specify the KMS key to use for encryption.
    # For multipart uploads, the initial CreateMultipartUpload request includes the KMS
    # configuration, and the following UploadPart and CompleteMultipartUpload requests do not.
    # We know this is an UploadPart or CompleteMultipartUpload request if it includes the
    # uploadId query parameter.
    # Other types of PUT/POST requests that are not object uploads (e.g. legal hold configuration)
    # also do not include the KMS configuration.
    query_params = dict(request.query_params)
    if (
        config["KMS_ENCRYPTION_ENABLED"]
        and request.method in ["PUT", "POST"]
        and all(e not in query_params for e in ["uploadId", "legal-hold"])
    ):
        _, kms_key_arn = get_existing_kms_key_for_bucket(user_bucket)
        if not kms_key_arn:
            err_msg = "Bucket misconfigured. Hit the `GET /storage/setup` endpoint and try again."
            logger.error(
                f"No existing KMS key found for bucket '{user_bucket}'. {err_msg}"
            )
            return Response(**generate_xml_error(HTTP_400_BAD_REQUEST, err_msg))
        out_headers["x-amz-server-side-encryption"] = "aws:kms"
        out_headers["x-amz-server-side-encryption-aws-kms-key-id"] = kms_key_arn

    # construct the canonical request. All header keys must be lowercase
    logger.debug(f"Dropped headers: {[h for h in in_headers if h not in out_headers]}")
    sorted_headers = sorted(list(out_headers.keys()), key=str.casefold)
    canonical_headers = "".join(
        f"{key.lower()}:{out_headers[key]}\n" for key in sorted_headers
    )
    signed_headers = ";".join([k.lower() for k in sorted_headers])
    # the query params in the canonical request have to be URI-encoded the same way as the path
    canonical_query_params = "&".join(
        sorted(
            f"{urllib.parse.quote(key, safe='')}={urllib.parse.quote(value, safe='')}"
            for key, value in query_params.items()
        )
    )
    canonical_request = (
        f"{request.method}\n"
        f"{request_path}\n"
        f"{canonical_query_params}\n"
        f"{canonical_headers}"
        f"\n"
        f"{signed_headers}\n"
        f"{out_headers.get('x-amz-content-sha256', '')}"
    )

    # construct the string to sign based on the canonical request
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n"
        f"{timestamp}\n"
        f"{date}/{region}/{service}/aws4_request\n"  # credential scope
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"  # canonical request hash
    )

    # generate the signing key, and generate the signature by signing the string to sign with the
    # signing key
    signing_key = get_signature_key(credentials.secret_key, date, region, service)
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    # construct the Authorization header from the credentials and the signature
    out_headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={credentials.access_key}/{date}/{region}/{service}/aws4_request, SignedHeaders={signed_headers}, Signature={signature}"
    )
    if path_style:
        s3_api_url = f"{config['S3_UPSTREAM_ENDPOINT'].rstrip('/')}/{api_endpoint}"
    else:
        s3_api_url = f"https://{user_bucket}.s3.{region}.amazonaws.com/{api_endpoint}"
    if canonical_query_params:
        # not using httpx's `params`, which would encode the query params differently
        s3_api_url += f"?{canonical_query_params}"

    # forward the call to the S3 server with the new Authorization header.
    # body-less requests (GET/HEAD/DELETE) can be retried;
    # whereas, other requests consume the stream and cannot be retried
    has_body = request.method in {"PUT", "POST", "PATCH"}
    max_tries = 1 if has_body else S3_MAX_TRIES
    for attempt in range(1, max_tries + 1):
        should_retry = False
        resp_contents = None
        logger.debug(f"Outgoing S3 request: '{request.method} {s3_api_url}'")
        exception = None
        try:
            response = await request.app.async_client.send(
                request.app.async_client.build_request(
                    method=request.method,
                    url=s3_api_url,
                    headers=out_headers,
                    content=request_content,
                ),
                stream=True,
            )

            if response.status_code >= 300:
                # no need to log details (unless in debug mode) or retry in the case of a 404
                # error: 404s are are expected when running workflows (e.g. for Nextflow workflows,
                # stderr output files may not be present when there were no errors)
                if response.status_code != HTTP_404_NOT_FOUND:
                    should_retry = True
                    resp_contents = await response.aread()
                    logger.error(
                        f"Error from S3: {response.status_code} {resp_contents}"
                    )
                    # in the case of a client-side (4xx) error (except `408 Request  Timeout` and
                    # `429 Too Many Requests`), print debug logs and do not retry
                    if (
                        response.status_code >= HTTP_400_BAD_REQUEST
                        and response.status_code < HTTP_500_INTERNAL_SERVER_ERROR
                        and response.status_code
                        not in [HTTP_408_REQUEST_TIMEOUT, HTTP_429_TOO_MANY_REQUESTS]
                    ):
                        should_retry = False
                        # if the problem is a missing permission, no need for additional logs
                        if b"is not authorized to perform" not in resp_contents:
                            logger.debug(f"Incoming headers:\n{in_headers}")
                            logger.debug(f"Outgoing headers:\n{out_headers}")
                            logger.debug(f"Canonical request:\n{canonical_request}")
                            logger.debug(f"String to sign:\n{string_to_sign}")
                            logger.debug(
                                f"Incoming query params:\n{request.query_params}"
                            )
                            logger.debug(f"Outgoing query params:\n{query_params}")
                            if has_body:
                                logger.debug(f"Outgoing body:\n{request_content}")
                else:
                    logger.debug(f"Error from S3: {response.status_code}")
        except Exception as e:
            logger.error(f"Exception while attempting to make a call to S3: {e}")
            should_retry = True
            exception = e

        # exit if the call succeeded or should not be retried, or we reached the max number of
        # retries
        if not should_retry:
            break
        if attempt == max_tries:
            logger.error(
                f"Outgoing S3 request failed (attempt {attempt}/{max_tries}). Giving up"
            )
            if exception:
                raise exception
            break

        # retry with exponential backoff
        delay = S3_RETRY_BASE_DELAY * (S3_RETRY_BACKOFF_FACTOR**attempt)
        delay += delay * 0.1 * random.uniform(-1, 1)  # add jitter
        logger.warning(
            f"Outgoing S3 request failed (attempt {attempt}/{max_tries}). Retrying in {delay:.2f} seconds"
        )
        await asyncio.sleep(delay)

    # Return the response from AWS S3.
    # Return all the headers from the AWS response, except:
    # - hop-by-hop headers (apply only to a single transport connection and should be stripped by
    #   proxies).
    # - `x-amz-bucket-region` which for some reason causes this error for tasks ran through
    #   Nextflow: `The AWS Access Key Id you provided does not exist in our records`.
    # - `x-amz-decoded-content-length`: request-direction header; should not appear on responses.
    filtered_headers = {
        h: v
        for h, v in response.headers.items()
        if h.lower()
        not in {
            "x-amz-bucket-region",
            "x-amz-decoded-content-length",
            # hop-by-hop headers:
            "connection",
            "keep-alive",
            "transfer-encoding",
            "te",
            "trailer",
            "upgrade",
            "proxy-authenticate",
            "proxy-authorization",
        }
    }

    # mask the details of 403 errors from the end user: authentication is done internally by this
    # function, so 403 errors are internal service errors.
    if response.status_code == HTTP_403_FORBIDDEN:
        await response.aclose()  # discard the body we're not returning
        return Response(
            **generate_xml_error(403, "Forbidden"), headers=filtered_headers
        )

    if response.headers.get("content-encoding", "").lower() == "gzip":
        # the backend compressed this response (e.g. Minio does this for small, compressible
        # bodies like XML listings), httpx decodes it for us
        filtered_headers = {
            h: v
            for h, v in filtered_headers.items()
            # Filter out more headers:
            # - `content-length`: when it is provided, Starlette's Response does not recompute it
            #   from the actual content bytes. Example case: if the S3 server is Minio, the
            #   `content-length` header for a HEAD request can describe what a GET on that object
            #   _would_ return. Recomputing it is safer.
            # - `content-encoding`: forwarding response headers that describe the original bytes
            #   returned by the S3 server can cause a mismatch, because our httpx client may not
            #   return those original bytes. Example case: here, httpx transparently decompresses
            #   gzip content. `response.content` contains the decoded bytes, while the
            #   `content-encoding` header still says gzip.
            if h.lower() not in {"content-length", "content-encoding"}
        }
        if not resp_contents:
            resp_contents = await response.aread()
            await response.aclose()
        return Response(
            content=resp_contents,
            status_code=response.status_code,
            headers=filtered_headers,
        )
    # the response is not compressed: stream the raw response bytes (skip the automatic httpx
    # post-handling).
    return StreamingResponse(
        response.aiter_raw(),
        status_code=response.status_code,
        headers=filtered_headers,
        background=BackgroundTask(response.aclose),
    )

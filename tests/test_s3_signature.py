"""
Check that the S3 requests the `/s3` endpoint forwards are signed the way AWS S3 expects.

The S3 mock used here plays the part of AWS: it rebuilds the canonical request from the request
it receives, the way S3 does, and checks the signature with botocore, an implementation of
the AWS Signature Version 4 algorithm independent from the service's. This catches object keys
and query parameters that are signed differently from how they are sent, which AWS rejects with
`SignatureDoesNotMatch`.
"""

import urllib.parse

import boto3
import httpx
import pytest
import uvicorn
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.utils import percent_encode

from gen3workflow.app import get_app
from gen3workflow.config import config
from tests.conftest import (
    TEST_USER_ID,
    TEST_USER_TOKEN,
    UvicornServer,
    mock_arborist_request_function,
)

BUCKET = f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}"
REGION = config["USER_BUCKETS_REGION"]
VIRTUAL_HOSTED_STYLE_HOST = f"{BUCKET}.s3.{REGION}.amazonaws.com"
PATH_STYLE_ENDPOINT = "http://minio:9000"
# not the port used by the `client` fixture, which may be running at the same time
APP_PORT = 8081
UPLOAD_ID = "test-upload-id"

# object keys that need escaping in a URI, plus a few that don't, as a control
KEYS = [
    "folder/no-space.txt",
    "ga4gh-tes/40/14b001e16008c142aa3957ff4dfc74/name with space.txt",
    "folder with space/sub folder/file.txt",
    "folder/name+with+plus.txt",
    "folder/100%.txt",
    "folder/café.txt",
    "folder/(parens) !*'.txt",
    "folder/semi;colon,comma=equals&amp@at$dollar.txt",
    "folder/~tilde-dash_underscore.dot.txt",
    f"folder/key-containing-the-bucket-name-{BUCKET}.txt",
]


def s3_view_of_request(request: httpx.Request) -> tuple[str, list[tuple[str, str]]]:
    """
    Decode the path and query parameters of a request the way S3 does: the path is
    percent-decoded (`+` stays a literal `+`), and the query string is form-decoded.

    Returns:
        tuple: the decoded path, and the list of decoded (name, value) query parameters
    """
    raw_path, _, raw_query = request.url.raw_path.decode().partition("?")
    path = urllib.parse.unquote(raw_path)
    params = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
    return path, params


def assert_signature_matches(request: httpx.Request) -> None:
    """
    Recompute the signature of a request the way S3 does, and check it matches the one in the
    `Authorization` header. S3 rebuilds the canonical URI and query string from the decoded
    request, URI-encoding every byte except the unreserved characters (and `/` in the path), so
    a request signed with any other encoding fails.
    """
    authorization = request.headers["authorization"]
    signed_headers = authorization.split("SignedHeaders=")[1].split(",")[0].split(";")
    assert "host" in signed_headers

    path, params = s3_view_of_request(request)
    canonical_url = f"{request.url.scheme}://{request.url.netloc.decode()}{percent_encode(path, safe='/~')}"
    if params:
        canonical_url += "?" + "&".join(
            f"{percent_encode(k)}={percent_encode(v)}" for k, v in params
        )
    aws_request = AWSRequest(
        method=request.method,
        url=canonical_url,
        headers={k: v for k, v in request.headers.items() if k in signed_headers},
    )
    # botocore reads the timestamp from the request context instead of the `x-amz-date` header
    aws_request.context["timestamp"] = request.headers["x-amz-date"]
    signer = S3SigV4Auth(
        Credentials(
            access_key=config["S3_ENDPOINTS_AWS_ACCESS_KEY_ID"],
            secret_key=config["S3_ENDPOINTS_AWS_SECRET_ACCESS_KEY"],
        ),
        "s3",
        REGION,
    )
    canonical_request = signer.canonical_request(aws_request)
    expected = signer.signature(
        signer.string_to_sign(aws_request, canonical_request), aws_request
    )
    actual = authorization.split("Signature=")[1].strip()
    assert actual == expected, (
        f"SignatureDoesNotMatch for '{request.method} {request.url}'.\n"
        f"Canonical request computed by S3:\n{canonical_request}"
    )


def streamed_response(body: bytes = b"", headers: dict | None = None) -> httpx.Response:
    """
    The app streams S3 responses back to the client, so the mocked responses must be streams
    """
    return httpx.Response(
        200,
        stream=httpx.ByteStream(body),
        headers={**(headers or {}), "content-length": str(len(body))},
    )


def mock_s3_response(request: httpx.Request) -> httpx.Response:
    """
    Minimal S3 responses, enough for boto3 to parse them
    """
    params = dict(s3_view_of_request(request)[1])
    xmlns = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
    if request.method == "POST" and "uploads" in params:
        return streamed_response(
            f'<?xml version="1.0" encoding="UTF-8"?><InitiateMultipartUploadResult {xmlns}><Bucket>{BUCKET}</Bucket><Key>key</Key><UploadId>{UPLOAD_ID}</UploadId></InitiateMultipartUploadResult>'.encode()
        )
    if request.method == "PUT" and "uploadId" in params:
        return streamed_response(headers={"etag": '"part-etag"'})
    if request.method == "POST" and "uploadId" in params:
        return streamed_response(
            f'<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUploadResult {xmlns}><Bucket>{BUCKET}</Bucket><Key>key</Key><ETag>"etag"</ETag></CompleteMultipartUploadResult>'.encode()
        )
    if request.method == "GET" and "list-type" in params:
        return streamed_response(
            f'<?xml version="1.0" encoding="UTF-8"?><ListBucketResult {xmlns}><Name>{BUCKET}</Name><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>'.encode()
        )
    if request.method == "GET":
        return streamed_response(b"object contents")
    return streamed_response()


@pytest.fixture(scope="module")
def s3_requests():
    """
    The requests received by the S3 mock during the current test, after their signature was
    checked
    """
    return []


@pytest.fixture(scope="module")
def app_url(s3_requests):
    """
    Run the app with a mocked Arborist (that authorizes everything) and an S3 mock that checks
    signatures, so that the tests can point a real boto3 client at it.
    """

    def handle_request(request: httpx.Request):
        url = str(request.url)
        if url.startswith(config["ARBORIST_URL"]):
            path = url[len(config["ARBORIST_URL"]) :].split("?")[0].rstrip("/")
            return mock_arborist_request_function(
                method=request.method,
                path=path,
                body=request.content.decode(),
                authorized=True,
            )
        if url.startswith(f"https://{VIRTUAL_HOSTED_STYLE_HOST}/") or url.startswith(
            f"{PATH_STYLE_ENDPOINT}/"
        ):
            assert_signature_matches(request)
            s3_requests.append(request)
            return mock_s3_response(request)
        raise AssertionError(f"Unexpected request: '{request.method} {url}'")

    app = get_app(
        httpx_client=httpx.AsyncClient(transport=httpx.MockTransport(handle_request))
    )
    app.arborist_client.client_cls = lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(handle_request)
    )
    server = UvicornServer(
        config=uvicorn.Config(app, host="0.0.0.0", port=APP_PORT, log_level="warning")
    )
    with server.run_in_thread():
        yield f"http://0.0.0.0:{APP_PORT}"


@pytest.fixture(params=["virtual hosted style", "path style"])
def addressing_style(request, s3_requests):
    """
    Run tests with no configured S3_UPSTREAM_ENDPOINT (AWS S3, virtual-hosted style addressing)
    and with a configured S3_UPSTREAM_ENDPOINT (path-style addressing).
    """
    s3_requests.clear()
    prev_val = config["S3_UPSTREAM_ENDPOINT"]
    if request.param == "path style":
        config["S3_UPSTREAM_ENDPOINT"] = PATH_STYLE_ENDPOINT
    yield request.param
    config["S3_UPSTREAM_ENDPOINT"] = prev_val


@pytest.fixture
def s3_client(app_url, addressing_style, access_token_patcher, monkeypatch):
    """
    A real boto3 S3 client pointed at the app's `/s3` endpoint, authenticated with the test
    user's token as the access key ID. Retries are disabled so that a signature mismatch fails
    the test right away.
    """
    # keep KMS encryption enabled, so the KMS headers added to uploads are part of the signature
    monkeypatch.setattr(
        "gen3workflow.routes.s3.get_existing_kms_key_for_bucket",
        lambda _: ("test_kms_key_alias", "test_kms_key_arn"),
    )
    return boto3.session.Session().client(
        service_name="s3",
        aws_access_key_id=TEST_USER_TOKEN,
        aws_secret_access_key="N/A",
        region_name=REGION,
        endpoint_url=f"{app_url}/s3",
        config=Config(retries={"max_attempts": 0}),
    )


def object_key_received_by_s3(request: httpx.Request, addressing_style: str) -> str:
    """
    Get the object key that S3 would see in a request forwarded by the app. The path is decoded
    the way S3 decodes it; with path-style addressing, the leading `/<bucket>/` is removed, and
    with virtual-hosted style addressing, only the leading `/` is removed.

    Args:
        request (httpx.Request): a request received by the S3 mock
        addressing_style (str): "virtual hosted style" or "path style"

    Returns:
        str: the decoded object key
    """
    path = s3_view_of_request(request)[0]
    if addressing_style == "path style":
        assert path.startswith(f"/{BUCKET}/")
        return path[len(f"/{BUCKET}/") :]
    return path[1:]


@pytest.mark.parametrize("key", KEYS)
def test_object_requests_signature(s3_client, s3_requests, addressing_style, key):
    """
    Object keys that need URI-escaping, such as keys containing spaces, should be signed the
    way AWS S3 expects, and should reach S3 unchanged.
    """
    s3_client.put_object(Bucket=BUCKET, Key=key, Body=b"Hello with space\n")
    assert s3_client.get_object(Bucket=BUCKET, Key=key)["Body"].read() == (
        b"object contents"
    )
    s3_client.head_object(Bucket=BUCKET, Key=key)
    s3_client.delete_object(Bucket=BUCKET, Key=key)

    assert [r.method for r in s3_requests] == ["PUT", "GET", "HEAD", "DELETE"]
    for request in s3_requests:
        assert object_key_received_by_s3(request, addressing_style) == key
    assert s3_requests[0].content == b"Hello with space\n"


@pytest.mark.parametrize("key", KEYS)
def test_multipart_upload_signature(s3_client, s3_requests, addressing_style, key):
    """
    The query parameters of a multipart upload (`uploads`, `uploadId`, `partNumber`) should be
    signed the way AWS S3 expects, along with keys that need URI-escaping.
    """
    s3_client.create_multipart_upload(Bucket=BUCKET, Key=key)
    s3_client.upload_part(
        Bucket=BUCKET, Key=key, UploadId=UPLOAD_ID, PartNumber=1, Body=b"part 1"
    )
    s3_client.complete_multipart_upload(
        Bucket=BUCKET,
        Key=key,
        UploadId=UPLOAD_ID,
        MultipartUpload={"Parts": [{"ETag": '"part-etag"', "PartNumber": 1}]},
    )

    assert [r.method for r in s3_requests] == ["POST", "PUT", "POST"]
    for request in s3_requests:
        assert object_key_received_by_s3(request, addressing_style) == key


@pytest.mark.parametrize(
    "prefix",
    [
        "folder/",
        "ga4gh-tes/40/14b001e16008c142aa3957ff4dfc74/name with space",
        "folder/a+b",
        "folder/100%",
        "folder/café",
        "folder/a=b&c",
    ],
)
def test_list_objects_signature(s3_client, s3_requests, addressing_style, prefix):
    """
    Query parameter values that need URI-escaping, such as prefixes containing spaces, should be
    signed the way AWS S3 expects, and should reach S3 unchanged.
    """
    s3_client.list_objects_v2(Bucket=BUCKET, Prefix=prefix, StartAfter=prefix)

    assert len(s3_requests) == 1
    params = dict(s3_view_of_request(s3_requests[0])[1])
    assert params["prefix"] == prefix
    assert params["start-after"] == prefix

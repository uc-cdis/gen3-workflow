import tempfile
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import boto3
import pytest
import pytest_asyncio
from botocore.config import Config
from botocore.exceptions import ClientError
from fastapi import HTTPException

from gen3workflow.aws import bucket
from gen3workflow.config import config
from gen3workflow.routes.s3 import (
    _dechunk_stream,
    set_access_token_and_get_principal_id,
)
from tests.conftest import (
    MOCKED_S3_RESPONSE_DICT,
    TEST_CLIENT_ID,
    TEST_USER_ID,
    TEST_USER_TOKEN,
    get_debug_stub_warnings,
    mock_aws_s3_request,
)

# reusable parametrization of the `s3_client` and `access_token_patcher` fixtures
s3_client_and_token_test_ids = ["s3 path", "root path"]
s3_client_and_token_test_cases = [
    (
        {"endpoint": "s3", "aws_access_key_id": TEST_USER_TOKEN},
        {"user_id": TEST_USER_ID},
    ),
    ({"endpoint": "", "aws_access_key_id": TEST_USER_TOKEN}, {"user_id": TEST_USER_ID}),
]


@pytest.fixture(
    params=[
        pytest.param({"endpoint": "s3"}, id="s3 path"),
        pytest.param({"endpoint": ""}, id="root path"),
    ]
)
def s3_client(client, request):
    """
    Return an S3 client configured to talk to the gen3-workflow S3 endpoint.

    - Set request param "endpoint" (str, default "s3") to change the endpoint used by boto3 calls.
      Specifically, most tests should run on both `/s3` and `/` because the root endpoint should
      also point to the `/s3` endpoint logic.
    - Set request param "aws_access_key_id" (str, default `TEST_USER_TOKEN`) to change the key ID
      used in boto3 calls. Specifically, some tests should use the key ID format
      `<token>;userId=<user ID>` to test the client token flow.
    """
    endpoint = request.param.get("endpoint", "s3")
    aws_access_key_id = request.param.get("aws_access_key_id", TEST_USER_TOKEN)
    session = boto3.session.Session()
    return session.client(
        service_name="s3",
        aws_access_key_id=aws_access_key_id,
        aws_secret_access_key="N/A",
        endpoint_url=f"{client}/{endpoint}",
        # no retries; only try each call once:
        config=Config(retries={"max_attempts": 0}),
    )


@pytest_asyncio.fixture(params=["virtual hosted style", "path style"])
def s3_addressing_style(request):
    """
    Fixture used to run some tests twice, with no configured S3_UPSTREAM_ENDPOINT (defaults to
    AWS S3, which uses virtual-hosted style addressing) and with a configured S3_UPSTREAM_ENDPOINT
    (which typically uses path-style addressing).
    """
    if request.param == "path-style":
        prev_val = config["S3_UPSTREAM_ENDPOINT"]
        config["S3_UPSTREAM_ENDPOINT"] = "http://minio:9000"
        yield
        config["S3_UPSTREAM_ENDPOINT"] = prev_val
    else:
        yield


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize(
    "s3_client, access_token_patcher",
    s3_client_and_token_test_cases,
    ids=s3_client_and_token_test_ids,
    indirect=True,
)
def test_s3_endpoint(s3_client, s3_addressing_style, access_token_patcher):
    """
    Hitting the `/s3` endpoint should result in the request being forwarded to AWS S3.

    Testing:
    - s3 path and root path
    """
    res = s3_client.list_objects(Bucket=f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}")
    res.get("ResponseMetadata", {}).get("HTTPHeaders", {}).pop("date", None)
    assert res == MOCKED_S3_RESPONSE_DICT


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize(
    "s3_client, access_token_patcher",
    [
        (
            {"aws_access_key_id": f"{TEST_USER_TOKEN};userId={TEST_USER_ID}"},
            {"user_id": None, "client_id": TEST_CLIENT_ID},
        ),
    ],
    ids=["client aws_access_key_id-client token"],
    indirect=True,
)
def test_s3_endpoint_rejects_client_acting_on_behalf_of_a_user(
    s3_client, access_token_patcher
):
    """
    Hitting the `/s3` endpoint with a client aws_access_key_id (`<token>;userId=<user ID>`)
    should result in a 401 Unauthorized error.
    """
    with pytest.raises(ClientError) as exc_info:
        s3_client.list_objects(Bucket=f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}")
    error = exc_info.value.response.get("Error", {})
    assert error.get("Code") == "Unauthorized"
    assert "rejected - this path is deprecated" in error.get("Message", "")


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize(
    "s3_client, access_token_patcher",
    [
        (
            {"aws_access_key_id": TEST_USER_TOKEN},
            {"user_id": None, "client_id": TEST_CLIENT_ID},
        ),
    ],
    ids=["user aws_access_key_id format-client token"],
    indirect=True,
)
def test_s3_endpoint_client_token_own_bucket(s3_client, access_token_patcher):
    """
    A client token (obtained through a `client_credentials` flow, not linked to a user) used
    as the aws_access_key_id is valid: the client itself is the principal, and hitting the
    `/s3` endpoint with the client's own bucket should succeed.
    Note that the bucket name is lowercased, unlike the client ID.
    """
    res = s3_client.list_objects(
        Bucket=f"gen3wf-{config['HOSTNAME']}-{TEST_CLIENT_ID.lower()}"
    )
    res.get("ResponseMetadata", {}).get("HTTPHeaders", {}).pop("date", None)
    assert res == MOCKED_S3_RESPONSE_DICT


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
def test_s3_endpoint_no_token(s3_client):
    """
    Hitting the `/s3` endpoint without a Gen3 access token should result in a 401 Unauthorized
    error.
    """
    with pytest.raises(ClientError) as exc_info:
        s3_client.list_objects(Bucket=f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}")
    assert exc_info.value.response.get("Error") == {
        "Code": "Unauthorized",
        "Message": "Could not verify, parse, and/or validate provided access token",
    }


@pytest.mark.parametrize(
    "client", [{"get_url": True, "authorized": False}], indirect=True
)
@pytest.mark.parametrize(
    "s3_client, access_token_patcher",
    s3_client_and_token_test_cases,
    ids=s3_client_and_token_test_ids,
    indirect=True,
)
def test_s3_endpoint_unauthorized(s3_client, access_token_patcher):
    """
    Hitting the `/s3` endpoint with a Gen3 access token that does not have the appropriate access
    should result in a 403 Forbidden error.
    """
    with pytest.raises(ClientError) as exc_info:
        s3_client.list_objects(Bucket=f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}")
    assert exc_info.value.response.get("Error") == {
        "Code": "Forbidden",
        "Message": "Permission denied",
    }


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize(
    "bucket_name",
    ["not-the-user-s-bucket", f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}-2"],
)
@pytest.mark.parametrize(
    "s3_client, access_token_patcher",
    s3_client_and_token_test_cases,
    ids=s3_client_and_token_test_ids,
    indirect=True,
)
def test_s3_endpoint_wrong_bucket(s3_client, access_token_patcher, bucket_name):
    """
    Hitting the `/s3` endpoint with a bucket that is not the bucket generated by gen3-workflow for
    the current user should result in a 403 Forbidden error.
    Specific edge case: if the user's bucket is "gen3wf-<hostname>-<user ID>", a bucket name which
    is a superstring of that, such as "gen3wf-<hostname>-<user ID>-2", should not be allowed.
    """
    with pytest.raises(ClientError) as exc_info:
        s3_client.list_objects(Bucket=bucket_name)
    assert exc_info.value.response.get("Error") == {
        "Code": "Forbidden",
        "Message": f"'{bucket_name}' (bucket '{bucket_name}') not allowed. You can make calls to your personal bucket, 'gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}'",
    }


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize("max_buckets", [True, False])
def test_s3_endpoint_list_buckets(s3_client, access_token_patcher, max_buckets):
    """
    Listing all the buckets the user can access returns the user's bucket only.
    """
    bucket_name = f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}"
    if max_buckets:
        res = s3_client.list_buckets(MaxBuckets=1)
    else:
        res = s3_client.list_buckets()
    res.pop("ResponseMetadata", None)
    # CreationDate is a placeholder (the Unix epoch) since the real bucket creation date is not tracked.
    assert res == {
        "Buckets": [
            {
                "Name": bucket_name,
                "CreationDate": datetime(1970, 1, 1, tzinfo=timezone.utc),
            }
        ]
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["s3", ""], ids=["s3 path", "root path"])
async def test_s3_endpoint_with_bearer_token(client, path):
    """
    Hitting the `/s3` endpoint with a bearer token instead of using the AWS SDK/CLI should result
    in a 401 error.
    """
    res = await client.get(
        f"{path}/gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}",
        headers={"Authorization": f"bearer test-token"},
    )
    assert res.status_code == 401, res.text
    assert (
        "Bearer tokens in the authorization header are not supported by this endpoint, which expects signed S3 requests. The recommended way to use this endpoint is to use an AWS library, SDK or CLI"
        in res.text
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token_claims_azp",
    [TEST_CLIENT_ID, None],
    ids=["with token azp", "without token azp"],
)
@pytest.mark.parametrize(
    "token_claims_sub",
    [TEST_USER_ID, None],
    ids=["with token sub", "without token sub"],
)
@pytest.mark.parametrize(
    "auth_header_format", [1, 2], ids=["auth format 1", "auth format 2"]
)
async def test_set_access_token_and_get_principal_id(
    auth_header_format, token_claims_sub, token_claims_azp
):
    """
    Test `set_access_token_and_get_principal_id` behavior with various access token claims.

    Testing:
    - Authorization header ID format 1 and 2, as documented in the
      `set_access_token_and_get_principal_id` docstring
    - Access token claims with or without the `sub` field (user ID)
    - Access token claims with or without the `azp` field (client ID)
    """
    token_claims = {}
    if token_claims_sub:
        token_claims["sub"] = token_claims_sub
    if token_claims_azp:
        token_claims["azp"] = token_claims_azp

    auth = AsyncMock()
    auth.get_token_claims.return_value = token_claims

    aws_access_key_id = TEST_USER_TOKEN

    if auth_header_format == 1:
        auth_header = f"AWS4-HMAC-SHA256 Credential={aws_access_key_id}/<date>/<region>/<service>/aws4_request, SignedHeaders=some-text, Signature=some-text"
    else:
        auth_header = f"AWS {aws_access_key_id}:some-text"

    # no user or client ID in the token claims: error
    if not token_claims_sub and not token_claims_azp:
        with pytest.raises(HTTPException, match="401: No user or client ID in token"):
            await set_access_token_and_get_principal_id(
                auth, {"authorization": auth_header}
            )
    # every other case is supported: success
    else:
        principal_id, _ = await set_access_token_and_get_principal_id(
            auth, {"authorization": auth_header}
        )
        if token_claims_sub:
            assert principal_id == TEST_USER_ID
        else:
            # a client token (no `sub`): the client itself is the principal
            assert principal_id == TEST_CLIENT_ID
        assert auth.bearer_token.credentials == TEST_USER_TOKEN


@pytest.mark.asyncio
async def test_set_access_token_and_get_principal_id_invalid_auth():
    """
    Test `set_access_token_and_get_principal_id` behavior when no authorization header is provided,
    when a bearer token is used, or when the authorization header format is invalid.
    """
    # anonymous call (no authorization header): error
    with pytest.raises(HTTPException, match="401: No Authorization header"):
        await set_access_token_and_get_principal_id(None, {})

    # unsupported bearer token: error.
    # similar test case as `test_s3_endpoint_with_bearer_token`
    with pytest.raises(
        HTTPException,
        match="401: Bearer tokens in the authorization header are not supported by this endpoint, which expects signed S3 requests. The recommended way to use this endpoint is to use an AWS library, SDK or CLI",
    ):
        await set_access_token_and_get_principal_id(
            None, {"authorization": "bearer token"}
        )

    # auth header does not match format 1 or 2: error
    with pytest.raises(
        HTTPException,
        match="401: Unexpected format; unable to extract access token from authorization header",
    ):
        await set_access_token_and_get_principal_id(None, {"authorization": "blah"})


@pytest.mark.parametrize("multipart", [True, False])
@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize("s3_client", [{"endpoint": "s3"}], indirect=True)
def test_s3_upload_file(s3_client, access_token_patcher, multipart):
    """
    Test that the boto3 `upload_file` function works with the `/s3` endpoint, both for a small
    file uploaded in 1 part and for a large file uploaded in multiple parts.
    """
    bucket_name = f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}"
    object_key = f"test_s3_upload_file{'_multipart' if multipart else ''}.txt"

    with patch(
        "gen3workflow.routes.s3.get_existing_kms_key_for_bucket",
        lambda _: ("test_kms_key_alias", "test_kms_key_arn"),
    ):
        with tempfile.NamedTemporaryFile(delete=True) as file_to_upload:
            file_to_upload.write(b"A" * (6 * 1024 * 1024))  # create a 6MB file
            file_to_upload.flush()
            s3_client.upload_file(
                file_to_upload.name,
                bucket_name,
                object_key,
                # to test a multipart upload, set the part size to 1 to force splitting the file
                # into multiple parts:
                Config=(
                    boto3.s3.transfer.TransferConfig(multipart_threshold=1)
                    if multipart
                    else None
                ),
            )

    mock_aws_s3_request.assert_called_with(
        f"https://{bucket_name}.s3.us-east-1.amazonaws.com/{object_key}{'?uploadId=test-upload-id' if multipart else ''}"
    )


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize("s3_client", [{"endpoint": "s3"}], indirect=True)
def test_s3_copy_file(monkeypatch, s3_client, access_token_patcher, mock_aws_services):
    """
    Users should not be able to copy files from another user's bucket (or in
    general, any bucket that isn't their own) into their own bucket.
    """
    # disable KMS encryption to simplify the test: when it's enabled, it's required to hit the
    # `/storage/setup` endpoint before hitting the `s3` endpoint.
    monkeypatch.setitem(bucket.config, "KMS_ENCRYPTION_ENABLED", False)

    # users are allowed to copy a file within their bucket
    bucket_name = f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}"
    object_key = "test_s3_copy_file.txt"
    s3_client.copy_object(
        CopySource=f"/{bucket_name}/{object_key}",
        Bucket=bucket_name,
        Key=f"{object_key}_copy",
    )

    # users are NOT allowed to copy a file from another bucket into their bucket
    other_bucket = f"gen3wf-{config['HOSTNAME']}-other_user"
    with pytest.raises(ClientError) as exc_info:
        s3_client.copy_object(
            CopySource=f"{other_bucket}/{object_key}",
            Bucket=bucket_name,
            Key=f"{object_key}_copy",
        )
    assert exc_info.value.response.get("Error") == {
        "Code": "Forbidden",
        "Message": f"Copy source '{other_bucket}' not allowed. You can copy from your personal bucket, '{bucket_name}'",
    }


async def _async_iter(segments):
    for s in segments:
        yield s


@pytest.mark.asyncio
async def test_s3_endpoint_in_debug_stub_mode(
    debug_stub_client, access_token_patcher, caplog
):
    """
    In debug stub mode, an authorized S3 request to the user's bucket gets a canned response,
    logged as a warning, without being forwarded to S3.
    """
    bucket = f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}"

    res = await debug_stub_client.get(
        f"/s3/{bucket}",
        headers={"Authorization": f"AWS4-HMAC-SHA256 Credential={TEST_USER_TOKEN}/"},
    )
    assert res.status_code == 200, res.text
    assert f"<Name>{bucket}</Name>" in res.text
    assert len(get_debug_stub_warnings(caplog)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        pytest.param("/s3/{bucket}", id="s3-prefix"),
        pytest.param("/{bucket}", id="root"),
    ],
)
async def test_s3_endpoint_in_debug_stub_mode_requires_an_access_token(
    debug_stub_client, caplog, path
):
    """
    In debug stub mode, an S3 request without credentials is rejected rather than stubbed, so
    the root mount does not answer every unrouted path with a canned 200.
    """
    bucket = f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}"
    res = await debug_stub_client.get(path.format(bucket=bucket))
    assert res.status_code == 401, res.text
    assert get_debug_stub_warnings(caplog) == []


@pytest.mark.asyncio
async def test_s3_endpoint_in_debug_stub_mode_rejects_another_users_bucket(
    debug_stub_client, access_token_patcher, caplog
):
    """
    In debug stub mode, an S3 request for a bucket other than the user's is rejected rather than
    stubbed.
    """
    res = await debug_stub_client.get(
        "/s3/someone-elses-bucket",
        headers={"Authorization": f"AWS4-HMAC-SHA256 Credential={TEST_USER_TOKEN}/"},
    )
    assert res.status_code == 403, res.text
    assert get_debug_stub_warnings(caplog) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wire_segments, expected",
    [
        # single segment: one data chunk + terminal chunk
        (
            [b"b;chunk-signature=abc\r\nhello world\r\n0;chunk-signature=abc\r\n\r\n"],
            b"hello world",
        ),
        # multiple data chunks in one segment
        (
            [
                b"3;chunk-signature=abc\r\nfoo\r\n3;chunk-signature=abc\r\nbar\r\n0;chunk-signature=abc\r\n\r\n"
            ],
            b"foobar",
        ),
        # chunk header split across two TCP segments
        (
            [
                b"b;chunk-sig",
                b"nature=abc\r\nhello world\r\n0;chunk-signature=abc\r\n\r\n",
            ],
            b"hello world",
        ),
        # chunk data split across two TCP segments
        (
            [
                b"b;chunk-signature=abc\r\nhello",
                b" world\r\n0;chunk-signature=abc\r\n\r\n",
            ],
            b"hello world",
        ),
        # terminal chunk only: empty body
        (
            [b"0;chunk-signature=abc\r\n\r\n"],
            b"",
        ),
        # text with chunk separators
        (
            [
                b"39;chunk-signature=abc\r\nthis text includes '\r\n' which is also the chunk separator\r\n0;chunk-signature=abc\r\n\r\n"
            ],
            b"this text includes '\r\n' which is also the chunk separator",
        ),
    ],
    ids=[
        "single chunk",
        "multiple chunks",
        "header split across segments",
        "data split across segments",
        "empty body",
        "text with chunk separators",
    ],
)
async def test_dechunk_stream(wire_segments, expected):
    """
    Test that `_dechunk_stream` correctly reconstructs the original data
    from a stream of chunked transfer encoding segments.
    """
    result = bytearray()
    async for piece in _dechunk_stream(_async_iter(wire_segments)):
        result += piece
    assert bytes(result) == expected


@pytest.mark.parametrize("client", [{"get_url": True}], indirect=True)
@pytest.mark.parametrize("s3_client", [{"endpoint": "s3"}], indirect=True)
def test_s3_endpoint_error_from_s3(
    request, s3_client, s3_addressing_style, access_token_patcher
):
    """
    The `mock_aws_s3_request_function` fixture returns an error for this test. Check that the error
    is correctly handled and forwarded to the user.
    """
    with pytest.raises(ClientError) as exc_info:
        s3_client.get_object(
            Bucket=f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}",
            Key="test_s3_endpoint_error_from_s3",
        )
    assert exc_info.value.response.get("Error") == {
        "Code": "400",
        "Message": "Bad Request",
    }

"""
See https://github.com/uc-cdis/gen3-user-data-library/blob/main/tests/conftest.py#L1
"""

import contextlib
import json
import os
import time
from collections import deque
from datetime import datetime
from threading import Thread
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qsl, urlparse

import boto3
import httpx
import pytest
import pytest_asyncio
import uvicorn
from botocore.exceptions import ClientError
from dateutil.tz import tzutc
from fastapi import Request
from moto import mock_aws
from starlette.config import environ

# Set up the config *before* loading the app, which loads the configuration
CURRENT_DIR = os.path.dirname(os.path.realpath(__file__))
environ["GEN3WORKFLOW_CONFIG_PATH"] = os.path.join(
    CURRENT_DIR, "test-gen3workflow-config.yaml"
)
from gen3workflow.config import config

config.validate()

# Same setup the service runs at startup. Must happen before the app (and so prometheus_client)
# is imported, because prometheus_client reads PROMETHEUS_MULTIPROC_DIR at import time.
from gen3workflow.start import prepare_metrics_directory

prepare_metrics_directory(config["PROMETHEUS_MULTIPROC_DIR"])

from gen3workflow.app import get_app
from gen3workflow.auth import AUTHZ_CACHE
from gen3workflow.aws import aws_utils, bucket, clients, s3_files

TEST_USER_ID = "user-64"
NEW_TEST_USER_ID = "user-784"  # a new user that does not already exist in arborist
TEST_USER_TOKEN = "user-token-23985xyz"
# a client that does not already exist in arborist. Mixed case like real fence client IDs:
TEST_CLIENT_ID = "testClient64"

# a "ListBucketResult" S3 response from AWS, and the corresponding response as parsed by boto3
MOCKED_S3_RESPONSE_XML = f"""<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}</Name><Prefix>test-folder/test-file1.txt</Prefix><Marker></Marker><MaxKeys>250</MaxKeys><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated><Contents><Key>test-folder/test-file1.txt</Key><LastModified>2024-12-09T22:32:20.000Z</LastModified><ETag>&quot;something&quot;</ETag><Size>211</Size><Owner><ID>something</ID><DisplayName>something</DisplayName></Owner><StorageClass>STANDARD</StorageClass></Contents></ListBucketResult>"""
MOCKED_S3_RESPONSE_DICT = {
    "ResponseMetadata": {
        "HTTPStatusCode": 200,
        "HTTPHeaders": {
            "server": "uvicorn",
            "content-length": "574",
            "content-type": "application/xml",
        },
        "MaxAttemptsReached": True,
        "RetryAttempts": 0,
    },
    "IsTruncated": False,
    "Marker": "",
    "Contents": [
        {
            "Key": "test-folder/test-file1.txt",
            "LastModified": datetime(2024, 12, 9, 22, 32, 20, tzinfo=tzutc()),
            "ETag": '"something"',
            "Size": 211,
            "StorageClass": "STANDARD",
            "Owner": {"DisplayName": "something", "ID": "something"},
        }
    ],
    "Name": f"gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}",
    "Prefix": "test-folder/test-file1.txt",
    "MaxKeys": 250,
    "EncodingType": "url",
}

VALID_AUD_STR = json.dumps(config["VALID_AUTHZ_AUDIENCE"], separators=(",", ":"))


@pytest.fixture(scope="function")
def access_token_patcher(request):
    """
    The `access_token` function will return a token linked to a test user.
    By default generates a user token, but can be parametrized to generate a client
    token to test endpoints that support them.
    """
    user_id = TEST_USER_ID
    client_id = None
    if hasattr(request, "param") and "user_id" in request.param:
        user_id = request.param.get("user_id")
    if hasattr(request, "param") and "client_id" in request.param:
        client_id = request.param.get("client_id")

    async def get_access_token(*args, **kwargs):
        claims = {}
        if client_id:
            claims["azp"] = client_id
        if user_id:
            claims["sub"] = user_id
            claims["context"] = {"user": {"name": f"test-username-{user_id}"}}
        return claims

    access_token_mock = MagicMock()
    access_token_mock.return_value = get_access_token

    access_token_patch = patch("gen3workflow.auth.access_token", access_token_mock)
    access_token_patch.start()

    yield access_token_mock

    access_token_patch.stop()


def mock_arborist_request_function(method: str, path: str, body: str, authorized: bool):
    """
    Mock authz responses from Gen3 Arborist
    """
    # paths to reponses: { URL: { METHOD: (status code, response body) } }
    paths_to_responses = {
        # access check:
        "/auth/request": {"POST": (200, {"auth": authorized})},
        # list of things the user has access to:
        "/auth/mapping": {
            "POST": (
                200,
                (
                    {
                        f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123": [
                            {"service": "gen3-workflow", "method": "read"}
                        ],
                        f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/with-logs-outputs": [
                            {"service": "gen3-workflow", "method": "read"}
                        ],
                        f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/incomplete-with-logs-outputs": [
                            {"service": "gen3-workflow", "method": "read"}
                        ],
                    }
                    if authorized
                    else {}
                ),
            ),
        },
        # resource, role, policy and user creation:
        "/resource/services/workflow/gen3-workflow/tasks": {"POST": (200, {})},
        "/resource/services/workflow/gen3-workflow/storage": {"POST": (200, {})},
        "/role/gen3_workflow_admin": {"GET": (404, {})},
        "/role": {"POST": (200, {})},
        "/policy": {"POST": (200, {})},
        f"/policy/gen3_workflow_user_sub_{TEST_USER_ID}": {"GET": (200, {})},
        f"/policy/gen3_workflow_user_sub_{NEW_TEST_USER_ID}": {"GET": (404, {})},
        f"/policy/gen3_workflow_user_sub_{TEST_CLIENT_ID}": {"GET": (404, {})},
        f"/user/test-username-{TEST_USER_ID}": {
            "GET": (
                200,
                {"policies": [{"policy": f"gen3_workflow_user_sub_{TEST_USER_ID}"}]},
            )
        },
        f"/user/test-username-{NEW_TEST_USER_ID}": {"GET": (404, {})},
        "/user": {"POST": (200, {})},
        # grant user access to a policy:
        f"/user/test-username-{NEW_TEST_USER_ID}/policy": {"POST": (204, {})},
        # client lookup (the test client does not already exist in arborist) and creation:
        f"/client/{TEST_CLIENT_ID}": {"GET": (404, {})},
        "/client": {"POST": (200, {})},
        # grant client access to a policy:
        f"/client/{TEST_CLIENT_ID}/policy": {"POST": (204, {})},
    }
    text, out = None, None
    if path not in paths_to_responses:
        print(
            f"Unable to mock Arborist request: '{path}' is not in `urls_to_responses`."
        )
        status_code = 404
        text = "NOT FOUND"
    elif method not in paths_to_responses[path]:
        status_code = 405
        text = "METHOD NOT ALLOWED"
    else:
        status_code, content = paths_to_responses[path][method]
        try:
            body = json.loads(body)
        except Exception:
            body = {}
        # exception to mock a user with access to create tasks, but no existing access to their own
        # tasks in arborist
        if (
            path == "/auth/request"
            and body["requests"][0]["resource"]
            == f"/services/workflow/gen3-workflow/tasks/{NEW_TEST_USER_ID}"
        ):
            content["auth"] = False

        if isinstance(content, dict):
            out = content
        else:
            text = content

    return httpx.Response(status_code=status_code, json=out, text=text)


def mock_tes_server_request_function(
    method: str, path: str, query_params: list, body: str, status_code: int
):
    """
    Mock responses from an external TES server
    """
    accessible_task = {
        "id": "123",
        "state": "COMPLETE",
        "logs": [{"system_logs": ["blah"]}],
        "tags": {
            "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/TASK_ID_PLACEHOLDER"
        },
    }
    task_with_logs_outputs = {
        "id": "with-logs-outputs",
        "state": "COMPLETE",
        "logs": [
            {
                "system_logs": ["blah"],
                "outputs": [
                    {
                        "url": f"s3://gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}/file.txt",
                        "path": "file.txt",
                        "size_bytes": "19",
                    },
                ],
            }
        ],
        "tags": {
            "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/TASK_ID_PLACEHOLDER"
        },
    }
    # paths to reponses: { URL: { METHOD: response body } }
    paths_to_responses = {
        "/service-info": {"GET": {"name": "TES server"}},
        "/tasks": {
            "GET": {
                "tasks": [
                    # a task the test user has access to:
                    accessible_task,
                    # a task the test user does not have access to:
                    {
                        "id": "789",
                        "state": "COMPLETE",
                        "logs": [{"system_logs": ["blah"]}],
                        "tags": {
                            "_AUTHZ": "/services/workflow/gen3-workflow/tasks/OTHER_USER/TASK_ID_PLACEHOLDER"
                        },
                    },
                    # test that the app can handle a task with no tags:
                    {"id": "456", "state": "COMPLETE"},
                    # tasks with the `logs.outputs` field:
                    task_with_logs_outputs,
                    {
                        **task_with_logs_outputs,
                        "id": "incomplete-with-logs-outputs",
                        "state": "INITIALIZING",
                    },
                ],
            },
            "POST": {"id": "123"},
        },
        "/tasks/123": {"GET": accessible_task},
        "/tasks/123:cancel": {"POST": {}},
        "/tasks/with-logs-outputs": {"GET": task_with_logs_outputs},
        "/tasks/incomplete-with-logs-outputs": {
            "GET": {
                **task_with_logs_outputs,
                "id": "incomplete-with-logs-outputs",
                "state": "INITIALIZING",
            }
        },
    }
    text, out = None, None
    if path not in paths_to_responses:
        print(
            f"Unable to mock TES server request: '{path}' is not in `paths_to_responses`."
        )
        status_code = 404
        text = "NOT FOUND"
    elif method not in paths_to_responses[path]:
        status_code = 405
        text = "METHOD NOT ALLOWED"
    else:
        content = paths_to_responses[path][method]
        if status_code != 200:
            text = "TES server error"
        elif isinstance(content, dict):
            out = content
        else:
            text = content
    return httpx.Response(status_code=status_code, json=out, text=text)


def mock_tes_server_with_max_page_size(max_page_size: int):
    """
    Return a mocked TES server whose "list tasks" endpoint returns a gRPC "message too large"
    error, like Funnel does, unless the requested page size is at most `max_page_size`.
    """

    def mocked_function(method, path, query_params, body, status_code):
        page_size = dict(query_params).get("page_size")
        if (
            method == "GET"
            and path == "/tasks"
            and (page_size is None or int(page_size) > max_page_size)
        ):
            return httpx.Response(
                status_code=500,
                text=json.dumps(
                    {
                        "error": "grpc: received message larger than max (6532097 vs. 4194304)",
                        "code": 8,
                    }
                ),
            )
        return mock_tes_server_request_function(
            method, path, query_params, body, status_code
        )

    return mocked_function


def mock_aws_s3_request_function(url: str):
    """
    Mock responses from AWS S3
    """
    resp_xml = MOCKED_S3_RESPONSE_XML
    headers = {"content-type": "application/xml"}

    if "test_s3_endpoint_error_from_s3" in url:
        return httpx.Response(status_code=400)

    # multipart upload special case:
    if "test_s3_upload_file_multipart.txt" in url:
        upload_id = "test-upload-id"
        # "InitiateMultipartUploadResult" with "UploadId"
        resp_xml = f"""<?xml version="1.0" encoding="UTF-8"?>\n<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}</Bucket><Key>test_s3_chunk_upload.txt</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>"""
        query_params = dict(parse_qsl(urlparse(url).query))
        if query_params.get("uploadId") == upload_id and "partNumber" in query_params:
            headers["etag"] = "test-etag"

    content_bytes = resp_xml.encode("utf-8")
    headers["content-length"] = str(len(content_bytes))

    return httpx.Response(
        status_code=200,
        stream=httpx.ByteStream(content_bytes),
        headers=headers,
    )


# making these functions into mocks allows tests to check the requests that were made, for
# example: `mock_tes_server_request.assert_called_with(...)`
mock_tes_server_request = MagicMock(side_effect=mock_tes_server_request_function)
mock_arborist_request = MagicMock(side_effect=mock_arborist_request_function)
mock_aws_s3_request = MagicMock(side_effect=mock_aws_s3_request_function)


@pytest_asyncio.fixture(scope="function", autouse=True)
async def reset_requests_mocks_and_caches():
    """
    Before each test, reset `mock_tes_server_request` and `mock_arborist_request` to forget
    previous function calls. Also clear caches.
    """
    global mock_tes_server_request
    mock_tes_server_request.reset_mock()
    global mock_arborist_request
    mock_arborist_request.reset_mock()
    aws_utils.OUTPUTS_ARE_READY_CACHE.clear()
    aws_utils.OUTPUTS_ARE_READY_CACHE_ORDER = deque()
    AUTHZ_CACHE.clear()
    bucket.USER_BUCKET_CACHE.clear()
    bucket.KMS_KEY_ARN_CACHE = {}
    s3_files.UP_TO_DATE_FILE_SYSTEM_CACHE = {}


def get_debug_stub_warnings(caplog) -> list:
    """
    Extract the warnings logged for stubbed requests from the captured logs.

    Args:
        caplog: pytest's log capturing fixture

    Returns:
        list: the logged messages, one per stubbed request
    """
    return [
        record.message
        for record in caplog.records
        if record.levelname == "WARNING" and "DEBUG MODE" in record.message
    ]


class UvicornServer(uvicorn.Server):
    """
    Server that can be stopped when the unit test completes. Used for tests that need to hit
    the app URL directly.
    """

    @contextlib.contextmanager
    def run_in_thread(self):
        """
        Start a new thread to run the server
        """
        thread = Thread(target=self.run)
        thread.start()
        try:
            while not self.started:
                time.sleep(1e-3)
            yield
        finally:
            self.should_exit = True
            thread.join()


@pytest_asyncio.fixture(scope="session")
async def client(request):
    """
    Requests made by the tests to the app use a real HTTPX client.
    Requests made by the app to external services (such as the TES server and Arborist) use
    a mocked client.

    - Set request param "tes_resp_code" (int, default 200) to change the status code returned
      by the TES server.
    - Set request param "authorized" (bool, default True) to change the response returned by
      Arborist for access requests.
    - Set request param "get_url" (bool, default False) to True for tests that need to hit the
      app URL directly (use case: configure a boto3 client with the app URL), otherwise an httpx
      client is used.
    """
    params = getattr(request, "param", {})
    async with make_test_client(
        tes_resp_code=params.get("tes_resp_code", 200),
        authorized=params.get("authorized", True),
        get_url=params.get("get_url", False),
    ) as test_client:
        yield test_client


@pytest_asyncio.fixture(scope="function")
async def debug_stub_client(request):
    """
    Same as `client`, for an app started in debug stub mode. The stubbed routers are chosen when
    the app is created, so this builds an app of its own. See `DEBUG_STUB_EXTERNAL_SERVICES`.

    - Set request param "authorized" (bool, default True) to change the response returned by
      Arborist for access requests.
    """
    params = getattr(request, "param", {})
    original_val = config["DEBUG_STUB_EXTERNAL_SERVICES"]
    config["DEBUG_STUB_EXTERNAL_SERVICES"] = True
    try:
        async with make_test_client(
            authorized=params.get("authorized", True)
        ) as test_client:
            yield test_client
    finally:
        config["DEBUG_STUB_EXTERNAL_SERVICES"] = original_val


@contextlib.asynccontextmanager
async def make_test_client(
    tes_resp_code: int = 200, authorized: bool = True, get_url: bool = False
):
    """
    Create an app whose calls to external services are mocked, and a client to call it with.
    See `client` for the parameters.

    Yields:
        httpx.AsyncClient | str: a client forwarding requests to the app, or the app URL if
            `get_url` is True
    """

    async def handle_request(request: Request):
        url = str(request.url)
        parsed_url = urlparse(url)
        mocked_response = None
        if url.startswith(config["TES_SERVER_URL"]):
            # mock calls to the TES server
            path = url[len(config["TES_SERVER_URL"]) :].split("?")[0].rstrip("/")
            mocked_response = mock_tes_server_request(
                method=request.method,
                path=path,
                query_params=parse_qsl(parsed_url.query),
                body=request.content.decode(),
                status_code=tes_resp_code,
            )
        elif url.startswith(config["ARBORIST_URL"]):
            # mock calls to Arborist
            path = url[len(config["ARBORIST_URL"]) :].split("?")[0].rstrip("/")
            mocked_response = mock_arborist_request(
                method=request.method,
                path=path,
                body=request.content.decode(),
                authorized=authorized,
            )
        elif (
            url.startswith(
                f"https://gen3wf-{config['HOSTNAME']}-{TEST_USER_ID}.s3.{config['USER_BUCKETS_REGION']}.amazonaws.com"
            )
            or url.startswith(
                f"https://gen3wf-{config['HOSTNAME']}-{TEST_CLIENT_ID.lower()}.s3.{config['USER_BUCKETS_REGION']}.amazonaws.com"
            )
            or url.startswith("http://minio:9000")
        ):
            # mock calls to AWS S3 (or minio if using path-style addressing)
            mocked_response = mock_aws_s3_request(url)

        if mocked_response is not None:
            print(f"Mocking request '{request.method} {url}'")
            return mocked_response
        else:
            print(f"Not mocking request '{request.method} {url}'")
            httpx_client_function = getattr(httpx.AsyncClient(), request.method.lower())
            return await httpx_client_function(url)

    # the httpx clients used by the app and by gen3authz are set to mock clients that
    # call `handle_request`
    mock_httpx_client = httpx.AsyncClient(transport=httpx.MockTransport(handle_request))
    app = get_app(httpx_client=mock_httpx_client)
    app.arborist_client.client_cls = lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(handle_request)
    )

    if get_url:  # for tests that need to hit the app URL directly
        host = "0.0.0.0"
        port = 8080
        server = UvicornServer(
            config=uvicorn.Config(app, host=host, port=port, log_level="debug")
        )
        with server.run_in_thread():
            yield f"http://{host}:{port}"
    else:
        # the tests use a real httpx client that forwards requests to the app
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test-gen3-wf"
        ) as real_httpx_client:
            # for easier access to the param in the tests
            real_httpx_client.tes_resp_code = tes_resp_code
            real_httpx_client.authorized = authorized
            yield real_httpx_client


class S3FilesResourceNotFoundException(ClientError):
    """
    Stand-in for the `ResourceNotFoundException` that the AWS S3 Files boto3 client exposes
    as `s3files_client.exceptions.ResourceNotFoundException`.

    It subclasses `ClientError`, same as the real botocore-generated exception, so that a
    `S3FilesResourceNotFoundException` is also caught by any broader `except ClientError`
    that appears after it.
    """

    def __init__(self, message: str = "File system not found"):
        super().__init__(
            error_response={
                "Error": {"Code": "ResourceNotFoundException", "Message": message}
            },
            operation_name="GetFileSystem",
        )


@pytest.fixture(scope="function")
def mock_aws_services():
    """
    Mock all AWS services

    S3 Files is a very new AWS service. As of this writing, `moto` has no mock backend
    for it, so calls through `s3files_client` are stubbed out by hand with
    `unittest.mock` rather than relying on `moto.mock_aws`.
    All the *other* AWS services (`iam`, `ec2`, `eks`, `sts`) are mocked with `moto`.
    """
    with mock_aws():
        clients.iam_client = boto3.client("iam")
        clients.kms_client = boto3.client(
            "kms", region_name=config["USER_BUCKETS_REGION"]
        )
        clients.s3_client = boto3.client("s3")
        clients.s3_resource = boto3.resource("s3")
        clients.sts_client = boto3.client("sts")
        clients.eks_client = boto3.client(
            "eks", region_name=os.environ.get("EKS_CLUSTER_REGION", "us-east-1")
        )
        clients.ec2_client = boto3.client(
            "ec2", region_name=config["USER_BUCKETS_REGION"]
        )

        # S3Files custom mocking (since `moto` does not support it yet)
        clients.s3files_client = MagicMock(name="s3files_client")
        clients.s3files_client.exceptions.ResourceNotFoundException = (
            S3FilesResourceNotFoundException
        )
        clients.s3files_client.get_file_system = MagicMock(
            side_effect=lambda fileSystemId: {
                "status": "available",
                "statusMessage": None,
            }
        )
        original_eks_client_describe_cluster = clients.eks_client.describe_cluster

        def mocked_eks_client_describe_cluster(**kwargs):
            res = original_eks_client_describe_cluster(**kwargs)
            # add the `vpcId` field used by `_get_vpc_id` to the original moto response
            res["cluster"]["resourcesVpcConfig"]["vpcId"] = "vpc-abc123"
            return res

        clients.eks_client.describe_cluster = mocked_eks_client_describe_cluster

        # Setup: Create a mock EKS cluster in the virtual environment
        cluster_name = "test-cluster"

        clients.eks_client.create_cluster(
            name=cluster_name,
            roleArn="arn:aws:iam::123456789012:role/mock-eks-role",
            resourcesVpcConfig={"subnetIds": ["subnet-12345"]},
        )

        yield


@pytest_asyncio.fixture(
    params=[False, True], ids=["without trailing slash", "with trailing slash"]
)
def trailing_slash(request):
    """
    Fixture used to run some tests twice, hitting the API endpoints with and without a trailing
    slash
    """
    return request.param


@pytest_asyncio.fixture
async def user_bucket(client):
    """
    Create the bucket if it doesn't exist and return its name
    """
    clients.s3files_client.create_file_system.return_value = {"fileSystemId": "fs-new"}
    res = await client.get(
        "/storage/setup", headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
    )
    assert res.status_code == 200, res.text
    return res.json()["bucket"]


def remove_bucket_policy_and_put_object(bucket, key, body):
    """
    Remove the bucket policy enforcing KMS encryption before making the put_object call.

    Moto has limitations that prevent adding objects to a bucket with KMS encryption enabled.
    More details: https://github.com/uc-cdis/gen3-workflow/blob/554fc3eb4c1d333f9ef81c1a5f8e75a6b208cdeb/tests/test_misc.py#L161-L171
    """
    clients.s3_client.delete_bucket_policy(Bucket=bucket)
    clients.s3_client.put_object(Bucket=bucket, Key=key, Body=body)

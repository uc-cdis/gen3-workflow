import json
from unittest.mock import MagicMock, patch

import pytest
import pytest_asyncio
from fastapi import HTTPException

from gen3workflow.aws import clients, ecr
from gen3workflow.config import config
from tests.conftest import (
    TEST_CLIENT_ID,
    TEST_USER_ID,
    TEST_USER_TOKEN,
    make_test_client,
    mock_arborist_request,
)

HEADERS = {"Authorization": f"bearer {TEST_USER_TOKEN}"}
STAGING_REPO = f"gen3-wf-images-staging/{TEST_USER_ID}"
APPROVED_REPO = f"gen3-wf-images-approved/{TEST_USER_ID}"
MANIFEST = json.dumps(
    {
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": {
            "mediaType": "application/vnd.docker.container.image.v1+json",
            "size": 1,
            "digest": "sha256:" + "a" * 64,
        },
        "layers": [],
    }
)


def get_ecr_client(role_arn: str):
    """
    Get an ECR client in the account of the role.
    """
    return ecr.get_ecr_client(role_arn, "us-east-1", TEST_USER_ID)


def push_image(role_arn: str, repo_name: str, tag: str) -> None:
    """
    Create the repo if needed and add an image to it, in the account of the role.
    """
    ecr_client = get_ecr_client(role_arn)
    ecr.get_or_create_repo(ecr_client, repo_name, TEST_USER_ID)
    ecr_client.put_image(repositoryName=repo_name, imageManifest=MANIFEST, imageTag=tag)


@pytest_asyncio.fixture
async def client_without_image_upload():
    """
    Yields an app client that has the image upload feature disabled.
    """
    keys = [
        "IMAGE_UPLOAD_MANAGER_ROLE_ARN",
        "IMAGE_UPLOAD_UPLOADER_ROLE_ARN",
        "IMAGE_UPLOAD_APPROVED_READER_ROLE_ARN",
    ]
    for key in keys:
        original_val = config[key]
        config[key] = ""

    async with make_test_client() as test_client:
        yield test_client

    for key in keys:
        config[key] = original_val


def test_get_repo_name():
    """
    The repo name is derived from the user ID, which must be safe to use in the name.
    """
    assert ecr.get_repo_name("prefix", "abc-1.2_3") == "prefix/abc-1.2_3"
    bad_user_ids = ["a/b", "A", "a*", "../a", "", "a..b", ".a", "a-", "a--b"]
    for bad_user_id in bad_user_ids:
        with pytest.raises(HTTPException) as e:
            ecr.get_repo_name("prefix", bad_user_id)
        assert e.value.status_code == 500, bad_user_id


def test_get_repo_name_length_limit():
    """
    A repo name can have up to 256 characters.
    """
    prefix = "gen3-wf-images-staging"
    max_user_id_length = ecr.MAX_REPO_NAME_LENGTH - len(prefix) - 1
    assert len(ecr.get_repo_name(prefix, "a" * max_user_id_length)) == 256
    with pytest.raises(HTTPException) as e:
        ecr.get_repo_name(prefix, "a" * (max_user_id_length + 1))
    assert e.value.status_code == 500


def test_uploader_session_policy():
    """
    The session policy should only give push and pull access to the specified repo.
    """
    arn = "arn:aws:ecr:us-east-1:111111111111:repository/p/1"
    policy = ecr.get_uploader_session_policy(arn)
    repo_statement, token_statement = policy["Statement"]
    assert repo_statement["Resource"] == arn
    assert "ecr:PutImage" in repo_statement["Action"]
    assert not any(a.startswith("ecr:Create") for a in repo_statement["Action"])
    assert not any(a.startswith("ecr:Delete") for a in repo_statement["Action"])
    assert token_statement == {
        "Effect": "Allow",
        "Action": "ecr:GetAuthorizationToken",
        "Resource": "*",
    }


@pytest.mark.asyncio
async def test_get_credentials(client, access_token_patcher, mock_aws_services):
    """
    Should create the user's repo and return an ECR token for it.
    """
    # this mock allows us to check the function calls later with `assert_called`
    # and `assert_not_called`
    ecr._create_repository = MagicMock(side_effect=ecr._create_repository)

    res = await client.post("/images/credentials", headers=HEADERS)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["repository_uri"].endswith(f"/{STAGING_REPO}")
    assert body["registry"] == body["repository_uri"].split("/")[0]
    assert body["username"] == "AWS"
    assert body["password"]
    assert body["expires_at"]
    ecr._create_repository.assert_called()

    ecr_client = get_ecr_client(config["IMAGE_UPLOAD_MANAGER_ROLE_ARN"])
    repo = ecr_client.describe_repositories(repositoryNames=[STAGING_REPO])[
        "repositories"
    ][0]
    assert repo["repositoryUri"] == body["repository_uri"]
    tags = {
        t["Key"]: t["Value"]
        for t in ecr_client.list_tags_for_resource(resourceArn=repo["repositoryArn"])[
            "tags"
        ]
    }
    assert tags.get("principal_id") == TEST_USER_ID

    # a second call should reuse the existing repo
    ecr._create_repository.reset_mock()
    res = await client.post("/images/credentials/", headers=HEADERS)
    assert res.status_code == 200, res.text
    assert res.json()["repository_uri"] == body["repository_uri"]
    ecr._create_repository.assert_not_called()


@pytest.mark.asyncio
async def test_get_credentials_session(
    client, access_token_patcher, mock_aws_services, trailing_slash
):
    """
    The uploader role should be assumed with a session policy limited to the user's
    repo, and the session should be named after the user.
    """
    with patch.object(
        clients.sts_client, "assume_role", wraps=clients.sts_client.assume_role
    ) as assume_role:
        res = await client.post(
            f"/images/credentials{'/' if trailing_slash else ''}", headers=HEADERS
        )
    assert res.status_code == 200, res.text
    uploader_calls = [
        c.kwargs
        for c in assume_role.call_args_list
        if c.kwargs["RoleArn"] == config["IMAGE_UPLOAD_UPLOADER_ROLE_ARN"]
    ]
    assert len(uploader_calls) == 1
    assert uploader_calls[0]["RoleSessionName"] == f"gen3wf-{TEST_USER_ID}"
    assert uploader_calls[0]["DurationSeconds"] == ecr.SESSION_DURATION_SECONDS
    policy = json.loads(uploader_calls[0]["Policy"])
    assert policy["Statement"][0]["Resource"].endswith(f"repository/{STAGING_REPO}")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access_token_patcher", [{"user_id": "bad/user"}], indirect=True
)
async def test_get_credentials_invalid_user_id(
    client, access_token_patcher, mock_aws_services
):
    """
    Test that a user ID that can't be part of a repo name is rejected.
    """
    res = await client.post("/images/credentials", headers=HEADERS)
    assert res.status_code == 500, res.text


@pytest.mark.asyncio
async def test_list_images(
    client, access_token_patcher, mock_aws_services, trailing_slash
):
    """
    Listing should return the images in both the staging and approved repos.
    """
    push_image(config["IMAGE_UPLOAD_MANAGER_ROLE_ARN"], STAGING_REPO, "stg-tag")
    push_image(
        config["IMAGE_UPLOAD_APPROVED_READER_ROLE_ARN"], APPROVED_REPO, "appr-tag"
    )

    res = await client.get(f"/images{'/' if trailing_slash else ''}", headers=HEADERS)
    assert res.status_code == 200, res.text
    for image in res.json()["images"]:
        assert image.get("repository") in ["staging", "approved"]
        if image["repository"] == "staging":
            assert image.get("repository_uri", "").endswith(f"/{STAGING_REPO}")
            assert image.get("tag") == "stg-tag"
        else:
            assert image.get("repository_uri", "").endswith(f"/{APPROVED_REPO}")
            assert image.get("tag") == "appr-tag"
        assert image.get("image") == f"{image["repository_uri"]}:{image["tag"]}"
        assert image.get("digest", "").startswith("sha256:")
        assert image.get("pushed_at")
        assert image.get("size_bytes")


@pytest.mark.asyncio
async def test_list_images_no_repo(client, access_token_patcher, mock_aws_services):
    """
    A user who has not pushed any image should get an empty list.
    """
    res = await client.get("/images", headers=HEADERS)
    assert res.status_code == 200, res.text
    assert res.json() == {"images": []}


@pytest.mark.asyncio
async def test_delete_image(
    client, access_token_patcher, mock_aws_services, trailing_slash
):
    """
    Test that staging images can be deleted by their owner, but approved images can't.
    """
    manager_role = config["IMAGE_UPLOAD_MANAGER_ROLE_ARN"]
    push_image(manager_role, STAGING_REPO, "v1")
    push_image(manager_role, STAGING_REPO, "v2")
    push_image(config["IMAGE_UPLOAD_APPROVED_READER_ROLE_ARN"], APPROVED_REPO, "v1")

    # delete the v1 image from the staging repo
    res = await client.delete(
        f"/images/v1{'/' if trailing_slash else ''}", headers=HEADERS
    )
    assert res.status_code == 204, res.text

    # the deleted image should be gone from the staging repo, but the differently tagged
    # image in the staging repo and the identically tagged image in the approved repo
    # should not have been deleted
    res = await client.get("/images", headers=HEADERS)
    remaining = {(i["repository"], i["tag"]) for i in res.json()["images"]}
    assert remaining == {("staging", "v2"), ("approved", "v1")}

    # attempting to delete the same image again should return 404 Not Found
    res = await client.delete(
        f"/images/v1{'/' if trailing_slash else ''}", headers=HEADERS
    )
    assert res.status_code == 404, res.text


@pytest.mark.asyncio
async def test_delete_image_no_repo(client, access_token_patcher, mock_aws_services):
    """
    Deleting an image when the user has no repo should return a 404.
    """
    res = await client.delete("/images/v1", headers=HEADERS)
    assert res.status_code == 404, res.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client", [pytest.param({"authorized": False}, id="unauthorized")], indirect=True
)
@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/images/credentials"), ("GET", "/images"), ("DELETE", "/images/v1")],
)
async def test_unauthorized(
    client, access_token_patcher, mock_aws_services, method, path
):
    """
    Users without access to their container images resource should get a 403 from all
    the `images `endpoints.
    """
    res = await client.request(method, path, headers=HEADERS)
    assert res.status_code == 403, res.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access_token_patcher",
    [{"user_id": None, "client_id": TEST_CLIENT_ID}],
    indirect=True,
)
@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/images/credentials"), ("GET", "/images"), ("DELETE", "/images/v1")],
)
async def test_client_tokens_not_supported(
    client, access_token_patcher, mock_aws_services, method, path
):
    """
    Client tokens should get a 403 from all the `images `endpoints even if they have the
    appropriate access, since they are not supported.
    """
    res = await client.request(method, path, headers=HEADERS)
    assert res.status_code == 403, res.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/images/credentials"), ("GET", "/images"), ("DELETE", "/images/v1")],
)
async def test_authorization_resource(
    client, access_token_patcher, mock_aws_services, method, path
):
    """
    The access check resource path should include the user ID.
    """
    await client.request(method, path, headers=HEADERS)
    expected_method = {"POST": "create", "GET": "read", "DELETE": "delete"}[method]
    mock_arborist_request.assert_called_once()
    body = json.loads(mock_arborist_request.call_args_list[0].kwargs["body"])
    assert body["requests"][0]["resource"] == f"/users/{TEST_USER_ID}/container-images"
    assert body["requests"][0]["action"]["method"] == expected_method


@pytest.mark.asyncio
async def test_not_configured(
    access_token_patcher, mock_aws_services, client_without_image_upload
):
    """
    The endpoints return a 401 when the feature is not configured because the app
    falls back to the root s3 endpoint, which returns 401 when a bearer token is used.
    """
    res = await client_without_image_upload.post("/images/credentials", headers=HEADERS)
    assert res.status_code == 401, res.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path", "status_code"),
    [
        ("POST", "/images/credentials", 200),
        ("GET", "/images", 200),
        ("DELETE", "/images/v1", 204),
    ],
)
async def test_debug_stub_mode(
    debug_stub_client, access_token_patcher, method, path, status_code
):
    """
    In debug stub mode, the endpoints should work without any AWS access.
    """
    with patch.object(clients.sts_client, "assume_role") as assume_role:
        res = await debug_stub_client.request(method, path, headers=HEADERS)
    assert res.status_code == status_code, res.text
    assume_role.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "debug_stub_client", [pytest.param({"authorized": False})], indirect=True
)
@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/images/credentials"), ("GET", "/images"), ("DELETE", "/images/v1")],
)
async def test_debug_stub_mode_checks_authorization(
    debug_stub_client, access_token_patcher, method, path
):
    """
    In debug stub mode, an image request the caller is not authorized to make is
    rejected rather than stubbed.
    """
    res = await debug_stub_client.request(method, path, headers=HEADERS)
    assert res.status_code == 403, res.text

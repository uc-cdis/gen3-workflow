"""
Management of the users' container image repos in ECR. See docs/image_upload.md.

The staging and approved repos are in AWS accounts other than the one
Gen3Workflow runs in, so every call goes through a role assumed in the relevant
account:
- manager role (staging account): creates, lists and deletes images in the user repos
- uploader role (staging account): assumed with a session policy scoped to the user's
  own repo, to get the ECR token returned to the user
- reader role (approved account): lists the approved images
"""

import base64
import json
import re

import boto3
from botocore.exceptions import ClientError
from fastapi import HTTPException
from starlette.status import HTTP_500_INTERNAL_SERVER_ERROR

from gen3workflow import logger
from gen3workflow.aws import clients
from gen3workflow.aws.aws_utils import get_tags_for_cost_tracking
from gen3workflow.config import config

# ECR tokens are valid for 12 hours even after the session that requested them
# expires, so a short session is enough. 900 is the minimum allowed by AWS STS.
SESSION_DURATION_SECONDS = 900

# Follows the ECR rules for the parts of a repo name (lowercase alphanumeric
# characters separated by single ".", "_" or "-"), and does not allow "/" so that a
# user ID can never add path segments to the repo name or to the ARN in the session
# policy
VALID_USER_ID_REGEX = re.compile(r"[a-z0-9]+([._-][a-z0-9]+)*")

UPLOADER_ACTIONS = [
    "ecr:BatchCheckLayerAvailability",
    "ecr:GetDownloadUrlForLayer",
    "ecr:BatchGetImage",
    "ecr:PutImage",
    "ecr:InitiateLayerUpload",
    "ecr:UploadLayerPart",
    "ecr:CompleteLayerUpload",
]


def is_image_upload_configured() -> bool:
    """
    Check whether the image upload roles are configured.
    """
    return bool(
        config["IMAGE_UPLOAD_MANAGER_ROLE_ARN"]
        and config["IMAGE_UPLOAD_UPLOADER_ROLE_ARN"]
        and config["IMAGE_UPLOAD_APPROVED_READER_ROLE_ARN"]
    )


def get_repo_name(prefix: str, user_id: str) -> str:
    """
    Get the name of a user's repo: "<prefix>/<user ID>".

    Raises:
        HTTPException: 400 if the user ID can't be used in a repo name, or if the
            repo name would be too long
    """
    repo_name = f"{prefix}/{user_id}"
    if (
        not VALID_USER_ID_REGEX.fullmatch(user_id)
        # ECR repo names can have up to 256 characters - this case should never
        # happen since the length of the prefix is enforced in the config validation
        or len(repo_name) > 256
    ):
        err_msg = f"User ID '{user_id}' can't be used to create an image repository"
        logger.error(err_msg)
        raise HTTPException(HTTP_500_INTERNAL_SERVER_ERROR, err_msg)
    return repo_name


def get_staging_repo_name(user_id: str) -> str:
    """
    Get the name of the user's staging repo.
    """
    return get_repo_name(config["IMAGE_UPLOAD_STAGING_PREFIX"], user_id)


def get_approved_repo_name(user_id: str) -> str:
    """
    Get the name of the user's approved repo.
    """
    return get_repo_name(config["IMAGE_UPLOAD_APPROVED_PREFIX"], user_id)


def get_uploader_session_policy(repo_arn: str) -> dict:
    """
    Get the session policy that restricts the uploader role to a single repo.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": UPLOADER_ACTIONS, "Resource": repo_arn},
            {
                "Effect": "Allow",
                "Action": "ecr:GetAuthorizationToken",
                # ECR does not allow this action to be scoped to a resource
                "Resource": "*",
            },
        ],
    }


def get_ecr_client(
    role_arn: str, region: str, user_id: str, session_policy: dict = None
):
    """
    Get an ECR client that uses a new session of the specified role.
    This one is not included in `clients.py` because the ECR repos are not in the
    AWS account where the app is running, so we need to assume a role and use
    temporary credentials.

    Args:
        role_arn (str): the role to assume
        region (str): the region of the ECR repos
        user_id (str): the user ID the session is for. It is part of the session
            name, so that actions can be attributed to the user in AWS logs
        session_policy (dict): optional session policy further restricting the role

    Returns:
        the ECR client
    """
    kwargs = {
        "RoleArn": role_arn,
        "RoleSessionName": f"gen3wf-{user_id}"[:64],
        "DurationSeconds": SESSION_DURATION_SECONDS,
    }
    if session_policy:
        kwargs["Policy"] = json.dumps(session_policy)
    credentials = clients.sts_client.assume_role(**kwargs)["Credentials"]
    return boto3.client(
        "ecr",
        region_name=region,
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )


def get_manager_client(user_id: str):
    """
    Get an ECR client for the staging account, with the manager role.
    """
    return get_ecr_client(
        config["IMAGE_UPLOAD_MANAGER_ROLE_ARN"],
        config["IMAGE_UPLOAD_STAGING_REGION"],
        user_id,
    )


def get_reader_client(user_id: str):
    """
    Get an ECR client for the approved account, with the reader role.
    """
    return get_ecr_client(
        config["IMAGE_UPLOAD_APPROVED_READER_ROLE_ARN"],
        config["IMAGE_UPLOAD_APPROVED_REGION"],
        user_id,
    )


def create_repository(ecr_client, repo_name, user_id):
    """
    Wrapper around `ecr_client.create_repository` that facilitates unit testing.
    """
    return ecr_client.create_repository(
        repositoryName=repo_name, tags=get_tags_for_cost_tracking(user_id)
    )["repository"]


def get_or_create_repo(ecr_client, repo_name: str, user_id: str) -> dict:
    """
    Get the repo, and create it if it does not exist.
    TODO add lifecycle policy
    TODO only the staging repo is created by gen3-workflow. gen3-workflow could
    add a lifecycle policy to (or even create) the approved repo (then the
    approved account role would not be read-only anymore).

    Args:
        ecr_client: ECR client for the staging account
        repo_name (str): name of the repo
        user_id (str): the user ID the repo belongs to, for cost tracking tags

    Returns:
        dict: the repo as returned by AWS, including "repositoryArn" and
            "repositoryUri"
    """
    try:
        repo = ecr_client.describe_repositories(repositoryNames=[repo_name])[
            "repositories"
        ][0]
    except ClientError as e:
        if e.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
        repo = None

    if not repo:
        logger.info(f"Creating ECR repository '{repo_name}'")
        try:
            repo = create_repository(ecr_client, repo_name, user_id)
        except ClientError as e:
            if e.response["Error"]["Code"] != "RepositoryAlreadyExistsException":
                raise
            # another request created the repo in the meantime
            repo = ecr_client.describe_repositories(repositoryNames=[repo_name])[
                "repositories"
            ][0]

    assert (
        "repositoryArn" in repo and "repositoryUri" in repo
    ), f"Invalid repo value: {repo}"
    return repo


def get_registry_token(repo_arn: str, user_id: str) -> dict:
    """
    Get an ECR registry token that can only be used on the specified repo. The token
    is requested through a short session of the uploader role, but remains valid for
    its own duration (fixed at 12 hours) after the session expires.

    Args:
        repo_arn (str): the repo the token is for
        user_id (str): the user the token is for

    Returns:
        dict: the registry, the username and password to log in with, and the
            expiration of the token as an ISO 8601 string
    """
    ecr_client = get_ecr_client(
        config["IMAGE_UPLOAD_UPLOADER_ROLE_ARN"],
        config["IMAGE_UPLOAD_STAGING_REGION"],
        user_id,
        session_policy=get_uploader_session_policy(repo_arn),
    )
    # always get the first `authorizationData` value; historically
    # `get_authorization_token` could return more items but it's not the case anymore
    auth_data = ecr_client.get_authorization_token()["authorizationData"][0]
    username, password = (
        base64.b64decode(auth_data["authorizationToken"]).decode().split(":", 1)
    )
    return {
        "registry": auth_data["proxyEndpoint"].removeprefix("https://"),
        "username": username,
        "password": password,
        "expires_at": auth_data["expiresAt"].isoformat(),
    }


def list_images(ecr_client, repo_name: str, kind: str) -> list:
    """
    List the tagged images of a repo.

    Args:
        ecr_client: ECR client for the account the repo is in
        repo_name (str): name of the repo
        kind (str): "staging" or "approved"

    Returns:
        list: one entry per image tag. Empty if the repo does not exist
    """
    try:
        repo = ecr_client.describe_repositories(repositoryNames=[repo_name])[
            "repositories"
        ][0]
    except ClientError as e:
        if e.response["Error"]["Code"] == "RepositoryNotFoundException":
            return []
        raise

    pages = ecr_client.get_paginator("describe_images").paginate(
        repositoryName=repo_name
    )

    return [
        {
            "repository": kind,
            "image": f"{repo.get('repositoryUri')}:{tag}",
            "repository_uri": repo.get("repositoryUri"),
            "tag": tag,
            "digest": detail.get("imageDigest"),
            "pushed_at": detail["imagePushedAt"].isoformat(),
            "size_bytes": detail.get("imageSizeInBytes"),
            # TODO is there a way to get the scan status?
            # "scan_status": ""
        }
        for page in pages
        for detail in page.get("imageDetails", {})
        for tag in detail.get("imageTags", [])
    ]


def delete_image(ecr_client, repo_name: str, tag: str) -> bool:
    """
    Delete an image tag from a repo.

    Args:
        ecr_client: ECR client for the staging account
        repo_name (str): name of the repo
        tag (str): the tag to delete

    Returns:
        bool: False if the repo or the tag does not exist, True otherwise

    Raises:
        RuntimeError: if AWS failed to delete the image for another reason
    """
    try:
        res = ecr_client.batch_delete_image(
            repositoryName=repo_name, imageIds=[{"imageTag": tag}]
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "RepositoryNotFoundException":
            return False
        raise
    failures = res.get("failures", [])
    if any(f["failureCode"] != "ImageNotFound" for f in failures):
        err_msg = f"Unable to delete image '{repo_name}:{tag}': {failures}"
        logger.error(err_msg)
        raise Exception(err_msg)
    return not failures

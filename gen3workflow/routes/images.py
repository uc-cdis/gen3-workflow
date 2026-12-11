import asyncio

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import APIRouter, Depends, HTTPException
from starlette.status import (
    HTTP_200_OK,
    HTTP_204_NO_CONTENT,
    HTTP_403_FORBIDDEN,
    HTTP_404_NOT_FOUND,
    HTTP_500_INTERNAL_SERVER_ERROR,
)

from gen3workflow import logger
from gen3workflow.auth import Auth
from gen3workflow.aws import ecr

router = APIRouter(prefix="/images")


async def authorize_image_request(auth: Auth, method: str) -> str:
    """
    Check that the caller is a user who has access to their own container images.

    Args:
        auth (Auth): the request's auth instance
        method (str): the Arborist method required: "create", "read" or "delete"

    Returns:
        str: the user ID

    Raises:
        HTTPException: 403 if the caller is a client, or lacks the access
    """
    user_id, _, is_client = await auth.get_principal()
    if is_client:
        err_msg = "Images endpoints are not supported for client tokens"
        logger.error(f"{err_msg}: client '{user_id}'")
        raise HTTPException(HTTP_403_FORBIDDEN, err_msg)
    await auth.authorize(method, [f"/users/{user_id}/container-images"])
    return user_id


def raise_aws_error(e: Exception, action: str) -> None:
    """
    Log an AWS error and raise a generic 500 error that doesn't expose AWS details.
    """
    logger.error(f"Error while trying to {action}: {e}", exc_info=True)
    raise HTTPException(HTTP_500_INTERNAL_SERVER_ERROR, f"Unable to {action}")


@router.post("/credentials", status_code=HTTP_200_OK)
@router.post("/credentials/", status_code=HTTP_200_OK, include_in_schema=False)
async def get_image_credentials(auth=Depends(Auth)) -> dict:
    """
    Get the credentials to push images to the current user's staging repository.
    The repository is created if it does not exist yet. The credentials are an ECR
    registry token: use the returned "username" and "password" to `docker login` to
    the returned "registry".
    """
    user_id = await authorize_image_request(auth, "create")
    repo_name = ecr.get_staging_repo_name(user_id)
    logger.info(f"User '{user_id}' requesting credentials for repo '{repo_name}'")

    def get_credentials() -> dict:
        manager_client = ecr.get_manager_client(user_id)
        repo = ecr.get_or_create_repo(manager_client, repo_name, user_id)
        token = ecr.get_registry_token(repo["repositoryArn"], user_id)
        return {"repository_uri": repo["repositoryUri"], **token}

    try:
        # run blocking boto calls in threads
        return await asyncio.to_thread(get_credentials)
    except (ClientError, BotoCoreError) as e:
        err_msg = "Unable to get image repository credentials"
        logger.error(f"{err_msg}: {e}", exc_info=True)
        raise HTTPException(HTTP_500_INTERNAL_SERVER_ERROR, err_msg)


@router.get("", status_code=HTTP_200_OK)
@router.get("/", status_code=HTTP_200_OK, include_in_schema=False)
async def list_images(auth=Depends(Auth)) -> dict:
    """
    List the images in the current user's staging and approved repositories. Only
    approved images can be used to run tasks.
    """
    # TODO: maybe also list the whitelisted images (`TASK_IMAGE_WHITELIST`), such
    # as the images from the public approved ECR repo, so this returns all the
    # images the user can run
    user_id = await authorize_image_request(auth, "read")
    logger.info(f"User '{user_id}' listing their container images")
    staging_repo = ecr.get_staging_repo_name(user_id)
    approved_repo = ecr.get_approved_repo_name(user_id)

    def list_staging() -> list:
        return ecr.list_images(ecr.get_manager_client(user_id), staging_repo, "staging")

    def list_approved() -> list:
        return ecr.list_images(
            ecr.get_reader_client(user_id), approved_repo, "approved"
        )

    try:
        # run blocking boto calls in threads
        staging, approved = await asyncio.gather(
            asyncio.to_thread(list_staging), asyncio.to_thread(list_approved)
        )
    except (ClientError, BotoCoreError) as e:
        err_msg = "Unable to list images"
        logger.error(f"{err_msg}: {e}", exc_info=True)
        raise HTTPException(HTTP_500_INTERNAL_SERVER_ERROR, err_msg)
    return {"images": staging + approved}


@router.delete("/{tag}", status_code=HTTP_204_NO_CONTENT)
@router.delete("/{tag}/", status_code=HTTP_204_NO_CONTENT, include_in_schema=False)
async def delete_image(tag: str, auth=Depends(Auth)) -> None:
    """
    Delete an image from the current user's staging repository. Approved images
    can't be deleted.
    """
    user_id = await authorize_image_request(auth, "delete")
    repo_name = ecr.get_staging_repo_name(user_id)
    logger.info(f"User '{user_id}' deleting image '{repo_name}:{tag}'")

    def delete() -> bool:
        return ecr.delete_image(ecr.get_manager_client(user_id), repo_name, tag)

    try:
        # run blocking boto calls in threads
        deleted = await asyncio.to_thread(delete)
    except (ClientError, BotoCoreError, RuntimeError) as e:
        err_msg = f"Unable to delete image '{repo_name}:{tag}'"
        logger.error(f"{err_msg}: {e}", exc_info=True)
        raise HTTPException(HTTP_500_INTERNAL_SERVER_ERROR, err_msg)
    if not deleted:
        raise HTTPException(HTTP_404_NOT_FOUND, "Image not found")

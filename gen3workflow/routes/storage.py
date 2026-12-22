from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from gen3authz.client.arborist.errors import ArboristError
from starlette.status import (
    HTTP_200_OK,
    HTTP_202_ACCEPTED,
    HTTP_204_NO_CONTENT,
    HTTP_404_NOT_FOUND,
)

from gen3workflow import logger
from gen3workflow.auth import Auth
from gen3workflow.aws import s3_files
from gen3workflow.aws.bucket import cleanup_user_bucket, create_user_bucket
from gen3workflow.config import config

router = APIRouter(prefix="/storage")


@router.get("/setup", status_code=HTTP_200_OK)
@router.get("/setup/", status_code=HTTP_200_OK, include_in_schema=False)
async def storage_setup(background_tasks: BackgroundTasks, auth=Depends(Auth)) -> dict:
    """
    Return details about the current user's storage setup.
    This endpoint also serves as a mandatory "first time setup" for the user's bucket
    and authz.
    """
    principal_id, username, is_client = await auth.get_principal()
    logger.info(
        f"{'Client' if is_client else 'User'} '{principal_id}' setting up their own storage"
    )

    # only users with access to create tasks should be able to setup their storage
    await auth.authorize("create", ["/services/workflow/gen3-workflow/tasks"])

    bucket_name = await create_user_bucket(principal_id)
    bucket_prefix = "ga4gh-tes"
    bucket_region = config["USER_BUCKETS_REGION"]

    storage_info = {
        "bucket": bucket_name,
        "workdir": f"s3://{bucket_name}/{bucket_prefix}",
        "region": bucket_region,
    }

    if config["ENABLE_S3_FILES"]:
        # Create S3 Files Filesystem if not exists
        fs_id, is_new = s3_files.setup_s3_filesystem(bucket_name, principal_id)

        if is_new:
            # NOTE: To avoid blocking `/storage/setup` call, setting s3 filesystem just returns
            # the filesystem id and continues with the rest of the steps asynchronously
            background_tasks.add_task(s3_files.provision_mount_targets, fs_id)

        storage_info["s3files_filesystem_id"] = fs_id
        # TODO: Tracked in ticket -- https://ctds-planx.atlassian.net/browse/MIDRC-1321
        # TODO: maybe this should check the file system status, and if there is an error,
        # log the status and statusMessage - but not return the details to the user.
        # If misconfigured, clear the cache and set it up again. If still misconfigured
        # after 1h(?), delete it and recreate it.
        # filesystem_status = s3_files.get_s3files_setup_status(fs_id)
        # storage_info["status"] = filesystem_status

    try:
        await auth.grant_user_access_to_their_own_data(
            username=username, principal_id=principal_id, is_client=is_client
        )
    except ArboristError as e:
        logger.error(e.message)
        raise HTTPException(e.code, e.message)

    return storage_info


@router.delete("/user-bucket", status_code=HTTP_202_ACCEPTED)
@router.delete("/user-bucket/", status_code=HTTP_202_ACCEPTED, include_in_schema=False)
async def delete_user_bucket(auth=Depends(Auth)) -> None:
    """
    Delete the current user's S3 bucket

    Note:
    Amazon S3 processes bucket deletion asynchronously. The bucket may
    remain visible for a short period until deletion fully propagates.
    """
    principal_id = await authorize_own_storage_deletion(auth)
    logger.info(f"User/client '{principal_id}' deleting their storage bucket")
    deleted_bucket_name = cleanup_user_bucket(principal_id, delete_bucket=True)

    if not deleted_bucket_name:
        raise HTTPException(
            HTTP_404_NOT_FOUND, "Deletion failed: No user bucket found."
        )

    logger.info(
        f"Bucket '{deleted_bucket_name}' for user/client '{principal_id}' scheduled for deletion"
    )

    return {
        "message": "Bucket deletion initiated.",
        "bucket": deleted_bucket_name,
        "details": (
            "Amazon S3 processes bucket deletion asynchronously. "
            "The bucket may remain visible for a short period until "
            "deletion fully propagates across AWS."
        ),
    }


@router.delete("/user-bucket/objects", status_code=HTTP_204_NO_CONTENT)
@router.delete(
    "/user-bucket/objects/", status_code=HTTP_204_NO_CONTENT, include_in_schema=False
)
async def empty_user_bucket(auth=Depends(Auth)) -> None:
    """
    Deletes all the objects from current user's S3 bucket
    """
    principal_id = await authorize_own_storage_deletion(auth)
    logger.info(f"User/client '{principal_id}' emptying their storage bucket")
    deleted_bucket_name = cleanup_user_bucket(principal_id, delete_bucket=False)

    if not deleted_bucket_name:
        raise HTTPException(
            HTTP_404_NOT_FOUND, "Deletion failed: No user bucket found."
        )

    logger.info(
        f"All objects removed from bucket '{deleted_bucket_name}' for user/client '{principal_id}'"
    )


async def authorize_own_storage_deletion(auth: Auth) -> str:
    """
    Check the caller may delete from their own storage.

    Args:
        auth (Auth): the request's auth instance

    Returns:
        str: the caller's user ID
    """
    principal_id, _, _ = await auth.get_principal()
    await auth.authorize(
        "delete", [f"/services/workflow/gen3-workflow/storage/{principal_id}"]
    )
    return principal_id

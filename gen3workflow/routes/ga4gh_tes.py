"""
Any incoming API calls that match the GA4GH TES spec are redirected to the configured TES server, after preliminary steps such as authorization checks.

GA4GH TES spec:
https://editor.swagger.io/?url=https://raw.githubusercontent.com/ga4gh/task-execution-schemas/develop/openapi/task_execution_service.openapi.yaml
"""

import json
import re
from datetime import datetime, timedelta, timezone

from dateutil import parser
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from gen3authz.client.arborist.errors import ArboristError
from starlette.status import (
    HTTP_200_OK,
    HTTP_400_BAD_REQUEST,
    HTTP_401_UNAUTHORIZED,
    HTTP_403_FORBIDDEN,
)

from gen3workflow import logger
from gen3workflow.auth import Auth
from gen3workflow.aws import aws_utils
from gen3workflow.aws.bucket import get_or_create_funnel_bucket_role
from gen3workflow.config import config
from gen3workflow.redaction import redact_secrets
from gen3workflow.routes.utils import make_tes_server_request

router = APIRouter(prefix="/ga4gh/tes/v1")

# Funnel's default page size when none is provided
TES_SERVER_DEFAULT_PAGE_SIZE = 256
# returned by Funnel when a response exceeds its gRPC max message size (4MB by default)
GRPC_MESSAGE_TOO_LARGE_ERROR = "received message larger than max"


RESERVED_TAGS = {
    "_AUTHZ",
    "_FUNNEL_WORKER_ROLE_ARN",
    "_WORKER_SA",
    "_NODE_SELECTOR",
    "_TOLERATIONS",
}


TAGS_HIDDEN_FROM_USER = RESERVED_TAGS.copy()
TAGS_HIDDEN_FROM_USER.remove("_AUTHZ")


def get_authz_string_for_user(principal_id: str) -> str:
    """
    Get the authz_resource string for a user
    """
    return f"/services/workflow/gen3-workflow/tasks/{principal_id}/TASK_ID_PLACEHOLDER"


async def get_request_body(request: Request) -> dict:
    """
    Extract the body from a FastAPI request
    """
    # read body as bytes, then decode it as string if necessary
    body_bytes = await request.body()
    try:
        body = body_bytes.decode()
    except UnicodeDecodeError:
        body = str(body_bytes)  # in case of binary data

    try:
        return json.loads(body)
    except json.JSONDecodeError as e:
        err_msg = f"Invalid JSON in request body: {e.msg}"
        logger.error(err_msg)
        raise HTTPException(HTTP_400_BAD_REQUEST, err_msg)


@router.get("/service-info", status_code=HTTP_200_OK)
@router.get("/service-info/", status_code=HTTP_200_OK, include_in_schema=False)
async def service_info(request: Request, auth=Depends(Auth)) -> dict:
    """
    Get details about the GA4GH TES server
    """
    principal_id = await auth.get_principal_id()
    logger.info(f"User/client '{principal_id}' getting TES service info")

    url = f"{config['TES_SERVER_URL']}/service-info"
    res = await make_tes_server_request(request.app.async_client, "get", url)
    return res.json()


def get_non_allowed_images(images: set, username: str) -> set:
    """
    Returns a set of images that do not match any whitelisted patterns.

    Parameters:
    - images (set): Set of images to check.
    - username (str): Username to substitute in the whitelisted patterns.

    Returns:
    - set: Set of images not allowed based on whitelisted patterns.
    """

    def _image_to_regex(image: str) -> str:
        r"""
        Update a whitelisted image to a regex: replace {username} with the actual username,
        replace `*` with `.*` to match any sequence of characters, and replace `:.*` with
        `(:.+|\Z)` so that "myimage" is accepted if "myimage:*" is in the whitelist.
        """
        # TODO: I think the ECR repos have escaped usernames
        image = image.replace("{username}", username)
        image = image.replace("*", ".*")
        image = image.replace(":.*", "(:.+|\\Z)")
        return image

    whitelisted_images_regex = {
        _image_to_regex(image) for image in config["TASK_IMAGE_WHITELIST"]
    }

    # Add the image to non_allowed_images if it does not match any pattern in whitelisted_images_regex
    non_allowed_images = {
        image
        for image in images
        if not any(
            re.match(f"^{pattern}$", image) for pattern in whitelisted_images_regex
        )
    }

    # Returns a set of all the images that are not from the list of whitelisted images.
    return non_allowed_images


@router.post("/tasks", status_code=HTTP_200_OK)
@router.post("/tasks/", status_code=HTTP_200_OK, include_in_schema=False)
async def create_task(request: Request, auth=Depends(Auth)) -> dict:
    """
    Create a GA4GH TES task
    """
    await auth.authorize("create", ["/services/workflow/gen3-workflow/tasks"])

    body = await get_request_body(request)
    if config["APP_DEBUG"]:
        logger.debug(
            f"Incoming task creation request body: {json.dumps(redact_secrets(body))}"
        )

    # add the `_AUTHZ` tag to the task, so access can be checked by the other endpoints
    principal_id, username, is_client = await auth.get_principal()
    logger.info(
        f"{'Client' if is_client else 'User'} '{principal_id}' creating TES task"
    )

    # Fetch the list of images from request body as a set
    images_from_request = {
        executor["image"]
        for executor in body.get("executors", [])
        if "image" in executor
    }

    invalid_images = get_non_allowed_images(images_from_request, username)
    if invalid_images:
        err_msg = f"The specified images are not allowed: {list(invalid_images)}"
        logger.error(f"{err_msg}. Allowed images: {config['TASK_IMAGE_WHITELIST']}")
        raise HTTPException(HTTP_403_FORBIDDEN, err_msg)

    # Add internal tags
    if not body.get("tags"):
        body["tags"] = {}
    if type(body["tags"]) != dict:
        err_msg = f"Tags should be a dictionary (tag name -> tag value mapping). Received type {type(body['tags'])}: {body["tags"]}"
        logger.error(err_msg)
        raise HTTPException(HTTP_400_BAD_REQUEST, err_msg)
    task_tags = set(t.lower() for t in body["tags"])
    conflicts = task_tags & {tag.lower() for tag in RESERVED_TAGS}
    if conflicts:
        err_msg = (
            f"Tags {conflicts} are reserved for internal use only and cannot be used."
        )
        logger.error(err_msg)
        raise HTTPException(HTTP_400_BAD_REQUEST, err_msg)
    authz_resource = get_authz_string_for_user(principal_id)
    body["tags"]["_AUTHZ"] = authz_resource

    # TODO add _IMAGE_PULL_POLICY tag to user docs (MIDRC-1255)
    image_pull_policy = str(
        body["tags"].get(
            "_IMAGE_PULL_POLICY", body["tags"].get("_image_pull_policy", "")
        )
    )
    if image_pull_policy:
        allowed_image_pull_policies = ["Always", "IfNotPresent"]
        if image_pull_policy in allowed_image_pull_policies:
            body["tags"]["_IMAGE_PULL_POLICY"] = image_pull_policy
        else:
            # NOTE: the default is defined in Funnel, not Gen3-Workflow
            err_msg = f"_IMAGE_PULL_POLICY must be one of {allowed_image_pull_policies} (default: Always)"
            logger.error(err_msg)
            raise HTTPException(HTTP_400_BAD_REQUEST, err_msg)

    if config["EKS_CLUSTER_NAME"] and not config["ENABLE_S3_FILES"]:
        # Funnel only needs this SA when using Mountpoint S3 with "authenticationSource: pod".
        # We assume that's not the case when S3 Files is enabled.
        body["tags"]["_FUNNEL_WORKER_ROLE_ARN"] = get_or_create_funnel_bucket_role(
            principal_id
        )
        body["tags"]["_WORKER_SA"] = aws_utils.get_worker_sa_name(principal_id)

    if config["ENABLE_OPTIMIZED_NODE_SCHEDULING"]:
        is_gpu_task = str(body["tags"].get("_GPU", body["tags"].get("_gpu", "")))
        if is_gpu_task.lower() in ("yes", "y", "true", "t", "1"):
            # Note: this is not made configurable because it will be replaced by per-user nodepools
            # in the near future to support cost-tracking
            body["tags"]["_NODE_SELECTOR"] = "role:gpu"
            body["tags"][
                "_TOLERATIONS"
            ] = "Key:nvidia.com/gpu,Operator:Equal,Value:present,Effect:NoSchedule"
        else:
            # body["tags"]["_NODE_SELECTOR"] = "role:workflow"
            # body["tags"][
            #     "_TOLERATIONS"
            # ] = "Key:role,Operator:Equal,Value:workflow,Effect:NoSchedule"
            logger.info("Temp fix: no node selector and tolerations")  # TODO

    body["tags"] = dict(sorted(body["tags"].items()))

    if config["APP_DEBUG"]:
        logger.debug(
            f"Outgoing task creation request body: {json.dumps(redact_secrets(body))}"
        )
    url = f"{config['TES_SERVER_URL']}/tasks"
    res = await make_tes_server_request(
        request.app.async_client,
        "post",
        url,
        json=body,
        headers={"Authorization": f"bearer {auth.bearer_token.credentials}"},
    )

    request.app.metrics.add_task_created(status_code=HTTP_200_OK)

    return res.json()


def process_task_outputs(principal_id, body: dict) -> dict:
    """
    Call `are_outputs_ready` and process the result: update the task's `state` if needed, and add
    any detailed logs to the `system_logs` returned to the user.
    """
    # NOTE: we use `body["logs"][-1]` here because the last set of logs represents the last
    # retry (see GA4GH TES spec)
    if not body.get("logs"):
        body["logs"] = [{}]
    task_logs = body["logs"][-1]

    if body["state"] != "COMPLETE" or not task_logs.get("outputs"):
        return body

    task_len = (
        datetime.now(timezone.utc) - parser.parse(task_logs["end_time"])
        if task_logs.get("end_time")
        else timedelta(0)
    )
    if task_len > timedelta(hours=config["SKIP_CHECK_TASK_OUTPUTS_HOURS"]):
        logger.debug(
            f"Task '{body.get('id')}' completed more than {config['SKIP_CHECK_TASK_OUTPUTS_HOURS']} hours ago: assuming outputs are ready"
        )
        return body

    ready, logs = aws_utils.are_outputs_ready(
        principal_id, body.get("id"), task_logs["outputs"]
    )
    if not ready:
        if task_len > timedelta(hours=config["GIVE_UP_CHECK_TASK_OUTPUTS_HOURS"]):
            msg = f"{datetime.now(timezone.utc)}: task completed more than {config['GIVE_UP_CHECK_TASK_OUTPUTS_HOURS']} hours ago but outputs are still not ready: marking as failed"
            body["state"] = "SYSTEM_ERROR"
        else:
            msg = (
                f"{datetime.now(timezone.utc)}: waiting for outputs to be available..."
            )
            body["state"] = "RUNNING"
    else:
        msg = f"{datetime.now(timezone.utc)}: all outputs are available; task complete"

    if not task_logs.get("system_logs"):
        body["logs"][-1]["system_logs"] = []
    body["logs"][-1]["system_logs"].extend(logs)
    body["logs"][-1]["system_logs"].append(msg)
    return body


def get_tes_server_view(requested_view: str) -> str:
    """
    Get the view to use when making get/list requests to the TES server. We need the _AUTHZ tag
    in order to check whether users have access, and the "MINIMAL" view does not include tags,
    so the view is at least "BASIC". "FULL" is only used when requested, since it includes logs
    and can make the TES server's response much larger.

    Args:
        requested_view (str): view requested by the user (FULL, MINIMAL, BASIC or None)
    Returns:
        str: view to use when making requests to the TES server
    """
    return "FULL" if requested_view == "FULL" else "BASIC"


def apply_view_to_task(view: str, task: dict) -> dict:
    """
    The view used when making get/list requests to the TES server is at least "BASIC" (see
    `get_tes_server_view`), because we need to get the _AUTHZ tag in order to check whether
    users have access. This function applies the view that was originally requested by removing
    fields according to the TES spec.

    Args:
        view (str): view to apply (FULL, MINIMAL or BASIC). If None, MINIMAL is applied.
        task (dict): TES task
    Returns:
        dict: TES task with applied view
    """
    if not view or view == "MINIMAL":
        return {"id": task.get("id"), "state": task.get("state")}

    # Eliminate fields not exposed to the end user
    for field in TAGS_HIDDEN_FROM_USER:
        if field in task.get("tags", {}):
            del task["tags"][field]

    if view == "FULL":
        return task

    # otherwise, view == BASIC
    for i in range(len(task.get("executors", []))):
        task["executors"][i].pop("stderr", None)
        task["executors"][i].pop("stdout", None)
    for i in range(len(task.get("inputs", []))):
        task["inputs"][i].pop("content", None)
    for i in range(len(task.get("logs", []))):
        task["logs"][i].pop("system_logs", None)

    return task


async def list_tes_server_tasks(async_client, query_params: list) -> dict:
    """
    List tasks from the TES server. If the response is too large for the TES server's gRPC
    message size limit, retry with a smaller page size. The TES server then returns a
    `next_page_token` the client can use to get the remaining tasks.

    Args:
        async_client: HTTP client
        query_params (list): list of (key, value) query parameters
    Returns:
        dict: TES server response
    """
    url = f"{config['TES_SERVER_URL']}/tasks"
    page_size = next(
        (v for k, v in query_params if k == "page_size"),
        TES_SERVER_DEFAULT_PAGE_SIZE,
    )
    other_params = [(k, v) for k, v in query_params if k != "page_size"]
    params = query_params
    while True:
        try:
            res = await make_tes_server_request(async_client, "get", url, params=params)
            return res.json()
        except HTTPException as e:
            if GRPC_MESSAGE_TOO_LARGE_ERROR not in str(e.detail):
                raise
            # the TES server accepted `page_size`, so it is a valid integer
            page_size = int(page_size) // 2
            if page_size < 1:
                raise
            logger.warning(
                f"TES server response too large; retrying with page_size={page_size}"
            )
            params = other_params + [("page_size", page_size)]


@router.get("/tasks", status_code=HTTP_200_OK)
@router.get("/tasks/", status_code=HTTP_200_OK, include_in_schema=False)
async def list_tasks(
    request: Request,
    auth=Depends(Auth),
    all: str = Query(
        None,
        description=(
            "If present, retrieves all the TES tasks you may have access to, instead of just your own."
            " Default: false (not present)."
            " This is a flag parameter, no value is needed."
        ),
    ),
) -> dict:
    """
    List the user's GA4GH TES tasks.

    Pages may contain fewer tasks than `page_size`. Use `next_page_token`, when present, to get
    the next page.
    """
    principal_id = await auth.get_principal_id()
    logger.info(f"User/client '{principal_id}' listing TES tasks")

    supported_params = {
        "name_prefix",
        "state",
        "tag_key",
        "tag_value",
        "page_size",
        "page_token",
        "view",
    }

    # keep only supported params, preserving repeated keys like tag_key/tag_value.
    requested_view = None
    query_params = []
    for k, v in request.query_params.multi_items():
        if k not in supported_params:
            continue
        if k == "view":
            if requested_view is not None:
                message = f"Only one 'view' parameter is allowed. Found '{requested_view}' and '{v}'"
                logger.error(message)
                raise HTTPException(status_code=400, detail=message)
            requested_view = v
        else:
            query_params.append((k, v))

    query_params.append(("view", get_tes_server_view(requested_view)))

    if all is None:
        query_params.append(("tag_key", "_AUTHZ"))
        if not principal_id:
            err_msg = "Login required when parameter 'all' is not used"
            logger.error(err_msg)
            raise HTTPException(HTTP_401_UNAUTHORIZED, err_msg)
        authz_resource = get_authz_string_for_user(principal_id)
        query_params.append(("tag_value", authz_resource))

    listed_tasks = await list_tes_server_tasks(request.app.async_client, query_params)

    # get all the tasks' authz resource paths, replacing the task ID placeholder with the actual ID
    all_resource_paths = set()
    for task in listed_tasks.get("tasks", []):
        if task.get("tags", {}).get("_AUTHZ"):
            task["tags"]["_AUTHZ"] = task["tags"]["_AUTHZ"].replace(
                "TASK_ID_PLACEHOLDER", task.get("id")
            )
            all_resource_paths.add(task["tags"]["_AUTHZ"])

    # ask arborist which resource paths the current user has access to.
    # `user_access` format: { <resource path>: True if user has access, False otherwise }
    try:
        user_access = await auth.arborist_client.can_user_access_resources(
            jwt=auth.get_access_token(),
            resources={
                r: {"service": "gen3-workflow", "method": "read"}
                for r in all_resource_paths
            },
            aud=config["VALID_AUTHZ_AUDIENCE"],
        )
    except ArboristError as e:
        logger.error(e.message)
        raise HTTPException(e.code, e.message)

    # filter out tasks the current user does not have access to
    # this should be redundant if all is None but is included in case server-side filtering fails
    listed_tasks["tasks"] = [
        apply_view_to_task(requested_view, process_task_outputs(principal_id, task))
        for task in listed_tasks.get("tasks", [])
        if user_access.get(task.get("tags", {}).get("_AUTHZ"))
    ]

    return redact_secrets(listed_tasks)


@router.get("/tasks/{task_id}", status_code=HTTP_200_OK)
@router.get("/tasks/{task_id}/", status_code=HTTP_200_OK, include_in_schema=False)
async def get_task(request: Request, task_id: str, auth=Depends(Auth)) -> dict:
    """
    Get a GA4GH TES task
    """
    principal_id = await auth.get_principal_id()
    logger.info(f"User/client '{principal_id}' getting TES task '{task_id}'")

    supported_params = {"view"}
    query_params = {
        k: v for k, v in dict(request.query_params).items() if k in supported_params
    }

    requested_view = query_params.get("view")
    query_params["view"] = get_tes_server_view(requested_view)

    url = f"{config['TES_SERVER_URL']}/tasks/{task_id}"
    res = await make_tes_server_request(
        request.app.async_client, "get", url, params=query_params
    )

    # check if this user has access to see this task
    body = res.json()
    authz_path = body.get("tags", {}).get("_AUTHZ")
    if not authz_path:
        err_msg = "No authz tag in task body"
        logger.error(f"{err_msg}: {redact_secrets(body)}")
        raise HTTPException(HTTP_403_FORBIDDEN, err_msg)
    body["tags"]["_AUTHZ"] = authz_path.replace("TASK_ID_PLACEHOLDER", task_id)
    await auth.authorize("read", [body["tags"]["_AUTHZ"]])

    return redact_secrets(
        apply_view_to_task(requested_view, process_task_outputs(principal_id, body))
    )


@router.post("/tasks/{task_id}:cancel", status_code=HTTP_200_OK)
@router.post(
    "/tasks/{task_id}/:cancel", status_code=HTTP_200_OK, include_in_schema=False
)
async def cancel_task(request: Request, task_id: str, auth=Depends(Auth)) -> dict:
    """
    Cancel a GA4GH TES task
    """
    principal_id = await auth.get_principal_id()
    logger.info(f"User/client '{principal_id}' canceling TES task '{task_id}'")

    # check if this user has access to delete this task
    url = f"{config['TES_SERVER_URL']}/tasks/{task_id}?view=FULL"
    res = await make_tes_server_request(request.app.async_client, "get", url)
    body = res.json()
    authz_path = body.get("tags", {}).get("_AUTHZ")
    if not authz_path:
        err_msg = "No authz tag in task body"
        logger.error(f"{err_msg}: {redact_secrets(body)}")
        raise HTTPException(HTTP_403_FORBIDDEN, err_msg)
    authz_path = authz_path.replace("TASK_ID_PLACEHOLDER", task_id)
    await auth.authorize("delete", [authz_path])

    # the user has access: delete the task
    url = f"{config['TES_SERVER_URL']}/tasks/{task_id}:cancel"
    res = await make_tes_server_request(request.app.async_client, "post", url)

    return res.json()

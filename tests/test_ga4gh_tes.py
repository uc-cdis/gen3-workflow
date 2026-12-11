import json
from unittest.mock import patch
from urllib.parse import parse_qsl

import pytest

from gen3workflow.config import config
from gen3workflow.routes.ga4gh_tes import (
    get_authz_string_for_user,
    get_non_allowed_images,
)
from tests.conftest import (
    TEST_CLIENT_ID,
    TEST_USER_ID,
    TEST_USER_TOKEN,
    VALID_AUD_STR,
    get_debug_stub_warnings,
    mock_arborist_request,
    mock_tes_server_request,
    mock_tes_server_with_max_page_size,
    remove_bucket_policy_and_put_object,
)

WHITELISTED_REPO_PREFIX = (
    "111111111111.dkr.ecr.us-east-1.amazonaws.com/gen3-wf-images-approved"
)


client_parameters = [
    pytest.param({"authorized": True, "tes_resp_code": 200}, id="success"),
    pytest.param({"authorized": False, "tes_resp_code": 200}, id="unauthorized"),
    pytest.param({"authorized": True, "tes_resp_code": 500}, id="TES failure"),
    pytest.param(
        {"authorized": False, "tes_resp_code": 500}, id="unauthorized + TES failure"
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client",
    [
        pytest.param({"tes_resp_code": 200}, id="success"),
        pytest.param({"tes_resp_code": 500}, id="TES failure"),
    ],
    indirect=True,
)
async def test_service_info_endpoint(client, trailing_slash):
    """
    Calls to `GET /ga4gh/tes/v1/service-info` should be forwarded to the TES server.
    When the TES server returns an error, gen3-workflow should return it as well.
    """
    res = await client.get(f"/ga4gh/tes/v1/service-info{'/' if trailing_slash else ''}")
    assert res.status_code == client.tes_resp_code, res.text
    if client.tes_resp_code == 500:
        assert res.json() == {"detail": "TES server error"}


@pytest.mark.asyncio
@pytest.mark.parametrize("client", client_parameters, indirect=True)
@pytest.mark.parametrize("view", ["BASIC", "MINIMAL", "FULL", None])
async def test_get_task(client, access_token_patcher, view, trailing_slash):
    """
    Calls to `GET /ga4gh/tes/v1/tasks/<task ID>` should be forwarded to the TES server, and any
    unsupported query params should be filtered out. If the user is not authorized, we should get
    a 403 error.
    When the TES server returns an error, gen3-workflow should return it as well.
    """
    url = f"/ga4gh/tes/v1/tasks/123{'/' if trailing_slash else ''}?unsupported_param=value"
    if view:
        url += f"&view={view}"
    res = await client.get(url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"})

    # the call to the TES server has at least `view=BASIC` so we get the _AUTHZ tag
    mock_tes_server_request.assert_called_once_with(
        method="GET",
        path="/tasks/123",
        query_params=[("view", "FULL" if view == "FULL" else "BASIC")],
        body="",
        status_code=client.tes_resp_code,
    )

    if client.tes_resp_code == 500:
        assert res.status_code == 500, res.text
        assert res.json() == {"detail": "TES server error"}
    elif not client.authorized:
        assert res.status_code == 403, res.text
        assert res.json() == {"detail": "Permission denied"}
    else:
        assert res.status_code == 200, res.text
        # check that the view was applied:
        if view == None or view == "MINIMAL":
            assert res.json() == {"id": "123", "state": "COMPLETE"}
        elif view == "FULL":
            assert res.json() == {
                "id": "123",
                "state": "COMPLETE",
                "logs": [{"system_logs": ["blah"]}],
                "tags": {
                    "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123"
                },
            }
        else:  # view == BASIC
            assert res.json() == {
                "id": "123",
                "state": "COMPLETE",
                "logs": [{}],
                "tags": {
                    "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123"
                },
            }

    # check that the appropriate authorization checks were made
    if client.tes_resp_code != 500:
        mock_arborist_request.assert_called_with(
            method="POST",
            path=f"/auth/request",
            body=f'{{"requests":[{{"resource":"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123","action":{{"service":"gen3-workflow","method":"read"}}}}],"user":{{"token":"{TEST_USER_TOKEN}"}},"aud":{VALID_AUD_STR}}}',
            authorized=client.authorized,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("client", client_parameters, indirect=True)
async def test_create_task(
    client, access_token_patcher, mock_aws_services, trailing_slash
):
    """
    Calls to `POST /ga4gh/tes/v1/tasks` should be forwarded to the TES server, along with the
    request body. A tag containing the user ID should be added.
    When the TES server returns an error, gen3-workflow should return it as well.
    If the user is not authorized, we should get a 403 error and no TES server requests should
    be made.
    """
    with patch(
        "gen3workflow.aws.bucket.get_existing_kms_key_for_bucket",
        lambda _: ("test_kms_key_alias", "*"),
    ):
        res = await client.post(
            f"/ga4gh/tes/v1/tasks{'/' if trailing_slash else ''}",
            json={"name": "test-task"},
            headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
        )
    if not client.authorized:
        assert res.status_code == 403, res.text
        mock_tes_server_request.assert_not_called()
        assert res.json() == {"detail": "Permission denied"}
    else:
        assert res.status_code == client.tes_resp_code, res.text
        if client.tes_resp_code == 500:
            assert res.json() == {"detail": "TES server error"}
        else:
            assert res.json() == {"id": "123"}
        expected_body = {
            "name": "test-task",
            "tags": {
                "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/TASK_ID_PLACEHOLDER",
                "_FUNNEL_WORKER_ROLE_ARN": f"arn:aws:iam::123456789012:role/gen3wf-localhost-{TEST_USER_ID}-funnel-role",
                "_WORKER_SA": f"gen3wf-localhost-{TEST_USER_ID}-worker-sa",
                "_NODE_SELECTOR": "role:workflow",
                "_TOLERATIONS": "Key:role,Operator:Equal,Value:workflow,Effect:NoSchedule",
            },
        }
        expected_body["tags"] = dict(sorted(expected_body["tags"].items()))
        mock_tes_server_request.assert_called_once_with(
            method="POST",
            path="/tasks",
            query_params=[],
            body=json.dumps(expected_body, separators=(",", ":")),
            status_code=client.tes_resp_code,
        )

    # check that the appropriate authorization checks were made
    mock_arborist_request.assert_any_call(
        method="POST",
        path=f"/auth/request",
        body=f'{{"requests":[{{"resource":"/services/workflow/gen3-workflow/tasks","action":{{"service":"gen3-workflow","method":"create"}}}}],"user":{{"token":"{TEST_USER_TOKEN}"}},"aud":{VALID_AUD_STR}}}',
        authorized=client.authorized,
    )


@pytest.mark.asyncio
async def test_create_task_without_token(client):
    """
    Calls to `POST /ga4gh/tes/v1/tasks` without a token should return 401 error and no TES server requests should be made.
    """
    res = await client.post("/ga4gh/tes/v1/tasks", json={"name": "test-task"})
    assert res.status_code == 401, res.text
    assert res.json() == {"detail": "Must provide an access token"}
    mock_tes_server_request.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access_token_patcher",
    [{"user_id": None, "client_id": TEST_CLIENT_ID}],
    indirect=True,
)
async def test_create_task_with_client_token(
    client, access_token_patcher, mock_aws_services
):
    """
    Calls to `POST /ga4gh/tes/v1/tasks` with a token obtained through a `client_credentials`
    flow (not linked to a user) should be forwarded to the TES server, with the client itself
    as the principal: the `_AUTHZ` tag and worker names should be based on the client ID.
    """
    with patch(
        "gen3workflow.aws.bucket.get_existing_kms_key_for_bucket",
        lambda _: ("test_kms_key_alias", "*"),
    ):
        res = await client.post(
            "/ga4gh/tes/v1/tasks",
            json={"name": "test-task"},
            headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
        )
    assert res.status_code == 200, res.text
    assert res.json() == {"id": "123"}

    expected_body = {
        "name": "test-task",
        "tags": {
            "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_CLIENT_ID}/TASK_ID_PLACEHOLDER",
            # AWS/k8s-safe names are lowercased, unlike the authz resource path above
            "_FUNNEL_WORKER_ROLE_ARN": f"arn:aws:iam::123456789012:role/gen3wf-localhost-{TEST_CLIENT_ID.lower()}-funnel-role",
            "_WORKER_SA": f"gen3wf-localhost-{TEST_CLIENT_ID.lower()}-worker-sa",
            "_NODE_SELECTOR": "role:workflow",
            "_TOLERATIONS": "Key:role,Operator:Equal,Value:workflow,Effect:NoSchedule",
        },
    }
    expected_body["tags"] = dict(sorted(expected_body["tags"].items()))
    mock_tes_server_request.assert_called_once_with(
        method="POST",
        path="/tasks",
        query_params=[],
        body=json.dumps(expected_body, separators=(",", ":")),
        status_code=200,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access_token_patcher",
    [{"user_id": None, "client_id": TEST_CLIENT_ID}],
    indirect=True,
)
async def test_get_task_with_client_token(client, access_token_patcher):
    """
    Calls to `GET /ga4gh/tes/v1/tasks/<task ID>` with a token obtained through a
    `client_credentials` flow (not linked to a user) should be forwarded to the TES server,
    with the usual authorization check against the task's `_AUTHZ` tag.
    """
    res = await client.get(
        "/ga4gh/tes/v1/tasks/123",
        headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
    )
    assert res.status_code == 200, res.text

    # the call to the TES server always has `view=BASIC` so we get the _AUTHZ tag
    mock_tes_server_request.assert_called_once_with(
        method="GET",
        path="/tasks/123",
        query_params=[("view", "BASIC")],
        body="",
        status_code=200,
    )

    # check that the appropriate authorization checks were made
    mock_arborist_request.assert_called_with(
        method="POST",
        path=f"/auth/request",
        body=f'{{"requests":[{{"resource":"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123","action":{{"service":"gen3-workflow","method":"read"}}}}],"user":{{"token":"{TEST_USER_TOKEN}"}},"aud":{VALID_AUD_STR}}}',
        authorized=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access_token_patcher",
    [{"user_id": None, "client_id": TEST_CLIENT_ID}],
    indirect=True,
)
async def test_list_tasks_with_client_token(client, access_token_patcher):
    """
    Calls to `GET /ga4gh/tes/v1/tasks` with a token obtained through a `client_credentials`
    flow (not linked to a user) should be forwarded to the TES server, with the usual
    task filtering based on the tasks' `_AUTHZ` tags.
    """
    res = await client.get(
        "/ga4gh/tes/v1/tasks", headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
    )
    assert res.status_code == 200, res.text
    assert len(res.json().get("tasks", [])) == 3

    # the call to the TES server always has `view=BASIC` so we get the _AUTHZ tag, and the
    # tasks are pre-filtered on the client's own `_AUTHZ` tag value
    mock_tes_server_request.assert_called_once_with(
        method="GET",
        path="/tasks",
        query_params=[
            ("view", "BASIC"),
            ("tag_key", "_AUTHZ"),
            ("tag_value", get_authz_string_for_user(TEST_CLIENT_ID)),
        ],
        body="",
        status_code=200,
    )

    # check that the appropriate authorization checks were made
    mock_arborist_request.assert_called_with(
        method="POST",
        path="/auth/mapping",
        body=f'{{"aud":{VALID_AUD_STR}}}',
        authorized=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access_token_patcher",
    [{"user_id": None, "client_id": TEST_CLIENT_ID}],
    indirect=True,
)
async def test_delete_task_with_client_token(client, access_token_patcher):
    """
    Calls to `POST /ga4gh/tes/v1/tasks/<task ID>:cancel` with a token obtained through a
    `client_credentials` flow (not linked to a user) should be forwarded to the TES server,
    with the usual authorization check against the task's `_AUTHZ` tag.
    """
    res = await client.post(
        "/ga4gh/tes/v1/tasks/123:cancel",
        headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
    )
    assert res.status_code == 200, res.text
    assert res.json() == {}

    # there is always a 1st call with view=FULL to get the _AUTHZ tag, then the cancel call
    mock_tes_server_request.assert_any_call(
        method="GET",
        path="/tasks/123",
        query_params=[("view", "FULL")],
        body="",
        status_code=200,
    )
    mock_tes_server_request.assert_called_with(
        method="POST",
        path="/tasks/123:cancel",
        query_params=[],
        body="",
        status_code=200,
    )

    # check that the appropriate authorization checks were made
    mock_arborist_request.assert_called_with(
        method="POST",
        path=f"/auth/request",
        body=f'{{"requests":[{{"resource":"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123","action":{{"service":"gen3-workflow","method":"delete"}}}}],"user":{{"token":"{TEST_USER_TOKEN}"}},"aud":{VALID_AUD_STR}}}',
        authorized=True,
    )


@pytest.mark.asyncio
async def test_create_task_with_reserved_tags(client, access_token_patcher):
    """
    Users cannot specify the value of certain reserved tags ("_authz" "_worker_sa" etc.,) themselves
    when creating a task, since these are strictly for internal use.
    """
    res = await client.post(
        "/ga4gh/tes/v1/tasks",
        json={"name": "test-task", "tags": {"_authz": "custom-authz-value"}},
        headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
    )
    assert res.status_code == 400, res.text
    mock_tes_server_request.assert_not_called()
    assert res.json() == {
        "detail": "Tags {'_authz'} are reserved for internal use only and cannot be used."
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("is_gpu_task", ["yes", "not-truthy", None])
async def test_create_gpu_task(
    client,
    access_token_patcher,
    mock_aws_services,
    is_gpu_task,
):
    """
    Check that the special `_GPU` tag is being read and correctly translated to `_NODE_SELECTOR`
    and `_TOLERATIONS` internal tags.
    """
    tags = {"_GPU": is_gpu_task} if is_gpu_task else {}
    with patch(
        "gen3workflow.aws.bucket.get_existing_kms_key_for_bucket",
        lambda _: ("test_kms_key_alias", "*"),
    ):
        res = await client.post(
            "/ga4gh/tes/v1/tasks",
            json={"name": "test-task", "tags": tags},
            headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
        )

    assert res.status_code == 200, res.text
    expected_body = {
        "name": "test-task",
        "tags": {
            "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/TASK_ID_PLACEHOLDER",
            "_FUNNEL_WORKER_ROLE_ARN": f"arn:aws:iam::123456789012:role/gen3wf-localhost-{TEST_USER_ID}-funnel-role",
            "_WORKER_SA": f"gen3wf-localhost-{TEST_USER_ID}-worker-sa",
            "_NODE_SELECTOR": "role:gpu" if is_gpu_task == "yes" else "role:workflow",
            "_TOLERATIONS": (
                "Key:nvidia.com/gpu,Operator:Equal,Value:present,Effect:NoSchedule"
                if is_gpu_task == "yes"
                else "Key:role,Operator:Equal,Value:workflow,Effect:NoSchedule"
            ),
        },
    }
    if is_gpu_task:
        expected_body["tags"]["_GPU"] = is_gpu_task
    expected_body["tags"] = dict(sorted(expected_body["tags"].items()))
    mock_tes_server_request.assert_called_once_with(
        method="POST",
        path="/tasks",
        query_params=[],
        body=json.dumps(expected_body, separators=(",", ":")),
        status_code=200,
    )


@pytest.mark.asyncio
async def test_create_task_with_invalid_body(client, access_token_patcher):
    """
    Users cannot specify the value of certain reserved tags ("_authz" "_worker_sa" etc.,) themselves
    when creating a task, since these are strictly for internal use.
    """
    res = await client.post(
        "/ga4gh/tes/v1/tasks",
        content='{"name": "test-task", "command": ["echo Hello World",""&&", "echo Goodbye!"]}',  # Malformed command list
        headers={
            "Authorization": f"bearer {TEST_USER_TOKEN}",
            "Content-Type": "application/json",
        },
    )
    assert res.status_code == 400, res.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "req_body, status_code, error_message",
    [
        (
            {"executors": []},
            200,  # Forward the request to TES server, even if no images are found.
            "",
        ),
        (
            {"executors": [{}]},
            200,  # Forward the request to TES server, even if no images are found.
            "",
        ),
        (
            {
                "executors": [
                    {
                        "image": "public.ecr.aws/random/malicious/public:latest",  # not whitelisted
                    }
                ]
            },
            403,
            "The specified images are not allowed: ['public.ecr.aws/random/malicious/public:latest']",
        ),
        (
            {
                "executors": [
                    {
                        "image": "public.ecr.aws/random/approved/public:latest",  # whitelisted
                    }
                ]
            },
            200,
            "",
        ),
        (
            {
                "executors": [
                    {
                        "image": "quay.io/nextflow/bash",  # whitelisted
                    },
                    {
                        "image": "public.ecr.aws/random/approved/public:latest",  # whitelisted
                    },
                ]
            },
            200,
            "",
        ),
        (
            {
                "executors": [
                    {
                        "image": "quay.io/nextflow/bash",  # whitelisted
                    },
                    {
                        "image": "public.ecr.aws/random/malicious/public:latest",  # not whitelisted
                    },
                ]
            },
            403,
            "The specified images are not allowed: ['public.ecr.aws/random/malicious/public:latest']",
        ),
        (
            {
                "executors": [
                    {
                        "image": "public.ecr.aws/random/approved/public:abc",  # whitelisted with image name
                    },
                    {
                        "image": "public.ecr.aws/random/approved/public",  # whitelisted with image name
                    },
                ]
            },
            200,
            "",
        ),
        (
            {
                "executors": [
                    {
                        "image": f"9876543210.dkr.ecr.us-east-1.amazonaws.com/approved/{TEST_USER_ID}:abc",  # whitelisted with user ID and image name
                    },
                ]
            },
            200,
            "",
        ),
        (
            {
                "executors": [
                    {
                        "image": f"9876543210.dkr.ecr.us-east-1.amazonaws.com/approved/{TEST_USER_ID}:xyz",  # not whitelisted with user ID and image name
                    },
                ]
            },
            403,
            f"The specified images are not allowed: ['9876543210.dkr.ecr.us-east-1.amazonaws.com/approved/{TEST_USER_ID}:xyz']",
        ),
        (
            {
                "executors": [
                    {
                        "image": f"9876543210.dkr.ecr.us-east-1.amazonaws.com/approved/{TEST_USER_ID}:xyz",  # not whitelisted with image name
                    },
                    {
                        "image": f"*.dkr.ecr.us-east-1.amazonaws.com/approved/{TEST_USER_ID}:test",  # whitelisted with image name and wildcard
                    },
                ]
            },
            403,
            f"The specified images are not allowed: ['9876543210.dkr.ecr.us-east-1.amazonaws.com/approved/{TEST_USER_ID}:xyz']",
        ),
    ],
)
async def test_create_task_with_whitelist_images(
    client,
    access_token_patcher,
    mock_aws_services,
    req_body,
    status_code,
    error_message,
):
    """
    Requests to `POST /ga4gh-tes/v1/tasks` should be forwarded to the TES server along with the request body.
    Ensure that any image sent to the TES server belongs exclusively to whitelisted repositories specified in the configuration.
    """
    with patch(
        "gen3workflow.aws.bucket.get_existing_kms_key_for_bucket",
        lambda _: ("test_kms_key_alias", "*"),
    ):
        res = await client.post(
            "/ga4gh/tes/v1/tasks",
            json=req_body,
            headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
        )

    assert status_code == res.status_code, res.text
    if status_code == 403:
        assert error_message == json.loads(res.text).get("detail"), res.text
    elif status_code == 200:
        expected_body = {
            "executors": req_body["executors"],
            "tags": {
                "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/TASK_ID_PLACEHOLDER",
                "_FUNNEL_WORKER_ROLE_ARN": f"arn:aws:iam::123456789012:role/gen3wf-localhost-{TEST_USER_ID}-funnel-role",
                "_WORKER_SA": f"gen3wf-localhost-{TEST_USER_ID}-worker-sa",
                "_NODE_SELECTOR": "role:workflow",
                "_TOLERATIONS": "Key:role,Operator:Equal,Value:workflow,Effect:NoSchedule",
            },
        }
        expected_body["tags"] = dict(sorted(expected_body["tags"].items()))
        mock_tes_server_request.assert_called_once_with(
            method="POST",
            path="/tasks",
            query_params=[],
            body=json.dumps(expected_body, separators=(",", ":")),
            status_code=200,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("enable_optimized_node_scheduling", [True, False])
async def test_create_task_optimized_node_scheduling(
    client, access_token_patcher, mock_aws_services, enable_optimized_node_scheduling
):
    """
    When ENABLE_OPTIMIZED_NODE_SCHEDULING is enabled, tasks should be created with additional tags.
    """
    prev_val = config["ENABLE_OPTIMIZED_NODE_SCHEDULING"]
    config["ENABLE_OPTIMIZED_NODE_SCHEDULING"] = enable_optimized_node_scheduling

    try:
        with patch(
            "gen3workflow.aws.bucket.get_existing_kms_key_for_bucket",
            lambda _: ("test_kms_key_alias", "*"),
        ):
            res = await client.post(
                f"/ga4gh/tes/v1/tasks",
                json={"name": "test-task"},
                headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
            )
    finally:
        config["ENABLE_OPTIMIZED_NODE_SCHEDULING"] = prev_val

    assert res.status_code == 200, res.text
    expected_body = {
        "name": "test-task",
        "tags": {
            "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/TASK_ID_PLACEHOLDER",
            "_FUNNEL_WORKER_ROLE_ARN": f"arn:aws:iam::123456789012:role/gen3wf-localhost-{TEST_USER_ID}-funnel-role",
            "_WORKER_SA": f"gen3wf-localhost-{TEST_USER_ID}-worker-sa",
        },
    }
    if enable_optimized_node_scheduling:
        expected_body["tags"].update(
            {
                "_NODE_SELECTOR": "role:workflow",
                "_TOLERATIONS": "Key:role,Operator:Equal,Value:workflow,Effect:NoSchedule",
            }
        )
    expected_body["tags"] = dict(sorted(expected_body["tags"].items()))
    mock_tes_server_request.assert_called_once_with(
        method="POST",
        path="/tasks",
        query_params=[],
        body=json.dumps(expected_body, separators=(",", ":")),
        status_code=client.tes_resp_code,
    )


@pytest.mark.asyncio
async def test_create_task_with_bad_tags(
    client,
    access_token_patcher,
    mock_aws_services,
):
    """
    Providing the wrong type for tags should trigger an error on the gen3-workflow side, since tags
    are manipulated on this side before being sent to the TES server where they are validated.
    """
    res = await client.post(
        "/ga4gh/tes/v1/tasks",
        json={"name": "test-task", "tags": ["_GPU"]},
        headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
    )
    assert res.status_code == 400, res.text


def test_get_authz_string():
    """
    Test that the get_authz_string_for_user returns the correct format.
    """
    user_id = TEST_USER_ID
    assert get_authz_string_for_user(user_id) == (
        f"/services/workflow/gen3-workflow/tasks/{user_id}/TASK_ID_PLACEHOLDER"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("client", client_parameters, indirect=True)
@pytest.mark.parametrize("get_all", [False, True])
@pytest.mark.parametrize("view", ["BASIC", "MINIMAL", "FULL", None])
async def test_list_tasks(
    client, access_token_patcher, get_all, view, trailing_slash, mock_aws_services
):
    """
    Calls to `GET /ga4gh/tes/v1/tasks` should be forwarded to the TES server, and any
    unsupported query params should be filtered out. Tasks the user does not have access
    to should be filtered out.
    When the TES server returns an error, gen3-workflow should return it as well.
    """
    # create the bucket if it doesn't exist - can't use the `user_bucket` fixture since the
    # call is conditional
    if client.authorized:
        res = await client.get(
            "/storage/setup", headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
        )
        assert res.status_code == 200, res.text

    url = f"/ga4gh/tes/v1/tasks{'/' if trailing_slash else ''}?state=COMPLETE&unsupported_param=value"
    if view:
        url += f"&view={view}"
    if get_all:
        url += "&all"
    res = await client.get(url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"})

    # the call to the TES server has at least `view=BASIC` so we get the _AUTHZ tag
    query_params = [
        ("state", "COMPLETE"),
        ("view", "FULL" if view == "FULL" else "BASIC"),
    ]
    if not get_all:
        query_params += [
            ("tag_key", "_AUTHZ"),
            ("tag_value", get_authz_string_for_user(TEST_USER_ID)),
        ]
    mock_tes_server_request.assert_called_once_with(
        method="GET",
        path="/tasks",
        query_params=query_params,
        body="",
        status_code=client.tes_resp_code,
    )

    if client.tes_resp_code == 500:
        assert res.status_code == 500, res.text
        assert res.json() == {"detail": "TES server error"}
    else:
        assert res.status_code == 200, res.text
        if not client.authorized:
            assert res.json() == {"tasks": []}
        else:
            # skip the `with-logs-outputs` tasks, they are checked in
            # `test_get_and_list_check_if_outputs_ready`
            tasks = res.json()
            tasks["tasks"] = [
                t for t in tasks["tasks"] if "with-logs-outputs" not in t["id"]
            ]

            # check that the view was applied:
            if view == None or view == "MINIMAL":
                assert tasks == {"tasks": [{"id": "123", "state": "COMPLETE"}]}
            elif view == "FULL":
                assert tasks == {
                    "tasks": [
                        {
                            "id": "123",
                            "state": "COMPLETE",
                            "logs": [{"system_logs": ["blah"]}],
                            "tags": {
                                "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123"
                            },
                        }
                    ]
                }
            else:  # view == BASIC
                assert tasks == {
                    "tasks": [
                        {
                            "id": "123",
                            "state": "COMPLETE",
                            "logs": [{}],
                            "tags": {
                                "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123"
                            },
                        }
                    ]
                }

    if client.tes_resp_code != 500:
        # check that the appropriate authorization call was made by `can_user_access_resources`
        mock_arborist_request.assert_called_with(
            method="POST",
            path="/auth/mapping",
            body=f'{{"aud":{VALID_AUD_STR}}}',
            authorized=client.authorized,
        )


@pytest.mark.asyncio
async def test_list_tasks_repeated_params(
    client, access_token_patcher, trailing_slash, mock_aws_services
):
    """
    Calls to `GET /ga4gh/tes/v1/tasks` should be forwarded to the TES server.
    Repeated params are allowed, such as repeated 'tag_key' or 'tag_value'.
    Any unsupported query params should be filtered out. Tasks the user does not have access
    to should be filtered out.
    When the TES server returns an error, gen3-workflow should return it as well.
    """
    # create the bucket if it doesn't exist - can't use the `user_bucket` fixture since the
    # call is conditional
    res = await client.get(
        "/storage/setup", headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
    )
    assert res.status_code == 200, res.text

    url = f"/ga4gh/tes/v1/tasks{'/' if trailing_slash else ''}?state=COMPLETE&unsupported_param=value"
    repeated_params = (
        "&tag_key=tag_key_1&tag_value=tag_val_1&tag_key=tag_key_2&tag_value=tag_val_2"
    )
    url += repeated_params
    url += "&view=BASIC"

    res = await client.get(url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"})

    # the call to the TES server groups repeated params with same name
    # eg,
    # query_params = [
    #     ("state", "COMPLETE"),
    #     ("tag_key", "tag_key_1"),
    #     ("tag_key", "tag_key_2"),
    #     ("tag_value", "tag_val_1"),
    #     ("tag_value", "tag_val_2"),
    # ]
    repeated_parsed = parse_qsl(repeated_params.lstrip("&"))
    tag_keys = [p for p in repeated_parsed if p[0] == "tag_key"]
    tag_values = [p for p in repeated_parsed if p[0] == "tag_value"]

    query_params = (
        [("state", "COMPLETE")]
        + tag_keys
        + [("tag_key", "_AUTHZ")]
        + tag_values
        + [("tag_value", get_authz_string_for_user(TEST_USER_ID))]
    )
    # the call to the TES server has at least `view=BASIC` so we get the _AUTHZ tag
    query_params += [("view", "BASIC")]

    mock_tes_server_request.assert_called_once_with(
        method="GET",
        path="/tasks",
        query_params=query_params,
        body="",
        status_code=client.tes_resp_code,
    )

    assert res.status_code == 200, res.text
    # skip the `with-logs-outputs` tasks, they are checked in
    # `test_get_and_list_check_if_outputs_ready`
    tasks = res.json()
    tasks["tasks"] = [t for t in tasks["tasks"] if "with-logs-outputs" not in t["id"]]

    # check that the requested view was applied:
    assert tasks == {
        "tasks": [
            {
                "id": "123",
                "state": "COMPLETE",
                "logs": [{}],
                "tags": {
                    "_AUTHZ": f"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123"
                },
            }
        ]
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("requested_page_size", "max_page_size", "expected_page_sizes", "expected_status"),
    [
        pytest.param(None, 64, [None, "128", "64"], 200, id="default page size"),
        pytest.param("100", 30, ["100", "50", "25"], 200, id="requested page size"),
        pytest.param("2", 0, ["2", "1"], 500, id="even 1 task is too large"),
    ],
)
async def test_list_tasks_response_too_large(
    client,
    access_token_patcher,
    mock_aws_services,
    requested_page_size,
    max_page_size,
    expected_page_sizes,
    expected_status,
):
    """
    When the TES server's response is too large for its gRPC message size limit, the request
    should be retried with a smaller page size, until the response fits or the page size is 1.
    """
    res = await client.get(
        "/storage/setup", headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
    )
    assert res.status_code == 200, res.text

    url = "/ga4gh/tes/v1/tasks"
    if requested_page_size:
        url += f"?page_size={requested_page_size}"
    original_side_effect = mock_tes_server_request.side_effect
    mock_tes_server_request.side_effect = mock_tes_server_with_max_page_size(
        max_page_size
    )
    try:
        res = await client.get(
            url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
        )
    finally:
        mock_tes_server_request.side_effect = original_side_effect

    assert res.status_code == expected_status, res.text
    if expected_status == 200:
        assert "123" in [t["id"] for t in res.json()["tasks"]]
    else:
        assert "received message larger than max" in res.json()["detail"]

    # the other query params should be the same in all the calls
    page_sizes = []
    for c in mock_tes_server_request.call_args_list:
        params = c.kwargs["query_params"]
        page_sizes.append(dict(params).get("page_size"))
        assert [p for p in params if p[0] != "page_size"] == [
            ("view", "BASIC"),
            ("tag_key", "_AUTHZ"),
            ("tag_value", get_authz_string_for_user(TEST_USER_ID)),
        ]
    assert page_sizes == expected_page_sizes


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client",
    [
        pytest.param({"tes_resp_code": 200}, id="no user"),
    ],
    indirect=True,
)
@pytest.mark.usefixtures("access_token_patcher")
@pytest.mark.parametrize("access_token_patcher", [{"user_id": None}], indirect=True)
@pytest.mark.parametrize(
    ("method", "expected_error"),
    [
        ("get", "Login required when parameter 'all' is not used"),
        ("post", "No user or client identity in token"),
    ],
)
async def test_tasks_error_no_user(
    client, access_token_patcher, method, expected_error, trailing_slash
):
    """
    Calls to `GET|POST /ga4gh/tes/v1/tasks` should return an error when the user_id
    from authz is None.
    GET tasks should raise error if all=False (flag is not present).
    TES server should not be called.
    """
    url = f"/ga4gh/tes/v1/tasks{'/' if trailing_slash else ''}"
    if method == "get":
        res = await client.get(
            url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
        )
    if method == "post":
        res = await client.post(
            url,
            json={"name": "test-task"},
            headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
        )
    assert res.status_code == 401, res.text
    assert res.json() == {"detail": expected_error}
    mock_tes_server_request.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client",
    [
        pytest.param({"tes_resp_code": 200}, id="no user"),
    ],
    indirect=True,
)
@pytest.mark.usefixtures("access_token_patcher")
@pytest.mark.parametrize("access_token_patcher", [{"user_id": None}], indirect=True)
async def test_get_tasks_no_user(client, access_token_patcher, trailing_slash):
    """
    Calls to `GET /ga4gh/tes/v1/tasks?all` should not return an error when the user_id
    from authz is None and the 'all' parameter is present.
    """
    url = f"/ga4gh/tes/v1/tasks{'/' if trailing_slash else ''}?all"

    res = await client.get(url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"})

    # the call to the TES server has at least `view=BASIC` so we get the _AUTHZ tag
    query_params = [("view", "BASIC")]
    mock_tes_server_request.assert_called_once_with(
        method="GET",
        path="/tasks",
        query_params=query_params,
        body="",
        status_code=client.tes_resp_code,
    )


@pytest.mark.asyncio
async def test_tasks_error_multiple_view(client, access_token_patcher):
    """
    Calls to `GET /ga4gh/tes/v1/tasks` should return an error when
    multiple `view` parameters are submitted.
    TES server should not be called.
    """
    url = f"/ga4gh/tes/v1/tasks"
    url += "?view=BASIC&view=MINIMAL"
    expected_message = (
        "Only one 'view' parameter is allowed. Found 'BASIC' and 'MINIMAL'"
    )
    res = await client.get(url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"})

    assert res.status_code == 400, res.text
    assert res.json() == {"detail": expected_message}
    mock_tes_server_request.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("client", client_parameters, indirect=True)
async def test_delete_task(client, access_token_patcher, trailing_slash):
    """
    Calls to `POST /ga4gh/tes/v1/tasks/<task ID>:cancel` should be forwarded to the TES server,
    with no request body.
    When the TES server returns an error, gen3-workflow should return it as well.
    """
    res = await client.post(
        f"/ga4gh/tes/v1/tasks/123{'/' if trailing_slash else ''}:cancel",
        json={"unsupported_body": "value"},
        headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
    )

    # there is always a 1st call with view=FULL to get the _AUTHZ tag
    mock_tes_server_request.assert_any_call(
        method="GET",
        path="/tasks/123",
        query_params=[("view", "FULL")],
        body="",
        status_code=client.tes_resp_code,
    )

    if client.tes_resp_code == 500:
        assert res.status_code == 500, res.text
        assert res.json() == {"detail": "TES server error"}
    elif not client.authorized:
        assert res.status_code == 403, res.text
        assert res.json() == {"detail": "Permission denied"}
    else:
        assert res.status_code == 200, res.text
        assert res.json() == {}

        # if the 1st call is successful, an additional call is made to cancel the task
        mock_tes_server_request.assert_called_with(
            method="POST",
            path="/tasks/123:cancel",
            query_params=[],
            body="",
            status_code=client.tes_resp_code,
        )

    # check that the appropriate authorization checks were made
    if client.tes_resp_code != 500:
        mock_arborist_request.assert_called_with(
            method="POST",
            path=f"/auth/request",
            body=f'{{"requests":[{{"resource":"/services/workflow/gen3-workflow/tasks/{TEST_USER_ID}/123","action":{{"service":"gen3-workflow","method":"delete"}}}}],"user":{{"token":"{TEST_USER_TOKEN}"}},"aud":{VALID_AUD_STR}}}',
            authorized=client.authorized,
        )


@pytest.mark.asyncio
async def test_endpoints_in_debug_stub_mode(
    debug_stub_client, access_token_patcher, caplog
):
    """
    In debug stub mode, the TES endpoints return canned responses without contacting the TES
    server, and log a warning for each stubbed request, so that a stubbed deployment cannot be
    mistaken for a working one.
    """
    res = await debug_stub_client.post(
        "/ga4gh/tes/v1/tasks",
        json={"name": "test-task"},
        headers={"Authorization": f"bearer {TEST_USER_TOKEN}"},
    )
    assert res.status_code == 200, res.text
    assert res.json()["id"].startswith("stubbed-task-")

    res = await debug_stub_client.get(
        "/ga4gh/tes/v1/tasks", headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
    )
    assert res.status_code == 200, res.text
    assert res.json() == {"tasks": []}

    mock_tes_server_request.assert_not_called()
    assert len(get_debug_stub_warnings(caplog)) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,path",
    [
        pytest.param("post", "/ga4gh/tes/v1/tasks", id="create-task"),
        pytest.param("get", "/ga4gh/tes/v1/tasks", id="list-tasks"),
        pytest.param("get", "/ga4gh/tes/v1/tasks/123", id="get-task"),
        pytest.param("post", "/ga4gh/tes/v1/tasks/123:cancel", id="cancel-task"),
    ],
)
async def test_endpoints_in_debug_stub_mode_require_an_access_token(
    debug_stub_client, caplog, method, path
):
    """
    In debug stub mode, a TES request without an access token is rejected rather than stubbed.
    """
    res = await getattr(debug_stub_client, method)(path)
    assert res.status_code == 401, res.text
    assert get_debug_stub_warnings(caplog) == []


@pytest.mark.asyncio
async def test_service_info_in_debug_stub_mode_allows_anonymous_requests(
    debug_stub_client, caplog
):
    """
    In debug stub mode, `GET /service-info` accepts a request without an access token, like the
    real endpoint does.
    """
    res = await debug_stub_client.get("/ga4gh/tes/v1/service-info")
    assert res.status_code == 200, res.text
    mock_tes_server_request.assert_not_called()
    assert len(get_debug_stub_warnings(caplog)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "debug_stub_client", [pytest.param({"authorized": False})], indirect=True
)
@pytest.mark.parametrize(
    "method,path",
    [
        pytest.param("post", "/ga4gh/tes/v1/tasks", id="create-task"),
        pytest.param("get", "/ga4gh/tes/v1/tasks/123", id="get-task"),
        pytest.param("post", "/ga4gh/tes/v1/tasks/123:cancel", id="cancel-task"),
    ],
)
async def test_endpoints_in_debug_stub_mode_check_authorization(
    debug_stub_client, access_token_patcher, caplog, method, path
):
    """
    In debug stub mode, a TES request the caller is not authorized to make is rejected rather
    than stubbed.
    """
    res = await getattr(debug_stub_client, method)(
        path, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"}
    )
    assert res.status_code == 403, res.text
    assert get_debug_stub_warnings(caplog) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("task_complete", [True, False])
@pytest.mark.parametrize(
    ("has_outputs", "outputs_ready"),
    [(False, None), (True, True), (True, False)],
    ids=["no outputs", "outputs ready", "outputs not ready"],
)
@pytest.mark.parametrize("request_type", ["get_task", "list_tasks"])
async def test_get_and_list_check_if_outputs_ready(
    client,
    access_token_patcher,
    mock_aws_services,
    user_bucket,
    task_complete,
    has_outputs,
    outputs_ready,
    request_type,
):
    """
    `GET /ga4gh/tes/v1/tasks` and `GET /ga4gh/tes/v1/tasks/<task ID>` responses should be
    intercepted to check the list of outputs. If the task is "COMPLETE" and the outputs are not
    ready yet, the task state should be rewritten to "RUNNING".
    """
    if outputs_ready:
        # create the expected output file in the bucket
        remove_bucket_policy_and_put_object(
            bucket=user_bucket, key=f"file.txt", body=b"Dummy file contents"
        )

    task_id = "with-logs-outputs" if has_outputs else "123"
    task_id = task_id if task_complete else "incomplete-with-logs-outputs"
    url = (
        f"/ga4gh/tes/v1/tasks/{task_id if request_type == "get_task" else ''}?view=FULL"
    )
    res = await client.get(url, headers={"Authorization": f"bearer {TEST_USER_TOKEN}"})
    assert res.status_code == 200, res.text
    task = res.json()
    if request_type == "list_tasks":
        _tasks = [t for t in task.get("tasks", []) if t.get("id") == task_id]
        assert (
            len(_tasks) == 1
        ), f"Expected to find 1 task with id '{task_id}' in listing result, found: {task.get("tasks")}"
        task = _tasks[0]
    logs = task["logs"][-1]["system_logs"]
    print(f"Task system logs: {json.dumps(logs, indent=2)}")

    if not task_complete:
        # no state change, no additional logs
        assert task["state"] == "INITIALIZING"
        assert logs == ["blah"]
        return

    if not has_outputs:
        assert task["state"] == "COMPLETE"
        return

    output = task["logs"][-1]["outputs"][0]
    if outputs_ready:
        assert task["state"] == "COMPLETE"
        assert (
            logs[-2]
            == f"Output '{output['url']}' of expected size {output['size_bytes']} is present with size {output['size_bytes']}: ready"
        )
        assert logs[-1].endswith("all outputs are available; task complete")
    else:
        assert task["state"] == "RUNNING"
        assert (
            logs[-2]
            == f"Output '{output['url']}' is not present in the bucket: not ready"
        )
        assert logs[-1].endswith("waiting for outputs to be available...")


@pytest.mark.parametrize(
    "image,allowed",
    [
        (f"{WHITELISTED_REPO_PREFIX}/gen3-wf-images-approved/{TEST_USER_ID}:x", True),
        (f"{WHITELISTED_REPO_PREFIX}/gen3-wf-images-approved/{TEST_USER_ID}2:x", False),
        (f"{WHITELISTED_REPO_PREFIX}/gen3-wf-images-approved/2:x", False),
        (f"{WHITELISTED_REPO_PREFIX}/gen3-wf-images-staging/{TEST_USER_ID}:x", False),
    ],
)
def test_whitelist_user_id_placeholder(image, allowed):
    """
    `{userid}` in the whitelist is replaced with the ID of the task's user.
    """
    non_allowed = get_non_allowed_images({image}, TEST_USER_ID)
    assert (not non_allowed) == allowed

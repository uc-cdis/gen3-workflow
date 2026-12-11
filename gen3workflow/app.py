import logging
import os
from importlib.metadata import version

import httpx
from authutils.dpop import DPOP_PROOF_MAX_TTL
from fastapi import FastAPI, Request
from fastapi.routing import APIRoute
from gen3authz.client.arborist.async_client import ArboristClient
from gen3logging import get_logger
from gen3pyutils.observability.continuous_profiling import configure_profiling
from gen3pyutils.observability.request_metrics import add_request_metrics_middleware
from gen3pyutils.observability.tracing import (
    LoggingInstrumentorWithContext,
    configure_tracing,
)
from opentelemetry.instrumentation.botocore import BotocoreInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from starlette.responses import Response

from gen3workflow import logger
from gen3workflow.aws.ecr import is_image_upload_configured
from gen3workflow.config import config, get_dpop_allowed_issuers
from gen3workflow.metrics import Metrics
from gen3workflow.middleware.dpop import dpop_middleware
from gen3workflow.routes.debug_stubs import (
    stubbed_ga4gh_tes_router,
    stubbed_images_router,
    stubbed_s3_root_router,
    stubbed_s3_router,
    stubbed_status_router,
    stubbed_storage_router,
)
from gen3workflow.routes.ga4gh_tes import router as ga4gh_tes_router
from gen3workflow.routes.images import router as images_router
from gen3workflow.routes.s3 import s3_root_router, s3_router
from gen3workflow.routes.storage import router as storage_router
from gen3workflow.routes.system import router as system_router
from gen3workflow.routes.system import status_router
from gen3workflow.routes.ui import router as ui_router


def get_app(httpx_client=None) -> FastAPI:
    """
    Initialize the FastAPI app
    """
    # First, so that even the startup lines below go out in the configured format. Only reads
    # config values that loading the config file already populated
    configure_logging()

    existing_route_ids = set()

    def generate_unique_route_id(route: APIRoute) -> str:
        """
        The default operation ID format is `<function name>_<full route>_<method>`.
        A bug is causing the operation IDs for routes with multiple methods to not be
        generated properly (the method in the ID doesn't match the actual operation method).
        The OpenAPI docs generated currently have the error `Operations must have unique
        operationIds` for any route that has multiple methods. There isn't currently a way
        to generate an operation ID per method.
        See https://github.com/fastapi/fastapi/issues/13175 and
        https://github.com/fastapi/fastapi/pull/10694

        This function simplifies the operation IDs to just `<function name>`.
        It also adds a digit to operation IDs when there is more than 1 route with the same name.
        For example, the code below would result in 2 operation IDs `get_status` and `get_status_2`.
        @router.get("/status")
        @router.get("/_status")
        async def get_status():
            [...]
        """
        if not route.include_in_schema:
            return route.name
        route_id = route.name
        i = 2
        while route_id in existing_route_ids:
            route_id = f"{route.name}_{i}"
            i += 1
        existing_route_ids.add(route_id)
        return route_id

    logger.info("Initializing app")
    config.validate()

    if config["DEBUG_STUB_EXTERNAL_SERVICES"]:
        logger.warning(
            "*** RUNNING IN MOCKED DEBUG MODE: 'DEBUG_STUB_EXTERNAL_SERVICES' IS ENABLED. "
            "THE GA4GH TES, S3, STORAGE AND IMAGES ENDPOINTS RETURN STUBBED RESPONSES AND NEVER CONTACT THE TES "
            "SERVER, AWS OR S3. NO TASK RUNS AND NO OBJECT IS STORED. THIS MUST NOT BE ENABLED "
            "IN PRODUCTION! ***"
        )
        # the stubbed routers replace the real ones wholesale
        (
            tes_router,
            s3_prefix_router,
            s3_root_mount_router,
            app_status_router,
            app_storage_router,
            app_images_router,
        ) = (
            stubbed_ga4gh_tes_router,
            stubbed_s3_router,
            stubbed_s3_root_router,
            stubbed_status_router,
            stubbed_storage_router,
            stubbed_images_router,
        )
    else:
        (
            tes_router,
            s3_prefix_router,
            s3_root_mount_router,
            app_status_router,
            app_storage_router,
            app_images_router,
        ) = (
            ga4gh_tes_router,
            s3_router,
            s3_root_router,
            status_router,
            storage_router,
            images_router,
        )

    debug = config["APP_DEBUG"]
    log_level = "debug" if debug else "info"

    # Before configure_tracing, which only links spans to profiles when it can see that an agent
    # is already running. Safe here because the container runs one uvicorn worker and never
    # forks: adding --workers would leave the children unprofiled.
    configure_profiling(
        "gen3-workflow",
        enabled=config["ENABLE_CONTINUOUS_PROFILING"],
        server_address=config["PYROSCOPE_SERVER_ADDRESS"],
        sample_rate=config["PYROSCOPE_SAMPLE_RATE"],
        upload_interval=config["PYROSCOPE_UPLOAD_INTERVAL"],
        profile_cpu=config["PROFILE_CPU"],
        profile_memory=config["PROFILE_MEMORY"],
        on_cpu_only=config["PROFILE_ON_CPU_ONLY"],
    )

    app = FastAPI(
        title="Gen3Workflow",
        version=version("gen3workflow"),
        debug=config["APP_DEBUG"],
        generate_unique_id_function=generate_unique_route_id,
    )

    # `async_client` is used to hit the TES API and AWS S3.
    # Calls to AWS S3 tend to timeout when uploading large files, so we increase the timeout.
    # We may also be rate-limited, so calls are retried (see routes/s3.py).
    # The `httpx_client` parameter is not meant to be used in production. It allows mocking
    # external calls when testing.
    app.async_client = httpx_client or httpx.AsyncClient(timeout=120)

    app.include_router(tes_router, tags=["GA4GH TES"])
    app.include_router(s3_prefix_router, tags=["S3"])
    app.include_router(app_storage_router, tags=["Storage"])
    app.include_router(app_status_router, tags=["System"])
    app.include_router(system_router, tags=["System"])
    app.include_router(ui_router, tags=["UI"])

    if is_image_upload_configured():
        app.include_router(app_images_router, tags=["Images"])
    else:
        logger.warning("Image upload is not configured")

    if config["DPOP_REQUIRED"]:
        logger.info(
            f"DPoP is required on {sorted(config['DPOP_PROTECTED_PATHS'])}, "
            f"issuers={get_dpop_allowed_issuers()}"
        )
        # Said at every startup on purpose: a reader who sees DPoP enabled might otherwise
        # reasonably assume proofs are single-use, and they are not yet
        logger.warning(
            "DPoP proofs are not single-use: this service does not track proof 'jti' "
            "values, so RFC 9449 section 11.1 replay protection is not in force. A "
            "captured proof can be replayed against the same method and URL until it ages "
            f"out of DPOP_PROOF_MAX_TTL ({DPOP_PROOF_MAX_TTL}s). The default for DPOP_PROOF_MAX_TTL "
            "was intentionally a short time period (minutes). So if this is configured for longer "
            "recognize that this is increasing the time window for replay. Closing this needs a "
            "'jti' store shared across pod replicas and services which is TBD architecturally."
        )
    else:
        logger.warning("DPoP is not required: no DPoP proof is validated")

    logger.info("Initializing Arborist client")
    if config["MOCK_AUTH"]:
        logger.warning(
            "Mock authentication and authorization are enabled! 'MOCK_AUTH' should NOT be enabled in production!"
        )
    arborist_kwargs = {
        "authz_provider": "gen3-workflow",
        "logger": get_logger(
            "gen3workflow.gen3authz",
            log_level=log_level,
            json_logs=config["ENABLE_JSON_LOGS"],
        ),
    }
    custom_arborist_url = os.environ.get("ARBORIST_URL", config["ARBORIST_URL"])
    if custom_arborist_url:
        arborist_kwargs["arborist_base_url"] = custom_arborist_url
    app.arborist_client = ArboristClient(**arborist_kwargs)

    app.metrics = Metrics(
        enabled=config["ENABLE_PROMETHEUS_METRICS"],
        prometheus_dir=config["PROMETHEUS_MULTIPROC_DIR"],
    )

    if app.metrics.enabled:
        app.mount("/metrics", app.metrics.get_asgi_app())

    app.include_router(s3_root_mount_router, tags=["S3"])

    # Registered before the metrics middleware below: Starlette makes the last-registered
    # middleware the outermost one, so this ordering keeps DPoP rejections inside the metrics
    # middleware instead of bypassing it.
    @app.middleware("http")
    async def middleware_dpop_validation(request: Request, call_next) -> Response:
        """
        Validate the DPoP proof of requests to the DPoP-protected endpoints.

        Args:
            request (Request): the incoming HTTP request
            call_next (Callable): function to call (this is handled by FastAPI's middleware
                support)

        Returns:
            Response: the response from the rest of the app, or an error response
        """
        return await dpop_middleware(request, call_next)

    add_request_metrics_middleware(
        app,
        app.metrics,
        counter_name="gen3_workflow_api_requests",
        counter_description="API requests served by gen3-workflow.",
        duration_histogram_name="gen3_workflow_api_request_duration_seconds",
    )

    # Last, so the OpenTelemetry middleware ends up outermost: Starlette makes the
    # last-registered middleware the outermost one, and a server span that did not wrap the
    # DPoP middleware would miss every rejected request.
    configure_tracing(
        app,
        "gen3-workflow",
        enabled=config["ENABLE_TRACING"],
        otlp_endpoint=config["OTEL_EXPORTER_OTLP_ENDPOINT"],
        otlp_protocol=config["OTEL_EXPORTER_OTLP_PROTOCOL"],
        # This service makes no `requests` calls, and its slowest work is the blocking boto3
        # calls in gen3workflow/aws/, which the default set would not cover.
        instrumentors=[
            HTTPXClientInstrumentor(),
            BotocoreInstrumentor(),
            LoggingInstrumentorWithContext(),
        ],
    )

    return app


def configure_logging() -> None:
    """
    Route every logger the service uses through gen3logging, so that all log lines share one
    format.

    Must run before the app's httpx client is created: httpx keeps the log level it sees when
    it is initialized, and it is verbose enough to need a setting of its own.

    Every `get_logger` call is paired with a `remove_log_handlers` call, which is both what
    makes the format apply at all and what makes running this more than once per process safe.
    """
    log_level = "debug" if config["APP_DEBUG"] else "info"
    json_logs = config["ENABLE_JSON_LOGS"]

    remove_log_handlers(None)
    get_logger(
        None,
        log_level="debug" if config["HTTPX_DEBUG"] else "warn",
        json_logs=json_logs,
    )

    # Each of these is handed a handler by another library before this runs: uvicorn installs its
    # own before it imports this app, and gen3config's comes from the pre-rename cdislogging,
    # which cannot emit JSON at all. Left in place, each would keep emitting its own format
    # alongside this service's.
    for logger_name in [
        "uvicorn",
        "uvicorn.error",
        "uvicorn.access",
        "gen3config.config",
    ]:
        remove_log_handlers(logger_name)
        get_logger(logger_name, log_level=log_level, json_logs=json_logs)

    # gen3workflow/__init__.py attaches a handler at import time, before the config is readable,
    # and get_logger will not replace a handler that is already attached.
    remove_log_handlers("gen3workflow")
    get_logger("gen3workflow", log_level=log_level, json_logs=json_logs)


def remove_log_handlers(logger_name: str | None) -> None:
    """
    Remove every handler attached to a logger.

    Callers must attach a replacement: `get_logger` turns propagation off for any logger it gives
    a level to, so one left with no handlers falls through to `logging.lastResort`, which writes
    to stderr at WARNING and drops everything below it.

    Args:
        logger_name (str | None): name of the logger, or None for the root logger
    """
    logger_to_clear = logging.getLogger(logger_name)
    while logger_to_clear.handlers:
        logger_to_clear.removeHandler(logger_to_clear.handlers[0])


app = get_app()

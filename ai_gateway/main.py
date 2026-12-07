"""
ai_gateway — ASGI entrypoint.

All wiring is handled by ``fastapi_m8.create_app``; this file only imports and
connects: the domain router, the health checks, the optional metrics
endpoint, the lifecycle (auth dependencies, database engine, auth event
stream, start-up assertions) and the gateway's own ``/meta`` and typed-error
handler.
"""

import logging

from fastapi import APIRouter, Depends, FastAPI
from fastapi.responses import Response
from sqlmodel import select

from fastapi_m8 import (
    AppLifecycle,
    HealthCheckResult,
    HealthConfig,
    HealthStatus,
    create_app,
    make_scrape_credential_guard,
    render_metrics,
)

from .app.main import api_router as domain_router
from .controllers.bindings import count_user_bindings
from .controllers.registry import unlisted_external_providers
from .controllers.errors import ManagementError, management_error_handler
from .core.config import Settings, settings
from .core.deps import auth, clock, credential_store, destination_policy, engine
from .core.errors import GatewayError, gateway_error_handler
from .core.events import make_lifespan_extras
from .core.meta import install_gateway_meta
from .core.metrics import EXTERNAL_PROVIDERS_UNLISTED, SERVICE_CLIENTS_ROTATING
from .core.spool_check import assert_local_spool
from .installation import CloneKeys, check_clone_keys, check_installation
from .scheduler.jobs import expected_jobs
from .scheduler.runner import last_successes

logger = logging.getLogger(__name__)


class RunModeError(RuntimeError):
    """The web app was started with another run-mode's settings (D-42)."""


async def check_db() -> HealthCheckResult:
    """Check database reachability."""
    try:
        with engine.session() as s:
            s.exec(select(1))
        return HealthCheckResult.from_bool("database", True)
    except Exception as exc:
        return HealthCheckResult(
            name="database", status=HealthStatus.FAIL, error=type(exc).__name__
        )


async def check_user_bindings() -> HealthCheckResult:
    """
    C-04, A-3: user bindings held unavailable while user BYOK is off.

    Switching ``AI_USER_BYOK_ENABLED`` off never moves a user's data to the
    tenant's or the platform's key: each user binding then fails closed per
    its ``on_unavailable``. ``/health`` counts them, degraded while any exist.
    """
    if settings.user_byok_enabled:
        return HealthCheckResult(
            name="user_bindings",
            status=HealthStatus.OK,
            meta={"user_byok_enabled": True},
        )
    try:
        with engine._engine.connect() as connection:
            held = count_user_bindings(connection)
    except Exception as exc:
        return HealthCheckResult(
            name="user_bindings", status=HealthStatus.FAIL, error=type(exc).__name__
        )
    return HealthCheckResult(
        name="user_bindings",
        status=HealthStatus.DEGRADED if held else HealthStatus.OK,
        meta={"user_byok_enabled": False, "held_unavailable": held},
    )


async def check_scheduler() -> HealthCheckResult:
    """
    D-42: the age of each scheduler job's last successful run.

    Degraded while any job this deployment runs has never succeeded or last
    succeeded longer ago than its threshold (a stuck or missing scheduler).
    """
    try:
        ages = last_successes(engine._engine)
    except Exception as exc:
        return HealthCheckResult(
            name="scheduler", status=HealthStatus.FAIL, error=type(exc).__name__
        )
    expected = expected_jobs(spool=settings.AI_OCR_SPOOL_DIR is not None)
    seconds = {name: _whole(ages.get(name)) for name in sorted(expected)}
    late = [
        name for name, age in seconds.items() if age is None or age > expected[name]
    ]
    return HealthCheckResult(
        name="scheduler",
        status=HealthStatus.DEGRADED if late else HealthStatus.OK,
        meta={"last_success_age_seconds": seconds, "late": late},
    )


def _whole(age: float | None) -> int | None:
    return None if age is None else int(age)


async def check_spool_filesystem() -> None:
    """Start-up assertion: the OCR spool, when configured, is local (D-45)."""
    if settings.AI_OCR_SPOOL_DIR is not None:
        assert_local_spool(settings.AI_OCR_SPOOL_DIR)


async def check_installation_identity() -> None:
    """Start-up assertion: the database records this installation (C-14)."""
    check_installation(engine._engine, settings.AI_DEPLOYMENT_ID)
    # A clone never runs on its source's KEK or receipt key (T34d).
    check_clone_keys(engine._engine, CloneKeys.configured(settings))


async def check_credential_keys() -> None:
    """Start-up assertion: every stored version's key generations are held (D-23)."""
    with engine._engine.connect() as connection:
        credential_store.check_coverage(connection)


async def report_service_client_rotations() -> None:
    """
    Start-up report: count the clients mid-rotation (T34c).

    A client holding two secret digests accepts its old and new secret alike;
    the overlap ends when the old digest is removed. The gauge is a count only
    (S-11); the client ids go to the log, never to a metric label.
    """
    rotating = settings.service_clients.rotating_client_ids
    SERVICE_CLIENTS_ROTATING.set(len(rotating))
    if rotating:
        logger.warning(
            "service clients %s hold two secret digests: once each client "
            "sends its new secret, remove the old digest and restart",
            sorted(rotating),
        )


async def report_unlisted_external_providers() -> None:
    """
    Start-up report: stored external providers the allowlist dropped (T34e).

    Boot is not refused: each such provider is refused before every call with
    the destination error, and no request is sent. The gauge is a count only
    (S-11); the provider ids go to the log.
    """
    with engine._engine.connect() as connection:
        unlisted = unlisted_external_providers(connection, destination_policy)
    EXTERNAL_PROVIDERS_UNLISTED.set(len(unlisted))
    if unlisted:
        logger.warning(
            "external providers %s use a host AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS "
            "does not list: every call to them is refused",
            sorted(str(provider_id) for provider_id in unlisted),
        )


def _metrics_response() -> Response:
    """Render the Prometheus exposition."""
    data, content_type = render_metrics()
    return Response(content=data, media_type=content_type)


def _register_metrics_endpoint(
    router: APIRouter, *, enabled: bool, credential: str | None = None
) -> None:
    """
    Expose Prometheus metrics under the API prefix when enabled.

    When ``credential`` is set, requests must present
    ``Authorization: Bearer <credential>`` (constant-time match) or receive
    ``401``. When unset the network boundary (internal entrypoint) is the sole
    control.
    """
    if not enabled:
        return

    guard = make_scrape_credential_guard(credential)
    router.add_api_route(
        "/metrics",
        _metrics_response,
        methods=["GET"],
        include_in_schema=False,
        dependencies=[Depends(guard)],
    )


def build_app(app_settings: Settings) -> FastAPI:
    """
    Wire the gateway application for ``app_settings``.

    Refuses ``AI_RUN_MODE=scheduler``: that settings view holds no fingerprint
    key and no receipt seed, so a web process would boot and then fail each
    request that needs one.
    """
    if app_settings.is_scheduler:
        raise RunModeError(
            "AI_RUN_MODE=scheduler: the web app refuses to start. Remove "
            "AI_RUN_MODE from this service's environment; only the scheduler "
            "and ai-migrate set it."
        )
    api_router = APIRouter(prefix=app_settings.API_PREFIX)
    api_router.include_router(domain_router)
    cred = app_settings.METRICS_SCRAPE_CREDENTIAL
    _register_metrics_endpoint(
        api_router,
        enabled=app_settings.METRICS_ENABLED,
        credential=cred.get_secret_value() if cred else None,
    )

    def configure(app: FastAPI) -> None:
        install_gateway_meta(app, app_settings)
        app.add_exception_handler(GatewayError, gateway_error_handler)
        app.add_exception_handler(ManagementError, management_error_handler)

    return create_app(
        app_settings,
        api_router,
        service_name=app_settings.PROJECT_NAME,
        service_version=app_settings.SERVICE_VERSION,
        health=HealthConfig(
            checks=[
                check_db,
                clock.health_check,
                credential_store.health,
                check_user_bindings,
                check_scheduler,
            ]
        ),
        lifecycle=AppLifecycle(
            auth_deps=auth,
            db_engine=engine,
            lifespan_extras=make_lifespan_extras(app_settings, auth),
            startup_validators=[
                check_spool_filesystem,
                check_installation_identity,
                check_credential_keys,
                report_service_client_rotations,
                report_unlisted_external_providers,
            ],
            configure=configure,
        ),
    )


app = build_app(settings)

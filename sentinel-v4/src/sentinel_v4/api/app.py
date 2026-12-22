"""FastAPI application factory, lifespan management, health checks, and error handling."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from sentinel_v4.api.auth import CANONICAL_LOCAL_ORIGINS, ApiHTTPException
from sentinel_v4.api.dependencies import (
    AppContainer,
    build_container,
    get_audit_logger,
    get_database,
)
from sentinel_v4.api.routes import auth_router, router as api_router
from sentinel_v4.api.schemas import (
    ErrorResponse,
    HealthResponse,
    ReadinessResponse,
)
from sentinel_v4.config import SentinelConfig
from sentinel_v4.contracts import AuditLogger
from sentinel_v4.persistence import (
    SCHEMA_VERSION,
    AuditPersistenceError,
    DatabaseError,
    SQLiteDatabase,
)

DEFAULT_LOCAL_ORIGINS: list[str] = list(CANONICAL_LOCAL_ORIGINS)

DEFAULT_MAX_BODY_BYTES = 131_072  # 128 KiB

STRICT_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self' http://127.0.0.1:8000; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


class SecurityHeadersMiddleware:
    """Attach strict CSP, X-Content-Type-Options, and X-Frame-Options to responses."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send_with_headers(message) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or ())
                existing = {k.lower() for k, _ in headers}
                if b"content-security-policy" not in existing:
                    headers.append(
                        (b"content-security-policy", STRICT_CSP_POLICY.encode("ascii"))
                    )
                if b"x-content-type-options" not in existing:
                    headers.append((b"x-content-type-options", b"nosniff"))
                if b"x-frame-options" not in existing:
                    headers.append((b"x-frame-options", b"DENY"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send_with_headers)


class MaxBodySizeMiddleware:
    """Pure ASGI middleware enforcing a global request-body size limit before JSON parsing."""

    def __init__(self, app, *, max_body_bytes: int = DEFAULT_MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        cl_headers = [
            value
            for key, value in (scope.get("headers") or ())
            if key.lower() == b"content-length"
        ]
        if len(cl_headers) > 1:
            resp = JSONResponse(
                status_code=400,
                content=ErrorResponse(
                    error="Multiple Content-Length headers are not permitted",
                    code="DUPLICATE_CONTENT_LENGTH",
                ).model_dump(),
            )
            await resp(scope, receive, send)
            return
        raw_cl = cl_headers[0] if cl_headers else None
        if raw_cl is not None:
            try:
                content_length = int(raw_cl.decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                resp = JSONResponse(
                    status_code=400,
                    content=ErrorResponse(
                        error="Invalid Content-Length header",
                        code="INVALID_CONTENT_LENGTH",
                    ).model_dump(),
                )
                await resp(scope, receive, send)
                return
            if content_length < 0:
                resp = JSONResponse(
                    status_code=400,
                    content=ErrorResponse(
                        error="Invalid Content-Length header",
                        code="INVALID_CONTENT_LENGTH",
                    ).model_dump(),
                )
                await resp(scope, receive, send)
                return
            if content_length > self.max_body_bytes:
                resp = JSONResponse(
                    status_code=413,
                    content=ErrorResponse(
                        error="Request payload too large",
                        code="PAYLOAD_TOO_LARGE",
                    ).model_dump(),
                )
                await resp(scope, receive, send)
                return

        total_received = 0

        async def _bounded_receive():
            nonlocal total_received
            message = await receive()
            if message.get("type") == "http.request":
                body = message.get("body", b"")
                total_received += len(body)
                if total_received > self.max_body_bytes:
                    raise _PayloadTooLargeError()
            return message

        try:
            await self.app(scope, _bounded_receive, send)
        except _PayloadTooLargeError:
            resp = JSONResponse(
                status_code=413,
                content=ErrorResponse(
                    error="Request payload too large",
                    code="PAYLOAD_TOO_LARGE",
                ).model_dump(),
            )
            await resp(scope, receive, send)


class _PayloadTooLargeError(Exception):
    """Internal control-flow exception raised when streaming request body exceeds limit."""


def create_app(
    config: SentinelConfig | None = None,
    *,
    container: AppContainer | None = None,
    allowed_origins: list[str] | None = None,
    api_token: str | None = None,
    approval_token: str | None = None,
    admin_token: str | None = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> FastAPI:
    """Create the local-first Sentinel V4 FastAPI application."""
    origins = list(allowed_origins) if allowed_origins is not None else list(DEFAULT_LOCAL_ORIGINS)
    if any(origin.strip() == "*" for origin in origins):
        raise ValueError("Wildcard CORS origins ('*') are forbidden")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        active_container = (
            container
            if container is not None
            else build_container(
                config,
                api_token=api_token,
                approval_token=approval_token,
                admin_token=admin_token,
            )
        )
        app.state.container = active_container
        try:
            yield
        finally:
            active_container.database.close()

    app = FastAPI(
        title="Sentinel V4 Runtime Security API",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.allowed_origins = origins

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )
    app.add_middleware(MaxBodySizeMiddleware, max_body_bytes=max_body_bytes)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        code = (
            exc.code
            if isinstance(exc, ApiHTTPException)
            else f"HTTP_{exc.status_code}"
        )
        return JSONResponse(
            status_code=exc.status_code,
            headers=dict(exc.headers) if exc.headers else None,
            content=ErrorResponse(
                error="Request failed",
                code=code,
            ).model_dump(),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_exception_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content=ErrorResponse(
                error="Invalid request payload",
                code="VALIDATION_ERROR",
            ).model_dump(),
        )

    @app.exception_handler(DatabaseError)
    @app.exception_handler(AuditPersistenceError)
    async def _persistence_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content=ErrorResponse(
                error="Persistence service unavailable",
                code="PERSISTENCE_UNAVAILABLE",
            ).model_dump(),
        )

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content=ErrorResponse(
                error="Internal security service error",
                code="INTERNAL_ERROR",
            ).model_dump(),
        )

    @app.get("/health", response_model=HealthResponse, tags=["health"])
    def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/health/ready", response_model=ReadinessResponse, tags=["health"])
    def readiness(
        database: SQLiteDatabase = Depends(get_database),
        audit_logger: AuditLogger = Depends(get_audit_logger),
    ) -> JSONResponse:
        try:
            version = database.get_schema_version()
            db_ready = version == SCHEMA_VERSION
        except Exception:
            return JSONResponse(
                status_code=503,
                content=ReadinessResponse(
                    status="not_ready",
                    database_ready=False,
                    schema_version=None,
                    audit_chain_valid=False,
                    audit_events_count=0,
                    detail="Database readiness check failed",
                ).model_dump(),
            )

        try:
            chain_valid, checked_count, _ = audit_logger.verify_chain()
        except Exception:
            return JSONResponse(
                status_code=503,
                content=ReadinessResponse(
                    status="not_ready",
                    database_ready=db_ready,
                    schema_version=version,
                    audit_chain_valid=False,
                    audit_events_count=0,
                    detail="Audit chain verification failed",
                ).model_dump(),
            )

        if not db_ready or not chain_valid:
            return JSONResponse(
                status_code=503,
                content=ReadinessResponse(
                    status="not_ready",
                    database_ready=db_ready,
                    schema_version=version,
                    audit_chain_valid=chain_valid,
                    audit_events_count=checked_count,
                    detail="Database schema or audit chain integrity check failed",
                ).model_dump(),
            )

        return JSONResponse(
            status_code=200,
            content=ReadinessResponse(
                status="ready",
                database_ready=True,
                schema_version=version,
                audit_chain_valid=True,
                audit_events_count=checked_count,
            ).model_dump(),
        )

    app.include_router(auth_router)
    app.include_router(api_router)

    return app


def run_server() -> None:
    """Run the Sentinel-V4 FastAPI application via Uvicorn using the app factory."""
    import uvicorn

    cfg = SentinelConfig()
    uvicorn.run(
        "sentinel_v4.api.app:create_app",
        factory=True,
        host=cfg.api_host,
        port=cfg.api_port,
    )

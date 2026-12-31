"""One production ASGI entry point for OIDC and tenant-scoped data routes."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from starlette.middleware.base import RequestResponseEndpoint
from starlette.routing import Match

from beacon.api import ProductionApiSettings, create_app
from beacon.api_tokens import ROUTES as API_TOKEN_ROUTES
from beacon.auth_api import AuthApiSettings, create_auth_app
from beacon.body_limit import BodyLimitMiddleware
from beacon.local_auth import LocalAuthSettings
from beacon.local_auth_api import LocalAuthApiSettings, create_local_auth_app


def create_production_app(
    settings: ProductionApiSettings | None = None,
    client_factory: Callable[[], httpx.Client] = httpx.Client,
) -> FastAPI:
    settings = settings or ProductionApiSettings.from_env()
    data_app = create_app(settings)
    recovery_enabled = (os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ENABLED") in {"auto", "1"}
                        and os.environ.get("BEACON_RECOVERY_SOCKET_PEER") == "1")
    recovery_origin = os.environ.get("BEACON_RUNTIME_LOCAL_RECOVERY_ORIGIN") if recovery_enabled else None
    if isinstance(settings.oidc, LocalAuthSettings):
        auth_app = create_local_auth_app(
            LocalAuthApiSettings(settings.database_url, settings.oidc, recovery_origin), client_factory,
        )
    else:
        auth_app = create_auth_app(
            AuthApiSettings(settings.environment, settings.database_url, settings.oidc, recovery_origin),
            client_factory,
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with auth_app.router.lifespan_context(auth_app):
            async with data_app.router.lifespan_context(data_app):
                yield

    combined = FastAPI(title="Beacon", lifespan=lifespan)
    combined.add_middleware(BodyLimitMiddleware)
    for source in (auth_app, data_app):
        for route in source.router.routes:
            if isinstance(route, APIRoute):
                combined.router.routes.append(route)
    combined.exception_handlers.update(auth_app.exception_handlers)
    combined.exception_handlers.update(data_app.exception_handlers)

    @combined.middleware("http")
    async def no_cache(request: Request, call_next: RequestResponseEndpoint) -> Response:
        response: Response
        if request.headers.getlist("authorization"):
            # Never fall back to cookie authentication, even on a different route or method.
            candidate = next((route for route in combined.router.routes
                              if isinstance(route, APIRoute)
                              and route.matches(request.scope)[0] == Match.FULL), None)
            if (not isinstance(settings.oidc, LocalAuthSettings)
                    or request.headers.get("cookie") or candidate is None
                    or (request.method, candidate.path) not in API_TOKEN_ROUTES):
                response = JSONResponse(status_code=403, content={"error": {"code": "API_SCOPE_DENIED"}})
            else:
                response = await call_next(request)
        else:
            response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # Browsers enforce each CSP header, so keep any route-specific policy.
        response.headers.append("Content-Security-Policy", "frame-ancestors 'none'")
        if recovery_origin is not None:
            response.headers["Referrer-Policy"] = "no-referrer"
        return response

    return combined


def create_app_from_env() -> FastAPI:
    return create_production_app()

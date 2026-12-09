"""FastAPI SSE MCP gateway and in-process A2A sub-router."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import APIRouter, FastAPI, Request, Response, status
from fastapi.responses import JSONResponse

from ai_security_incident_responder.config import Settings, get_settings


def _verify_api_key(request: Request, settings: Settings) -> bool:
    if not settings.require_auth and settings.environment != "production":
        return True
    expected = settings.mcp_api_key
    if not expected:
        return False

    auth_header = request.headers.get("Authorization", "")
    candidate = ""
    if auth_header.startswith("Bearer "):
        candidate = auth_header[7:].strip()
    elif "X-API-Key" in request.headers:
        candidate = request.headers["X-API-Key"].strip()
    elif "apiKey" in request.query_params:
        candidate = request.query_params["apiKey"].strip()

    if not candidate:
        return False
    return hmac.compare_digest(candidate, expected)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create FastAPI application with 10MB limit, timing-safe auth, and A2A routes."""
    cfg = settings if settings is not None else get_settings()
    cfg.validate_production_secrets()

    app = FastAPI(
        title="AI Security Incident Responder",
        version="0.1.0",
    )

    @app.middleware("http")
    async def enforce_payload_ceiling(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > cfg.max_payload_size_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Payload exceeds 10MB limit."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )

        body_bytes = bytearray()
        async for chunk in request.stream():
            body_bytes.extend(chunk)
            if len(body_bytes) > cfg.max_payload_size_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={"detail": "Streaming payload exceeds 10MB limit."},
                )

        request._body = bytes(body_bytes)
        return await call_next(request)

    @app.get("/v1/health")
    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "ai-security-incident-responder"}

    @app.get("/v1/ready")
    @app.get("/ready")
    async def ready() -> dict[str, str]:
        return {"status": "ready"}

    @app.post("/v1/messages")
    async def mcp_messages(request: Request) -> Response:
        if not _verify_api_key(request, cfg):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Unauthorized"},
            )
        payload = await request.json()
        return JSONResponse(content={"status": "accepted", "echo": payload})

    a2a_router = APIRouter()

    @a2a_router.get("/.well-known/agent.json")
    async def agent_card() -> dict[str, Any]:
        return {
            "name": "Compliance & Blast-Radius Policy Agent",
            "version": "0.1.0",
            "capabilities": ["incident-triage", "policy-verification"],
            "uri_prefix": "security://",
        }

    @a2a_router.post("/v1/a2a/tasks")
    async def a2a_tasks(request: Request) -> Response:
        if not _verify_api_key(request, cfg):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Unauthorized"},
            )
        body = await request.json()
        return JSONResponse(content={"status": "queued", "task": body})

    app.include_router(a2a_router)
    return app

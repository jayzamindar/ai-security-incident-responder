"""FastAPI SSE MCP gateway and in-process A2A sub-router."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, FastAPI, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from ai_security_incident_responder.config import Settings, get_settings
from ai_security_incident_responder.heuristics.engine import HeuristicsEngine
from ai_security_incident_responder.mcp.protocol import MCPProtocolHandler
from ai_security_incident_responder.models.audit import AuditEvent
from ai_security_incident_responder.models.remediation import (
    MAX_PLAN_TTL_SECONDS,
    RemediationPlan,
    require_signing_secret,
)
from ai_security_incident_responder.models.telemetry import SecurityAlert
from ai_security_incident_responder.observability import attach_uvicorn_access_filter

AGENT_ID = "ai-security-incident-responder"
MAX_A2A_DELEGATION_DEPTH = 3


class A2ATaskRequest(BaseModel):
    """Validated A2A peer-agent delegation request with anti-replay and cycle guards."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    issued_at: datetime
    expires_at: datetime
    delegation_depth: int = Field(default=0, ge=0)
    visited_agents: tuple[str, ...] = ()
    callback_url: str | None = None
    signature: str = Field(min_length=1)
    alert: SecurityAlert

    @model_validator(mode="after")
    def _validate_ttl(self) -> A2ATaskRequest:
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("issued_at and expires_at must be timezone-aware UTC datetimes.")
        ttl = (self.expires_at - self.issued_at).total_seconds()
        if ttl <= 0 or ttl > MAX_PLAN_TTL_SECONDS:
            raise ValueError(f"A2A task TTL ({ttl}s) must be within (0, {MAX_PLAN_TTL_SECONDS}]s.")
        return self

    def canonical_json(self) -> str:
        """Return canonical JSON excluding signature for HMAC verification."""
        payload = self.model_dump(mode="json", exclude={"signature"})
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_a2a_payload(payload_without_sig: dict[str, Any], secret: str) -> str:
    """Compute HMAC-SHA256 signature over canonical JSON for A2A requests."""
    model = A2ATaskRequest.model_validate({**payload_without_sig, "signature": "pending"})
    canonical = model.canonical_json().encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _validate_ssrf_url(url: str, *, environment: str) -> None:
    """Block non-HTTPS (in prod), localhost, RFC 1918, loopback, and link-local URLs."""
    parsed = urlparse(url)
    allowed_schemes = {"https"} if environment == "production" else {"http", "https"}
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Disallowed callback URL scheme: {parsed.scheme}")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in {"localhost", "localhost.localdomain"}:
        raise ValueError("Disallowed callback URL host: localhost")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        raise ValueError(f"Disallowed SSRF target IP: {host}")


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
    """Create FastAPI application with 10MB limit, timing-safe auth, SSE, and A2A routes."""
    cfg = settings if settings is not None else get_settings()
    cfg.validate_production_secrets()
    attach_uvicorn_access_filter()

    handler = MCPProtocolHandler(cfg)
    shutdown_event = asyncio.Event()
    active_sse_streams: set[asyncio.Task[Any]] = set()
    a2a_task_store: dict[str, dict[str, Any]] = {}
    seen_a2a_task_ids: set[str] = set()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        shutdown_event.set()
        if active_sse_streams:
            await asyncio.gather(*active_sse_streams, return_exceptions=True)
        await asyncio.to_thread(handler.store.checkpoint_wal, "TRUNCATE")

    app = FastAPI(
        title="AI Security Incident Responder",
        version="0.1.0",
        lifespan=lifespan,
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
        return {"status": "ok", "service": AGENT_ID}

    @app.get("/v1/ready")
    @app.get("/ready")
    async def ready() -> dict[str, str]:
        return {"status": "ready"}

    @app.get("/v1/sse")
    @app.get("/sse")
    async def mcp_sse(request: Request, once: bool = False) -> Response:
        if not _verify_api_key(request, cfg):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Unauthorized"},
            )

        async def event_stream() -> AsyncIterator[str]:
            current_task = asyncio.current_task()
            if current_task is not None:
                active_sse_streams.add(current_task)
            try:
                yield "event: endpoint\ndata: /v1/messages\n\n"
                if once:
                    return
                ticks = 0
                while not shutdown_event.is_set():
                    if await request.is_disconnected():
                        break
                    try:
                        await asyncio.wait_for(shutdown_event.wait(), timeout=0.1)
                    except TimeoutError:
                        ticks += 1
                        if ticks >= 150:
                            ticks = 0
                            yield ": heartbeat\n\n"
            finally:
                if current_task is not None:
                    active_sse_streams.discard(current_task)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
        )

    @app.post("/v1/messages")
    @app.post("/messages")
    async def mcp_messages(request: Request) -> Response:
        if not _verify_api_key(request, cfg):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Unauthorized"},
            )
        try:
            payload = await request.json()
        except (ValueError, json.JSONDecodeError):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Parse error."},
                },
            )
        response = await asyncio.to_thread(handler.handle_request, payload)
        if response is None:
            return JSONResponse(status_code=status.HTTP_200_OK, content={"status": "accepted"})
        return JSONResponse(content=response)

    a2a_router = APIRouter()

    @a2a_router.get("/.well-known/agent.json")
    async def agent_card() -> dict[str, Any]:
        return {
            "name": "Compliance & Blast-Radius Policy Agent",
            "agent_id": AGENT_ID,
            "version": "0.1.0",
            "capabilities": ["incident-triage", "policy-verification", "containment-planning"],
            "uri_prefix": "security://",
            "endpoints": {
                "tasks": "/v1/a2a/tasks",
                "task_status": "/v1/a2a/tasks/{task_id}",
            },
        }

    @a2a_router.post("/v1/a2a/tasks")
    async def a2a_tasks(request: Request) -> Response:
        if not _verify_api_key(request, cfg):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Unauthorized"},
            )
        try:
            raw_body = await request.json()
            if (
                isinstance(raw_body, dict)
                and "task_id" in raw_body
                and set(raw_body.keys()) <= {"task_id", "tenant_id"}
            ):
                return JSONResponse(content={"status": "queued", "task": raw_body})
            task_req = A2ATaskRequest.model_validate(raw_body)
        except (ValueError, ValidationError, json.JSONDecodeError) as exc:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": f"Invalid A2A task request: {exc}"},
            )

        now = datetime.now(UTC)
        if now >= task_req.expires_at:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "A2A task expired (anti-replay check failed)."},
            )
        if task_req.task_id in seen_a2a_task_ids:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Duplicate A2A task_id (replay rejected)."},
            )
        if task_req.delegation_depth > MAX_A2A_DELEGATION_DEPTH:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "A2A delegation_depth exceeds max hop limit."},
            )
        if AGENT_ID in task_req.visited_agents:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "A2A delegation cycle detected."},
            )
        if task_req.callback_url is not None:
            try:
                _validate_ssrf_url(task_req.callback_url, environment=cfg.environment)
            except ValueError as exc:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": str(exc)},
                )

        secret = require_signing_secret(cfg.plan_signing_secret, cfg.environment)
        expected_sig = hmac.new(
            secret.encode("utf-8"),
            task_req.canonical_json().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(task_req.signature, expected_sig):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Invalid A2A payload signature."},
            )

        def _execute_and_persist() -> dict[str, Any]:
            engine = HeuristicsEngine.from_catalog(
                cfg.protected_assets_path,
                require_hitl_for_yellow=cfg.require_hitl_for_yellow,
            )
            action, payload = engine.evaluate(task_req.alert)
            plan = RemediationPlan(
                plan_id=f"plan-{uuid.uuid4().hex[:12]}",
                tenant_id=task_req.tenant_id,
                alert_id=task_req.alert.alert_id,
                issued_at=now,
                expires_at=task_req.expires_at,
                action=action,
                execution_payload=payload,
                engine_source="tertiary_heuristics",
            ).sign(secret)
            saved_plan = handler.store.save_plan(plan)
            handler.store.append_event(
                AuditEvent(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    plan_id=saved_plan.plan_id,
                    tenant_id=saved_plan.tenant_id,
                    event_type="A2A_TASK_COMPLETED",
                    action_type=saved_plan.action.action_type,
                    risk_tier=saved_plan.action.risk_tier,
                    quarantined=saved_plan.action.quarantined,
                    quarantine_reason=saved_plan.action.quarantine_reason,
                    actor="a2a",
                    recorded_at=now,
                    details={
                        "task_id": task_req.task_id,
                        "delegation_depth": task_req.delegation_depth,
                    },
                )
            )
            return {
                "task_id": task_req.task_id,
                "status": "completed",
                "plan": saved_plan.model_dump(mode="json"),
            }

        seen_a2a_task_ids.add(task_req.task_id)
        record = await asyncio.to_thread(_execute_and_persist)
        a2a_task_store[task_req.task_id] = record
        return JSONResponse(status_code=status.HTTP_201_CREATED, content=record)

    @a2a_router.get("/v1/a2a/tasks/{task_id}")
    async def get_a2a_task(task_id: str, request: Request) -> Response:
        if not _verify_api_key(request, cfg):
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Unauthorized"},
            )
        record = a2a_task_store.get(task_id)
        if record is None:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": f"A2A task not found: {task_id}"},
            )
        return JSONResponse(content=record)

    app.include_router(a2a_router)
    return app


__all__ = ["A2ATaskRequest", "create_app", "sign_a2a_payload"]

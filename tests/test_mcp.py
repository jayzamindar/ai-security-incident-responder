"""Phase 5 tests for dual-transport MCP (stdio, SSE), auth, 10MB limits, and A2A."""

from __future__ import annotations

import io
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.ledger.memory import MemoryService
from ai_security_incident_responder.ledger.store import AuditLedgerStore
from ai_security_incident_responder.mcp.server_sse import create_app, sign_a2a_payload
from ai_security_incident_responder.mcp.server_stdio import MCPStdioServer
from ai_security_incident_responder.observability import SensitiveQueryParamFilter


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "db_path": tmp_path / "ledger.db",
        "audit_log_dir": tmp_path / "audit_logs",
        "protected_assets_path": Path("config/protected_assets.json"),
        "mcp_api_key": "test-mcp-key-123",
        "plan_signing_secret": "test-signing-secret-123",
        "webhook_secret": "test-webhook-secret-123",
        "require_auth": True,
        "environment": "development",
    }
    defaults.update(overrides)
    return Settings(**defaults)


class _ChunkedBinaryReader(io.RawIOBase):
    """Test stream yielding arbitrary byte chunks to simulate split UTF-8 frames."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)

    def read1(self, _size: int = -1) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class _BrokenPipeWriter(io.BytesIO):
    """Test writer raising BrokenPipeError on write."""

    def write(self, _b: Any) -> int:
        raise BrokenPipeError("pipe closed")


def test_stdio_initialize_tools_prompts_and_resources(tmp_path: Path) -> None:
    """Verify MCP 2024-11-05 negotiation, 4 tools, 2 prompts, and 4 security:// resources."""
    settings = _make_settings(tmp_path)
    store = AuditLedgerStore(settings.db_path)
    MemoryService(store).store_memory(
        memory_id="mem-1",
        tenant_id="tenant-alpha",
        entity_key="93.184.216.34",
        summary="Prior brute force from 93.184.216.34",
    )
    server = MCPStdioServer(settings)

    init_resp = server.handle_message(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8")
    )
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2024-11-05"

    tools_resp = server.handle_message(
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8")
    )
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert tool_names == {
        "lookup_asset_context",
        "recall_tenant_memory",
        "triage_security_incident",
        "get_security_audit_summary",
    }

    lookup_resp = server.handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "lookup_asset_context", "arguments": {"asset": "prod-svc-api"}},
            }
        ).encode("utf-8")
    )
    assert lookup_resp is not None
    lookup_data = json.loads(lookup_resp["result"]["content"][0]["text"])
    assert lookup_data["is_protected_principal"] is True

    recall_resp = server.handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "recall_tenant_memory",
                    "arguments": {"tenant_id": "tenant-alpha", "top_k": 5},
                },
            }
        ).encode("utf-8")
    )
    assert recall_resp is not None
    recall_data = json.loads(recall_resp["result"]["content"][0]["text"])
    assert len(recall_data["memories"]) == 1
    assert "<untrusted_telemetry_data>" in recall_data["memories"][0]

    triage_resp = server.handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "triage_security_incident",
                    "arguments": {
                        "alert_id": "alert-mcp-1",
                        "tenant_id": "tenant-alpha",
                        "severity": "HIGH",
                        "summary": "SSH brute force",
                        "source_ip": "93.184.216.34",
                        "dry_run": True,
                    },
                },
            }
        ).encode("utf-8")
    )
    assert triage_resp is not None
    plan_data = json.loads(triage_resp["result"]["content"][0]["text"])
    assert plan_data["alert_id"] == "alert-mcp-1"
    assert plan_data["plan_signature"]

    summary_resp = server.handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "get_security_audit_summary", "arguments": {}},
            }
        ).encode("utf-8")
    )
    assert summary_resp is not None
    summary_data = json.loads(summary_resp["result"]["content"][0]["text"])
    assert summary_data["total_plans"] >= 1

    prompts_resp = server.handle_message(
        json.dumps({"jsonrpc": "2.0", "id": 7, "method": "prompts/list"}).encode("utf-8")
    )
    assert prompts_resp is not None
    assert {p["name"] for p in prompts_resp["result"]["prompts"]} == {
        "incident_triage_runbook",
        "remediation_rollback_procedure",
    }

    prompt_get = server.handle_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "prompts/get",
                "params": {"name": "incident_triage_runbook", "arguments": {"alert_id": "a-1"}},
            }
        ).encode("utf-8")
    )
    assert prompt_get is not None
    assert "a-1" in prompt_get["result"]["messages"][0]["content"]["text"]

    res_list = server.handle_message(
        json.dumps({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}).encode("utf-8")
    )
    assert res_list is not None
    uris = {r["uri"] for r in res_list["result"]["resources"]}
    assert uris == {
        "security://audit/ledger",
        "security://policies/risk-matrix",
        "security://config/protected-assets",
        "security://runbooks/incident-triage",
    }

    for idx, uri in enumerate(sorted(uris), start=10):
        res_read = server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "resources/read",
                    "params": {"uri": uri},
                }
            ).encode("utf-8")
        )
        assert res_read is not None
        assert res_read["result"]["contents"][0]["uri"] == uri

    # Error branches and notifications
    assert server.handle_message(b"not-json")["error"]["code"] == -32700  # type: ignore[index]
    assert (
        server.handle_message(
            json.dumps({"jsonrpc": "2.0", "id": 99, "method": "unknown/method"}).encode("utf-8")
        )["error"]["code"]  # type: ignore[index]
        == -32601
    )
    assert (
        server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "tools/call",
                    "params": {"name": "no_such_tool", "arguments": {}},
                }
            ).encode("utf-8")
        )["error"]["code"]  # type: ignore[index]
        == -32601
    )
    assert (
        server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "prompts/get",
                    "params": {"name": "no_such_prompt"},
                }
            ).encode("utf-8")
        )["error"]["code"]  # type: ignore[index]
        == -32602
    )
    assert (
        server.handle_message(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "resources/read",
                    "params": {"uri": "security://unknown"},
                }
            ).encode("utf-8")
        )["error"]["code"]  # type: ignore[index]
        == -32602
    )
    assert (
        server.handle_message(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
        )
        is None
    )


def test_stdio_utf8_multibyte_boundary_and_10mb_limit(tmp_path: Path) -> None:
    """Split multibyte UTF-8 across chunks and reject >max_payload_size_bytes with -32600."""
    settings = _make_settings(tmp_path, max_payload_size_bytes=512)
    server = MCPStdioServer(settings)

    # Multibyte euro sign (€ = E2 82 AC) split across read1() boundaries
    msg = (
        json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"note": "cost €100"}},
            ensure_ascii=False,
        ).encode("utf-8")
        + b"\n"
    )
    euro_idx = msg.index(b"\xe2")
    oversized = b"{" + (b"a" * 600) + b"}\n"
    follow_up = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8") + b"\n"

    in_stream = _ChunkedBinaryReader(
        [msg[: euro_idx + 1], msg[euro_idx + 1 :], oversized, follow_up]
    )
    out_stream = io.BytesIO()
    server.serve(stdin=in_stream, stdout=out_stream)  # type: ignore[arg-type]

    lines = [json.loads(line) for line in out_stream.getvalue().decode("utf-8").splitlines()]
    assert len(lines) == 3
    assert lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert lines[1]["error"]["code"] == -32600
    assert lines[2] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_stdio_broken_pipe_handled_cleanly(tmp_path: Path) -> None:
    """BrokenPipeError during stdout write exits cleanly without raising."""
    settings = _make_settings(tmp_path)
    server = MCPStdioServer(settings)
    in_stream = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    server.serve(stdin=in_stream, stdout=_BrokenPipeWriter())


@pytest.mark.asyncio
async def test_sse_auth_fail_closed_and_routes(tmp_path: Path) -> None:
    """Verify Bearer/X-API-Key/query auth, fail-closed 401, and /v1/health + /v1/messages."""
    settings = _make_settings(tmp_path)
    app = create_app(settings)

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as c,
    ):
        assert (await c.get("/v1/health")).status_code == 200
        assert (await c.get("/health")).status_code == 200
        assert (await c.get("/v1/ready")).status_code == 200

        # Missing / invalid auth -> 401
        unauth = await c.post("/v1/messages", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert unauth.status_code == 401
        bad_auth = await c.post(
            "/v1/messages",
            headers={"Authorization": "Bearer wrong-key"},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert bad_auth.status_code == 401

        # Valid Bearer, X-API-Key, and ?apiKey=
        for kwargs in (
            {"headers": {"Authorization": "Bearer test-mcp-key-123"}},
            {"headers": {"X-API-Key": "test-mcp-key-123"}},
            {"params": {"apiKey": "test-mcp-key-123"}},
        ):
            resp = await c.post(
                "/v1/messages",
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                **kwargs,  # type: ignore[arg-type]
            )
            assert resp.status_code == 200
            assert resp.json() == {"jsonrpc": "2.0", "id": 1, "result": {}}

    # Unset MCP_API_KEY with require_auth=True fails closed with 401
    unset_app = create_app(_make_settings(tmp_path, mcp_api_key="", require_auth=True))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=unset_app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/messages",
            headers={"X-API-Key": ""},
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert resp.status_code == 401


@pytest.mark.asyncio
async def test_sse_stream_endpoint_and_10mb_body_guard(tmp_path: Path) -> None:
    """Verify /v1/sse event stream and dual-layer 10MB HTTP 413 body size guard."""
    settings = _make_settings(tmp_path, max_payload_size_bytes=256)
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        async with client.stream(
            "GET",
            "/v1/sse?once=true",
            headers={"X-API-Key": "test-mcp-key-123"},
        ) as resp:
            assert resp.status_code == 200
            first_chunk = ""
            async for line in resp.aiter_lines():
                first_chunk += line + "\n"
                if "data: /v1/messages" in first_chunk:
                    break
            assert "event: endpoint" in first_chunk

        # Fast-path Content-Length 413
        resp_cl = await client.post(
            "/v1/messages",
            headers={"X-API-Key": "test-mcp-key-123", "Content-Length": "9999"},
            content=b"{}",
        )
        assert resp_cl.status_code == 413

        # Streaming chunked body > limit -> 413
        async def _large_chunks() -> Any:
            yield b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"'
            yield b"x" * 300
            yield b'"}'

        resp_stream = await client.post(
            "/v1/messages",
            headers={"X-API-Key": "test-mcp-key-123"},
            content=_large_chunks(),
        )
        assert resp_stream.status_code == 413


def test_sensitive_query_param_filter_redaction(tmp_path: Path) -> None:
    """Verify SensitiveQueryParamFilter masks apiKey in uvicorn.access log records."""
    create_app(_make_settings(tmp_path))
    access_logger = logging.getLogger("uvicorn.access")
    assert any(isinstance(f, SensitiveQueryParamFilter) for f in access_logger.filters)

    flt = SensitiveQueryParamFilter()
    record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/1.1" %d',
        args=("127.0.0.1:1234", "GET", "/v1/sse?apiKey=super-secret-token&foo=1", 200),
        exc_info=None,
    )
    assert flt.filter(record) is True
    formatted = record.getMessage()
    assert "super-secret-token" not in formatted
    assert "apiKey=***&foo=1" in formatted


@pytest.mark.asyncio
async def test_a2a_agent_card_and_task_lifecycle(tmp_path: Path) -> None:
    """Verify A2A agent card, signed task execution, replay/TTL/cycle/SSRF guards."""
    settings = _make_settings(tmp_path)
    app = create_app(settings)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        card = await client.get("/.well-known/agent.json")
        assert card.status_code == 200
        assert card.json()["uri_prefix"] == "security://"

        now = datetime.now(UTC)
        base_payload: dict[str, Any] = {
            "task_id": "a2a-task-1",
            "tenant_id": "tenant-alpha",
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=120)).isoformat(),
            "delegation_depth": 1,
            "visited_agents": ["orchestrator-agent"],
            "callback_url": "https://soc.example.com/callback",
            "alert": {
                "alert_id": "alert-a2a-1",
                "tenant_id": "tenant-alpha",
                "severity": "HIGH",
                "summary": "External scanner probe",
                "source_ip": "93.184.216.34",
                "observed_at": now.isoformat(),
            },
        }
        sig = sign_a2a_payload(base_payload, settings.plan_signing_secret)
        resp = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**base_payload, "signature": sig},
        )
        assert resp.status_code == 201
        assert resp.json()["status"] == "completed"
        assert resp.json()["plan"]["alert_id"] == "alert-a2a-1"

        get_resp = await client.get(
            "/v1/a2a/tasks/a2a-task-1",
            headers={"X-API-Key": "test-mcp-key-123"},
        )
        assert get_resp.status_code == 200
        assert get_resp.json()["task_id"] == "a2a-task-1"

        # Replay of same task_id -> 400
        replay = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**base_payload, "signature": sig},
        )
        assert replay.status_code == 400

        # SSRF link-local metadata URL -> 400
        ssrf_payload = {
            **base_payload,
            "task_id": "a2a-ssrf",
            "callback_url": "http://169.254.169.254/latest",
        }
        ssrf_sig = sign_a2a_payload(ssrf_payload, settings.plan_signing_secret)
        ssrf_resp = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**ssrf_payload, "signature": ssrf_sig},
        )
        assert ssrf_resp.status_code == 400

        # Delegation cycle -> 400
        cycle_payload = {
            **base_payload,
            "task_id": "a2a-cycle",
            "visited_agents": ["ai-security-incident-responder"],
        }
        cycle_sig = sign_a2a_payload(cycle_payload, settings.plan_signing_secret)
        cycle_resp = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**cycle_payload, "signature": cycle_sig},
        )
        assert cycle_resp.status_code == 400

        # Expired task -> 400
        expired_payload = {
            **base_payload,
            "task_id": "a2a-expired",
            "issued_at": (now - timedelta(seconds=200)).isoformat(),
            "expires_at": (now - timedelta(seconds=10)).isoformat(),
        }
        expired_sig = sign_a2a_payload(expired_payload, settings.plan_signing_secret)
        expired_resp = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**expired_payload, "signature": expired_sig},
        )
        assert expired_resp.status_code == 400

        # Delegation depth exceeded -> 400
        deep_payload = {**base_payload, "task_id": "a2a-deep", "delegation_depth": 4}
        deep_sig = sign_a2a_payload(deep_payload, settings.plan_signing_secret)
        deep_resp = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**deep_payload, "signature": deep_sig},
        )
        assert deep_resp.status_code == 400

        # Invalid A2A signature -> 401
        bad_sig_payload = {**base_payload, "task_id": "a2a-badsig"}
        bad_sig_resp = await client.post(
            "/v1/a2a/tasks",
            headers={"X-API-Key": "test-mcp-key-123"},
            json={**bad_sig_payload, "signature": "0" * 64},
        )
        assert bad_sig_resp.status_code == 401

        # Missing A2A task -> 404
        missing_resp = await client.get(
            "/v1/a2a/tasks/no-such-task",
            headers={"X-API-Key": "test-mcp-key-123"},
        )
        assert missing_resp.status_code == 404

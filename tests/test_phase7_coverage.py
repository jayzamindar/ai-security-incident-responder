"""Phase 7 verification tests closing branch/line gaps across CLI, MCP, A2A, and JSONL ledger."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner

from ai_security_incident_responder import cli
from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.ledger.jsonl_exporter import JsonlAuditExporter
from ai_security_incident_responder.mcp.server_sse import (
    A2ATaskRequest,
    _validate_ssrf_url,
    create_app,
    sign_a2a_payload,
)
from ai_security_incident_responder.mcp.server_stdio import MCPStdioServer
from ai_security_incident_responder.models.audit import AuditEvent
from ai_security_incident_responder.models.telemetry import SecurityAlert


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "environment": "development",
        "require_auth": True,
        "mcp_api_key": "local-demo-key",
        "plan_signing_secret": (
            "local-demo-secret-32-chars-minimum-0000"  # pragma: allowlist secret
        ),
        "sqlite_db_path": tmp_path / "ledger.db",
        "audit_log_dir": tmp_path / "audit_logs",
        "protected_assets_path": Path("config/protected_assets.json"),
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_cli_serve_stdio_and_serve_sse_invocations(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    called: dict[str, Any] = {}

    def _fake_serve(self: MCPStdioServer) -> None:
        called["stdio"] = True

    def _fake_uvicorn_run(app: Any, host: str, port: int) -> None:
        called["sse"] = (app.title, host, port)

    monkeypatch.setattr(cli, "get_settings", lambda: _make_settings(tmp_path))
    monkeypatch.setattr(MCPStdioServer, "serve", _fake_serve)
    monkeypatch.setattr(cli.uvicorn, "run", _fake_uvicorn_run)

    runner = CliRunner()
    res_stdio = runner.invoke(cli.main, ["serve-stdio"])
    assert res_stdio.exit_code == 0
    assert called["stdio"] is True

    res_sse = runner.invoke(cli.main, ["serve-sse", "--host", "127.0.0.1", "--port", "9090"])
    assert res_sse.exit_code == 0
    assert called["sse"] == ("AI Security Incident Responder", "127.0.0.1", 9090)


async def test_sse_auth_routes_content_length_and_invalid_json(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, require_auth=True, mcp_api_key="local-demo-key")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/v1/health")).status_code == 200
        assert (await client.get("/ready")).status_code == 200
        assert (await client.get("/v1/ready")).status_code == 200

        # Unauthorized across protected routes
        assert (await client.get("/v1/sse?once=true")).status_code == 401
        assert (await client.post("/v1/messages", json={})).status_code == 401
        assert (await client.post("/v1/a2a/tasks", json={})).status_code == 401
        assert (await client.get("/v1/a2a/tasks/missing")).status_code == 401

        headers = {"Authorization": "Bearer local-demo-key"}
        # Invalid Content-Length header
        bad_len = await client.post(
            "/v1/messages",
            content=b"{}",
            headers={**headers, "Content-Length": "not-an-int"},
        )
        assert bad_len.status_code == 400

        # Invalid JSON body on /v1/messages
        bad_json = await client.post(
            "/v1/messages",
            content=b"{not-json",
            headers={**headers, "Content-Type": "application/json"},
        )
        assert bad_json.status_code == 400
        assert bad_json.json()["error"]["code"] == -32700

        # Authorized SSE once=true stream
        sse_resp = await client.get("/v1/sse?once=true", headers=headers)
        assert sse_resp.status_code == 200
        assert "event: endpoint" in sse_resp.text


async def test_sse_dev_auth_bypass_and_a2a_validation_guards(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, environment="development", require_auth=False)
    app = create_app(cfg)
    now = datetime.now(UTC)
    alert = SecurityAlert(
        alert_id="alert-a2a-01",
        tenant_id="tenant-a",
        severity="HIGH",
        summary="External brute force probe",
        source_ip="198.51.100.77",
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Missing task returns 404 when auth disabled in development
        assert (await client.get("/v1/a2a/tasks/nonexistent")).status_code == 404

        # Invalid A2A schema returns 400
        assert (await client.post("/v1/a2a/tasks", json={"bad": "payload"})).status_code == 400

        # Quick queued stub
        queued = await client.post(
            "/v1/a2a/tasks",
            json={"task_id": "t-q", "tenant_id": "tenant-a"},
        )
        assert queued.status_code == 200
        assert queued.json()["status"] == "queued"

        # Invalid signature returns 401
        valid_base = {
            "task_id": "task-sig-bad",
            "tenant_id": "tenant-a",
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=120)).isoformat(),
            "delegation_depth": 0,
            "visited_agents": [],
            "callback_url": "https://example.com/hook",
            "alert": alert.model_dump(mode="json"),
        }
        res_bad_sig = await client.post(
            "/v1/a2a/tasks",
            json={**valid_base, "signature": "0" * 64},
        )
        assert res_bad_sig.status_code == 401

        # Delegation depth exceeded
        deep_base = {**valid_base, "task_id": "task-deep", "delegation_depth": 5}
        deep_sig = sign_a2a_payload(deep_base, cfg.plan_signing_secret)
        res_deep = await client.post("/v1/a2a/tasks", json={**deep_base, "signature": deep_sig})
        assert res_deep.status_code == 400

        # Delegation cycle detected
        cycle_base = {
            **valid_base,
            "task_id": "task-cycle",
            "visited_agents": ["ai-security-incident-responder"],
        }
        cycle_sig = sign_a2a_payload(cycle_base, cfg.plan_signing_secret)
        res_cycle = await client.post(
            "/v1/a2a/tasks",
            json={**cycle_base, "signature": cycle_sig},
        )
        assert res_cycle.status_code == 400

        # SSRF callback URL rejected
        ssrf_base = {
            **valid_base,
            "task_id": "task-ssrf",
            "callback_url": "http://127.0.0.1:8080/steal",
        }
        ssrf_sig = sign_a2a_payload(ssrf_base, cfg.plan_signing_secret)
        res_ssrf = await client.post("/v1/a2a/tasks", json={**ssrf_base, "signature": ssrf_sig})
        assert res_ssrf.status_code == 400


def test_a2a_model_ttl_and_ssrf_validators() -> None:
    now = datetime.now(UTC)
    alert = SecurityAlert(
        alert_id="alert-ttl",
        tenant_id="tenant-a",
        severity="LOW",
        summary="Benign alert",
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        A2ATaskRequest(
            task_id="t1",
            tenant_id="tenant-a",
            issued_at=datetime(2026, 1, 1, 0, 0, 0),  # noqa: DTZ001
            expires_at=datetime(2026, 1, 1, 0, 1, 0),  # noqa: DTZ001
            signature="abc",
            alert=alert,
        )
    with pytest.raises(ValueError, match="TTL"):
        A2ATaskRequest(
            task_id="t2",
            tenant_id="tenant-a",
            issued_at=now,
            expires_at=now + timedelta(seconds=900),
            signature="abc",
            alert=alert,
        )

    with pytest.raises(ValueError, match="scheme"):
        _validate_ssrf_url("ftp://example.com/file", environment="production")
    with pytest.raises(ValueError, match="localhost"):
        _validate_ssrf_url("https://localhost/hook", environment="production")


def test_stdio_oversized_frame_empty_lines_and_eof_frame(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path, max_payload_size_bytes=64)
    server = MCPStdioServer(cfg)

    oversized = (
        b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"' + b"x" * 100 + b'"}}\n'
    )
    blank = b"   \n"
    eof_valid = b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    stdin = io.BytesIO(oversized + blank + eof_valid)
    stdout = io.BytesIO()

    server.serve(stdin=stdin, stdout=stdout)
    lines = [
        json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines() if line.strip()
    ]
    assert len(lines) == 2
    assert lines[0]["error"]["code"] == -32600
    assert lines[1]["id"] == 2
    assert "tools" in lines[1]["result"]

    # Oversized frame without trailing newline at EOF
    stdin_eof = io.BytesIO(b"x" * 100)
    stdout_eof = io.BytesIO()
    server.serve(stdin=stdin_eof, stdout=stdout_eof)
    eof_lines = [
        json.loads(line)
        for line in stdout_eof.getvalue().decode("utf-8").splitlines()
        if line.strip()
    ]
    assert eof_lines[0]["error"]["code"] == -32600


def test_jsonl_exporter_append_prune_empty_and_nonmatching(tmp_path: Path) -> None:
    log_dir = tmp_path / "audit_logs"
    exporter = JsonlAuditExporter(
        log_dir,
        max_file_bytes=2000,
        max_retention_days=30,
        max_total_bytes=10000,
    )
    # Non-existent dir returns empty
    assert exporter.prune_logs() == []
    assert exporter.read_events() == []

    now = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
    event1 = AuditEvent(
        event_id="evt-1",
        plan_id="plan-1",
        tenant_id="tenant-a",
        event_type="PLAN_CREATED",
        action_type="LOG_BENIGN_ALERT",
        risk_tier="GREEN",
        quarantined=False,
        actor="test",
        recorded_at=now,
    )
    event2 = AuditEvent(
        event_id="evt-2",
        plan_id="plan-2",
        tenant_id="tenant-a",
        event_type="PLAN_CREATED",
        action_type="LOG_BENIGN_ALERT",
        risk_tier="GREEN",
        quarantined=False,
        actor="test",
        recorded_at=now,
    )
    p1 = exporter.export_event(event1, now=now)
    p2 = exporter.export_event(event2, now=now)
    assert p1 == p2

    # Non-matching audit-*.jsonl file is ignored during pruning
    (log_dir / "audit-badname.jsonl").write_text("ignored\n", encoding="utf-8")
    assert exporter.prune_logs(now=now) == []
    assert len(exporter.read_events("2026-12-08")) == 2

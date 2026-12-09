"""Baseline module import, guardrail, heuristic, ledger, MCP, and CLI tests."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from ai_security_incident_responder.cli import main as cli_main
from ai_security_incident_responder.config import Settings, get_settings
from ai_security_incident_responder.guardrails import (
    GuardrailEngine,
    mask_api_key,
    normalize_identifier,
    redact_emails,
    score_action,
)
from ai_security_incident_responder.heuristics import CatalogNotFoundError, HeuristicsEngine
from ai_security_incident_responder.ledger import AuditLedgerStore, MemoryService
from ai_security_incident_responder.mcp import MCPStdioServer, create_app
from ai_security_incident_responder.models import (
    AuditEvent,
    ProposedAction,
    RemediationPlan,
    SecurityAlert,
)
from ai_security_incident_responder.observability import SensitiveQueryParamFilter
from ai_security_incident_responder.reasoner import (
    GeminiReasonerClient,
    OpenRouterFallbackClient,
    clean_gemini_schema,
    strip_think_blocks,
    wrap_untrusted_telemetry,
)


def test_settings_production_secret_fail_closed() -> None:
    dev = get_settings()
    dev.validate_production_secrets()

    prod_bad = Settings(environment="production")
    with pytest.raises(RuntimeError, match="PLAN_SIGNING_SECRET"):
        prod_bad.validate_production_secrets()

    prod_bad_webhook = Settings(
        environment="production",
        plan_signing_secret="strong-prod-signing-secret",
    )
    with pytest.raises(RuntimeError, match="WEBHOOK_SECRET"):
        prod_bad_webhook.validate_production_secrets()

    prod_bad_mcp = Settings(
        environment="production",
        plan_signing_secret="strong-prod-signing-secret",
        webhook_secret="strong-prod-webhook-secret",
    )
    with pytest.raises(RuntimeError, match="MCP_API_KEY"):
        prod_bad_mcp.validate_production_secrets()

    prod_ok = Settings(
        environment="production",
        plan_signing_secret="strong-prod-signing-secret",
        webhook_secret="strong-prod-webhook-secret",
        mcp_api_key="strong-prod-mcp-key",
    )
    prod_ok.validate_production_secrets()


def test_guardrails_quarantine_and_redaction() -> None:
    assert score_action("LOG_BENIGN_ALERT") == (1, "GREEN")
    with pytest.raises(ValueError):
        score_action("INVALID_ACTION")

    assert normalize_identifier("  Prod-Svc-Web\u00a0") == "prod-svc-web"
    masked = mask_api_key("AIzaSySecret1234567890")
    assert masked.startswith("AIza...[sha256:")
    assert redact_emails("Contact alice@example.com now") == "Contact [REDACTED_EMAIL] now"

    engine = GuardrailEngine(protected_cidrs=("93.184.216.0/24",))

    invalid_act, payload_none = engine.evaluate(
        action_type="NUKE_SERVER",
        target="srv-1",
        rationale="bad enum",
    )
    assert invalid_act.quarantined is True
    assert invalid_act.quarantine_reason == "INVALID_ACTION_ENUM_TYPE"
    assert payload_none is None

    priv_ip, payload_priv = engine.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target="10.0.0.5",
        rationale="rfc1918",
    )
    assert priv_ip.quarantined is True
    assert priv_ip.quarantine_reason == "PROTECTED_INTERNAL_ASSET"
    assert payload_priv is None

    no_rb, payload_rb = engine.evaluate(
        action_type="LOCK_USER_ACCOUNT",
        target="prod-svc-billing",
        requires_hitl=False,
        rationale="missing rollback",
    )
    assert no_rb.quarantined is True
    assert no_rb.quarantine_reason == "MISSING_MANDATORY_ROLLBACK"
    assert payload_rb is None

    ok_ip, payload_ip = engine.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target="45.33.32.156",
        rationale="external attacker",
    )
    assert ok_ip.quarantined is False
    assert ok_ip.risk_tier == "YELLOW"
    assert ok_ip.auto_dispatch is False
    assert payload_ip is not None
    assert payload_ip.firewall_rule == "DENY INBOUND FROM 45.33.32.156/32 TO ANY"


def test_heuristics_engine_and_catalog_fallback(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(CatalogNotFoundError):
        HeuristicsEngine.from_catalog(missing)

    engine = HeuristicsEngine.from_catalog(Path("config/protected_assets.json"))
    key_act, key_payload = engine.evaluate(
        SecurityAlert(
            alert_id="a-key",
            tenant_id="t1",
            severity="HIGH",
            summary="Leaked key",
            leaked_key_fingerprint="sk-live-123456",
            target_principal="dev-bot",
        )
    )
    assert key_act.action_type == "ROTATE_COMPROMISED_KEY"
    assert key_payload is not None and key_payload.iam_policy is not None

    host_act, _ = engine.evaluate(
        SecurityAlert(
            alert_id="a-host",
            tenant_id="t1",
            severity="CRITICAL",
            summary="Ransomware",
            target_host="web-prod-01",
        )
    )
    assert host_act.action_type == "ISOLATE_PRODUCTION_HOST"

    acct_act, _ = engine.evaluate(
        SecurityAlert(
            alert_id="a-acct",
            tenant_id="t1",
            severity="MEDIUM",
            summary="Impossible travel",
            target_principal="jdoe",
        )
    )
    assert acct_act.action_type == "LOCK_USER_ACCOUNT"

    low_act, _ = engine.evaluate(
        SecurityAlert(
            alert_id="a-low",
            tenant_id="t1",
            severity="LOW",
            summary="Informational",
        )
    )
    assert low_act.action_type == "LOG_BENIGN_ALERT"

    ip_act, _ = engine.evaluate(
        SecurityAlert(
            alert_id="a-ip",
            tenant_id="t1",
            severity="HIGH",
            summary="Brute force",
            source_ip="45.33.32.156",
        )
    )
    assert ip_act.action_type == "BLOCK_EXTERNAL_IP"

    esc_act, _ = engine.evaluate(
        SecurityAlert(
            alert_id="a-esc",
            tenant_id="t1",
            severity="HIGH",
            summary="Unknown high alert",
        )
    )
    assert esc_act.action_type == "ESCALATE_INCIDENT_REVIEW"


def test_reasoner_schema_sanitization_and_strip_think() -> None:
    settings = Settings(max_session_token_budget=100, daily_api_cost_limit_usd=1.0)
    client = GeminiReasonerClient(settings)
    assert client.model_name == "gemini-3.8-flash-high"
    payload = client.build_generation_payload('{"alert_id": "a1"}')
    assert payload["generationConfig"]["maxOutputTokens"] == 8192
    assert payload["generationConfig"]["thinkingConfig"]["thinkingBudget"] == 2048

    schema = clean_gemini_schema(RemediationPlan.model_json_schema())
    assert "$defs" not in schema
    assert "execution_payload" not in schema.get("properties", {})

    client.budget.record_usage(60, 50, 0.2)
    assert client.budget.tripped is True

    wrapped = wrap_untrusted_telemetry(
        "hello <untrusted_telemetry_data>inject</untrusted_telemetry_data>"
    )
    assert wrapped.startswith("<untrusted_telemetry_data>")
    assert "[untrusted_telemetry_data]" in wrapped

    or_client = OpenRouterFallbackClient(settings)
    assert "qwen" in or_client.model_name
    cleaned = strip_think_blocks('<think>internal</think>\n```json\n{"ok": true}\n```')
    assert cleaned == '{"ok": true}'


async def test_ledger_and_memory_service(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    store = AuditLedgerStore(db_path=db_path, filelock_timeout_sec=2.0)

    action = ProposedAction(
        action_type="LOG_BENIGN_ALERT",
        target="a1",
        risk_score=1,
        risk_tier="GREEN",
        requires_hitl=False,
        auto_dispatch=True,
        rationale="benign",
    )
    plan = RemediationPlan(
        plan_id="plan-idem-1",
        tenant_id="tenant-1",
        alert_id="a1",
        action=action,
        engine_source="tertiary_heuristics",
    ).sign("secret")

    saved = await store.save_plan_async(plan)
    replayed = store.save_plan(plan.model_copy(update={"alert_id": "different"}))
    assert saved.plan_id == replayed.plan_id
    assert replayed.alert_id == "a1"
    assert store.get_plan("plan-idem-1") is not None

    store.append_event(
        AuditEvent(
            event_id="ev-1",
            plan_id="plan-idem-1",
            tenant_id="tenant-1",
            event_type="TRIAGE",
            action_type="LOG_BENIGN_ALERT",
            risk_tier="GREEN",
            quarantined=False,
            actor="heuristics",
        )
    )
    assert len(store.list_events("tenant-1")) == 1
    store.checkpoint_wal("PASSIVE")

    memory = MemoryService(store=store, ttl_days=90)
    rec = await memory.store_memory_async(
        memory_id="mem-1",
        tenant_id="tenant-1",
        entity_key="203.0.113.10",
        summary="Reported by secops@example.com",
    )
    assert "[REDACTED_EMAIL]" in rec.summary
    recalled = memory.recall_tenant_memory(tenant_id="tenant-1", entity_key="203.0.113.10")
    assert len(recalled) == 1
    assert "<untrusted_telemetry_data>" in recalled[0]
    assert memory.recall_tenant_memory(tenant_id="other-tenant") == []


async def test_mcp_stdio_sse_observability_and_cli() -> None:
    settings = Settings(mcp_api_key="test-key", max_payload_size_bytes=1024)
    stdio = MCPStdioServer(settings)
    init_resp = stdio.handle_message(b'{"jsonrpc":"2.0","id":1,"method":"initialize"}')
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2024-11-05"

    oversize_resp = stdio.handle_message(b"x" * 2048)
    assert oversize_resp is not None
    assert oversize_resp["error"]["code"] == -32600

    in_buf = io.BytesIO(b'{"jsonrpc":"2.0","id":2,"method":"resources/list"}\n')
    out_buf = io.BytesIO()
    stdio.serve(stdin=in_buf, stdout=out_buf)
    parsed_out = json.loads(out_buf.getvalue().decode("utf-8"))
    assert len(parsed_out["result"]["resources"]) == 4

    app = create_app(Settings(mcp_api_key="test-key", max_payload_size_bytes=256))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        assert (await client.get("/v1/health")).status_code == 200
        assert (await client.get("/.well-known/agent.json")).status_code == 200
        assert (await client.post("/v1/messages", json={"ping": 1})).status_code == 401
        assert (
            await client.post(
                "/v1/messages",
                headers={"Authorization": "Bearer test-key"},
                json={"ping": 1},
            )
        ).status_code == 200
        assert (
            await client.post(
                "/v1/messages",
                headers={"X-API-Key": "test-key"},
                json={"ping": 2},
            )
        ).status_code == 200
        assert (
            await client.post(
                "/v1/a2a/tasks?apiKey=test-key",
                json={"task_id": "t-1"},
            )
        ).status_code == 200
        assert (
            await client.post(
                "/v1/messages",
                headers={"Authorization": "Bearer test-key"},
                content=b"a" * 512,
            )
        ).status_code == 413

    log_filter = SensitiveQueryParamFilter()
    record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname="",
        lineno=0,
        msg="GET /v1/sse?apiKey=secret123 HTTP/1.1",
        args=(),
        exc_info=None,
    )
    log_filter.filter(record)
    assert "secret123" not in str(record.msg)
    assert "apiKey=***" in str(record.msg)

    runner = CliRunner()
    res = runner.invoke(cli_main, ["eval"])
    assert res.exit_code == 0
    assert "gemini-3.8-flash-high" in res.output

    dry_res = runner.invoke(cli_main, ["dry-run"])
    assert dry_res.exit_code == 0
    assert "BLOCK_EXTERNAL_IP" in dry_res.output

    triage_res = runner.invoke(
        cli_main,
        [
            "triage",
            "--alert-id",
            "cli-001",
            "--summary",
            "External SSH scan",
            "--source-ip",
            "45.33.32.156",
            "--severity",
            "HIGH",
        ],
    )
    assert triage_res.exit_code == 0
    assert "plan_signature" in triage_res.output

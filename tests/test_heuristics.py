"""Phase 4 tests: deterministic heuristics, guardrails, redaction, signing, and dry-run."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from ai_security_incident_responder.cli import main
from ai_security_incident_responder.guardrails.quarantine import (
    GuardrailEngine,
    is_protected_ip,
    is_protected_principal,
)
from ai_security_incident_responder.guardrails.redaction import (
    mask_api_key,
    normalize_identifier,
    redact_emails,
    redact_secrets_and_pii,
)
from ai_security_incident_responder.guardrails.risk_scorer import score_action
from ai_security_incident_responder.guardrails.templates import build_execution_payload
from ai_security_incident_responder.heuristics.account_rules import evaluate_account_alert
from ai_security_incident_responder.heuristics.engine import (
    CatalogNotFoundError,
    HeuristicsEngine,
    load_protected_assets,
)
from ai_security_incident_responder.heuristics.host_isolation_rules import evaluate_host_alert
from ai_security_incident_responder.heuristics.ip_rules import evaluate_ip_alert
from ai_security_incident_responder.heuristics.key_rotation_rules import evaluate_key_alert
from ai_security_incident_responder.models.remediation import (
    MAX_PLAN_TTL_SECONDS,
    PlanIdempotencyStore,
    RemediationPlan,
    require_signing_secret,
)
from ai_security_incident_responder.models.telemetry import SecurityAlert


def test_nfkc_homoglyph_bypasses_blocked() -> None:
    """Fullwidth/NFKC homoglyphs for protected principals and CIDRs must be caught."""
    assert normalize_identifier("  ＰＲＯＤ－ＳＶＣ－ＤＢ  ") == "prod-svc-db"
    assert is_protected_principal("ｐｒｏｄ－ｓｖｃ－ｄｂ") is True
    assert is_protected_principal("ＡＤＭＩＮ－ｒｏｏｔ") is True
    assert is_protected_ip("１０．０．０．１") is True
    assert is_protected_ip("１９２．１６８．１．５") is True
    assert is_protected_ip("not-an-ip") is True  # Fail-closed on malformed IP


@pytest.mark.parametrize(
    "protected_target",
    [
        "10.1.2.3",
        "172.16.0.10",
        "192.168.10.20",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "203.0.113.5",  # custom allowlisted gateway CIDR below
    ],
)
def test_protected_cidr_and_gateway_floor_quarantined(protected_target: str) -> None:
    """BLOCK_EXTERNAL_IP on private, loopback, link-local, or allowlisted CIDRs quarantines."""
    engine = GuardrailEngine(protected_cidrs=("203.0.113.0/24",))
    action, payload = engine.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target=protected_target,
        rationale="Suspicious traffic observed",
    )
    assert action.quarantined is True
    assert action.quarantine_reason == "PROTECTED_INTERNAL_ASSET"
    assert action.risk_tier == "QUARANTINE"
    assert action.auto_dispatch is False
    assert payload is None


def test_protected_assets_catalog_lookup_and_errors(tmp_path: Path) -> None:
    """Missing, corrupt, or invalid protected_assets.json must raise CatalogNotFoundError."""
    missing = tmp_path / "missing.json"
    with pytest.raises(CatalogNotFoundError):
        load_protected_assets(missing)

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    with pytest.raises(CatalogNotFoundError):
        load_protected_assets(corrupt)

    invalid_schema = tmp_path / "invalid.json"
    invalid_schema.write_text(json.dumps({"unexpected": []}), encoding="utf-8")
    with pytest.raises(CatalogNotFoundError):
        HeuristicsEngine.from_catalog(invalid_schema)

    valid = tmp_path / "protected_assets.json"
    valid.write_text(
        json.dumps(
            {
                "protected_cidrs": ["198.51.100.0/24"],
                "protected_principal_prefixes": ["prod-svc-", "admin-", "sec-ops-"],
            }
        ),
        encoding="utf-8",
    )
    engine = HeuristicsEngine.from_catalog(valid)
    alert = SecurityAlert(
        alert_id="ALT-CAT-001",
        tenant_id="tenant-a",
        severity="HIGH",
        summary="Probe on gateway",
        source_ip="198.51.100.42",
    )
    action, payload = engine.evaluate(alert)
    assert action.quarantined is True
    assert action.quarantine_reason == "PROTECTED_INTERNAL_ASSET"
    assert payload is None


def test_deterministic_payload_overwriting_and_no_iam_wildcards() -> None:
    """GuardrailEngine unconditionally overwrites LLM payloads and forbids IAM wildcards."""
    engine = GuardrailEngine()
    hallucinated_llm_payload = {
        "firewall_rule": "ALLOW ALL FROM ANY",
        "iam_policy": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
        "cli_command": "rm -rf /",
        "rollback": "echo noop",
    }
    action, payload = engine.evaluate(
        action_type="ROTATE_COMPROMISED_KEY",
        target="svc-billing-key-01",
        rationale="Leaked key rotation",
        requires_hitl=True,
        mitigations=("revoke_old_key",),
        rollback_token="rb-key-01",
        llm_execution_payload=hallucinated_llm_payload,
    )
    assert action.quarantined is False
    assert payload is not None
    assert payload.cli_command == "soc-iam rotate-key --key-id svc-billing-key-01"
    assert payload.rollback == "soc-iam restore-key-version --key-id svc-billing-key-01"
    assert payload.iam_policy is not None
    serialized_policy = json.dumps(payload.iam_policy)
    assert "*" not in serialized_policy


def test_pii_and_secret_redaction_preserves_external_ip() -> None:
    """API keys are masked (4-char prefix + SHA-256) and emails redacted; external IP kept."""
    raw_secret = "sk-live-super-secret-token-9876"
    expected_digest = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
    assert mask_api_key(raw_secret) == f"sk-l...[sha256:{expected_digest}]"
    assert mask_api_key("abc") == f"****...[sha256:{hashlib.sha256(b'abc').hexdigest()}]"

    msg = "User alice.smith@example.com triggered alert from 93.184.216.34"
    redacted = redact_secrets_and_pii(msg)
    assert "alice.smith@example.com" not in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "93.184.216.34" in redacted
    assert redact_emails(msg) == redacted

    engine = GuardrailEngine()
    action, _ = engine.evaluate(
        action_type="LOCK_USER_ACCOUNT",
        target="alice.smith",
        rationale="Locked alice.smith@example.com after brute force from 93.184.216.34",
        requires_hitl=True,
        mitigations=("revoke_active_sessions",),
        rollback_token="rb-001",
    )
    assert "alice.smith@example.com" not in action.rationale
    assert "93.184.216.34" in action.rationale


def test_risk_quarantine_invalid_enum_and_invalid_target() -> None:
    """Risk >= 3 without rollback/mitigations, invalid enum, and unsafe target quarantine."""
    engine = GuardrailEngine()

    invalid_action, invalid_payload = engine.evaluate(
        action_type="DROP_DATABASE",
        target="prod-db",
        rationale="Hallucinated action",
    )
    assert invalid_action.quarantined is True
    assert invalid_action.quarantine_reason == "INVALID_ACTION_ENUM_TYPE"
    assert invalid_payload is None

    unmitigated_action, unmitigated_payload = engine.evaluate(
        action_type="ISOLATE_PRODUCTION_HOST",
        target="web-prod-01",
        rationale="Ransomware indicator",
        requires_hitl=False,
    )
    assert unmitigated_action.quarantined is True
    assert unmitigated_action.quarantine_reason == "MISSING_MANDATORY_ROLLBACK"
    assert unmitigated_payload is None

    unsafe_target_action, unsafe_target_payload = engine.evaluate(
        action_type="ESCALATE_INCIDENT_REVIEW",
        target="bad target; rm -rf /",
        rationale="Injection attempt",
    )
    assert unsafe_target_action.quarantined is True
    assert unsafe_target_action.quarantine_reason == "INVALID_TARGET_IDENTIFIER"
    assert unsafe_target_payload is None

    with pytest.raises(ValueError):
        score_action("NOT_A_REAL_ACTION")
    with pytest.raises(ValueError):
        build_execution_payload("NOT_A_REAL_ACTION", "target")  # type: ignore[arg-type]


def test_heuristics_rule_routing_and_specialized_modules() -> None:
    """HeuristicsEngine routes key, host, account, IP, low-severity, and fallback alerts."""
    engine = HeuristicsEngine(protected_cidrs=("10.0.0.0/8",))
    guardrails = GuardrailEngine(protected_cidrs=("10.0.0.0/8",))

    key_alert = SecurityAlert(
        alert_id="ALT-K1",
        tenant_id="t1",
        severity="HIGH",
        summary="Leaked key",
        leaked_key_fingerprint="AIzaSyDummyKey1234567890",
        target_principal="prod-svc-payments",
    )
    key_action, key_payload = engine.evaluate(key_alert)
    assert key_action.action_type == "ROTATE_COMPROMISED_KEY"
    assert key_action.quarantined is False
    assert key_payload is not None

    host_alert = SecurityAlert(
        alert_id="ALT-H1",
        tenant_id="t1",
        severity="CRITICAL",
        summary="Lateral movement",
        target_host="prod-api-01",
    )
    host_action, host_payload = engine.evaluate(host_alert)
    assert host_action.action_type == "ISOLATE_PRODUCTION_HOST"
    assert host_payload is not None and host_payload.firewall_rule is not None

    acct_alert = SecurityAlert(
        alert_id="ALT-A1",
        tenant_id="t1",
        severity="MEDIUM",
        summary="Impossible travel",
        target_principal="admin-ops",
    )
    acct_action, acct_payload = engine.evaluate(acct_alert)
    assert acct_action.action_type == "LOCK_USER_ACCOUNT"
    assert acct_payload is not None and acct_payload.iam_policy is not None

    low_ip_alert = SecurityAlert(
        alert_id="ALT-IP-LOW",
        tenant_id="t1",
        severity="LOW",
        summary="Benign scan",
        source_ip="93.184.216.34",
    )
    low_action, low_payload = evaluate_ip_alert(low_ip_alert, guardrails)
    assert low_action.action_type == "LOG_BENIGN_ALERT"
    assert low_action.auto_dispatch is True
    assert low_payload is not None

    missing_ip_alert = SecurityAlert(
        alert_id="ALT-IP-NONE",
        tenant_id="t1",
        severity="MEDIUM",
        summary="Missing IP",
    )
    esc_action, _ = evaluate_ip_alert(missing_ip_alert, guardrails)
    assert esc_action.action_type == "ESCALATE_INCIDENT_REVIEW"

    # Direct module coverage for low-severity and unclassified fallback in engine
    benign_action, _ = engine.evaluate(
        SecurityAlert(alert_id="ALT-LOW", tenant_id="t1", severity="LOW", summary="Noise")
    )
    assert benign_action.action_type == "LOG_BENIGN_ALERT"

    unclassified_action, _ = engine.evaluate(
        SecurityAlert(alert_id="ALT-MED", tenant_id="t1", severity="MEDIUM", summary="Unknown")
    )
    assert unclassified_action.action_type == "ESCALATE_INCIDENT_REVIEW"

    # Direct calls to specialized evaluators
    assert evaluate_key_alert(key_alert, guardrails)[0].action_type == "ROTATE_COMPROMISED_KEY"
    assert evaluate_account_alert(acct_alert, guardrails)[0].action_type == "LOCK_USER_ACCOUNT"
    assert evaluate_host_alert(host_alert, guardrails)[0].action_type == "ISOLATE_PRODUCTION_HOST"


def test_canonical_hmac_signing_anti_replay_and_idempotency() -> None:
    """Signing, constant-time verification, <=300s TTL, and idempotency deduplication."""
    with pytest.raises(RuntimeError):
        require_signing_secret("", "production")

    secret = require_signing_secret("test-signing-secret-xyz", "production")
    engine = GuardrailEngine()
    action, payload = engine.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target="93.184.216.34",
        rationale="External brute force",
    )
    now = datetime.now(UTC)
    plan = RemediationPlan(
        plan_id="plan-100",
        tenant_id="tenant-1",
        alert_id="ALT-100",
        issued_at=now,
        expires_at=now + timedelta(seconds=MAX_PLAN_TTL_SECONDS),
        action=action,
        execution_payload=payload,
        engine_source="tertiary_heuristics",
    )
    with pytest.raises(RuntimeError):
        plan.sign("")

    signed = plan.sign(secret)
    assert signed.verify_signature(secret, now=now + timedelta(seconds=10)) is True
    assert signed.verify_signature("", now=now) is False
    # Anti-replay TTL boundary: current_time >= expires_at must fail
    assert (
        signed.verify_signature(secret, now=now + timedelta(seconds=MAX_PLAN_TTL_SECONDS)) is False
    )
    # Tamper detection
    tampered = signed.model_copy(update={"alert_id": "ALT-TAMPERED"})
    assert tampered.verify_signature(secret, now=now) is False

    store = PlanIdempotencyStore()
    first, is_dup_1 = store.register_or_get(signed, idempotency_key="idem-abc")
    second, is_dup_2 = store.register_or_get(signed, idempotency_key="idem-abc")
    third, is_dup_3 = store.register_or_get(signed)
    assert is_dup_1 is False
    assert is_dup_2 is True
    assert is_dup_3 is True
    assert first == second == third
    assert store.is_replayed("plan-100") is True
    assert store.is_replayed("plan-999") is False


def test_dry_run_tier2_yellow_default_and_cli() -> None:
    """Tier-2 YELLOW defaults to auto_dispatch=False unless HITL disabled + dispatch=True."""
    engine_default = GuardrailEngine(require_hitl_for_yellow=True)
    action_default, _ = engine_default.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target="93.184.216.34",
        rationale="External probe",
        auto_dispatch=True,
    )
    assert action_default.risk_tier == "YELLOW"
    assert action_default.auto_dispatch is False

    engine_auto = GuardrailEngine(require_hitl_for_yellow=False)
    action_auto, _ = engine_auto.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target="93.184.216.34",
        rationale="External probe",
        auto_dispatch=True,
    )
    assert action_auto.auto_dispatch is True

    runner = CliRunner()
    res_dry = runner.invoke(main, ["dry-run", "--source-ip", "93.184.216.34"])
    assert res_dry.exit_code == 0, res_dry.output
    data_dry = json.loads(res_dry.output)
    assert data_dry["action"]["auto_dispatch"] is False

    res_triage = runner.invoke(
        main,
        [
            "triage",
            "--alert-id",
            "ALT-CLI-1",
            "--summary",
            "CLI dry-run test",
            "--source-ip",
            "93.184.216.34",
            "--severity",
            "HIGH",
            "--dry-run",
        ],
    )
    assert res_triage.exit_code == 0, res_triage.output
    data_triage = json.loads(res_triage.output)
    assert data_triage["action"]["auto_dispatch"] is False
    assert data_triage["plan_signature"] != ""

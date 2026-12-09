"""Baseline schema, ActionType enum, TTL, and HMAC signing contract tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from ai_security_incident_responder.models import (
    ACTION_TYPES,
    MAX_PLAN_TTL_SECONDS,
    AuditEvent,
    ExecutionPayload,
    MemoryRecord,
    ProposedAction,
    RemediationPlan,
    SecurityAlert,
    SkillManifest,
    TelemetryBatch,
)


def _sample_action() -> ProposedAction:
    return ProposedAction(
        action_type="BLOCK_EXTERNAL_IP",
        target="203.0.113.42",
        risk_score=2,
        risk_tier="YELLOW",
        requires_hitl=True,
        auto_dispatch=False,
        rationale="Observed brute-force probe from external IP.",
    )


def test_action_type_enum_contains_six_canonical_members() -> None:
    assert ACTION_TYPES == (
        "LOG_BENIGN_ALERT",
        "BLOCK_EXTERNAL_IP",
        "ESCALATE_INCIDENT_REVIEW",
        "ROTATE_COMPROMISED_KEY",
        "LOCK_USER_ACCOUNT",
        "ISOLATE_PRODUCTION_HOST",
    )


def test_models_forbid_extra_fields_and_are_frozen() -> None:
    with pytest.raises(ValidationError):
        SecurityAlert(
            alert_id="a1",
            tenant_id="t1",
            summary="test",
            unexpected_field="boom",  # type: ignore[call-arg]
        )

    alert = SecurityAlert(alert_id="a1", tenant_id="t1", summary="test")
    with pytest.raises(ValidationError):
        alert.summary = "mutated"  # type: ignore[misc]


def test_proposed_action_rejects_invalid_enum_and_out_of_range_score() -> None:
    with pytest.raises(ValidationError):
        ProposedAction(
            action_type="DROP_DATABASE",  # type: ignore[arg-type]
            target="db-1",
            risk_score=5,
            risk_tier="RED",
            requires_hitl=True,
            rationale="invalid",
        )

    with pytest.raises(ValidationError):
        ProposedAction(
            action_type="LOG_BENIGN_ALERT",
            target="a1",
            risk_score=6,
            risk_tier="GREEN",
            requires_hitl=False,
            rationale="score too high",
        )


def test_remediation_plan_ttl_and_hmac_signing() -> None:
    now = datetime.now(UTC)
    plan = RemediationPlan(
        plan_id="plan-001",
        tenant_id="tenant-alpha",
        alert_id="alert-001",
        issued_at=now,
        expires_at=now + timedelta(seconds=MAX_PLAN_TTL_SECONDS),
        action=_sample_action(),
        execution_payload=ExecutionPayload(
            firewall_rule="DENY INBOUND FROM 203.0.113.42/32 TO ANY",
            cli_command="soc-fw block-cidr --cidr 203.0.113.42/32",
            rollback="soc-fw unblock-cidr --cidr 203.0.113.42/32",
        ),
        engine_source="tertiary_heuristics",
    ).sign("test-secret")

    assert plan.verify_signature("test-secret", now=now + timedelta(seconds=60)) is True
    assert plan.verify_signature("wrong-secret", now=now + timedelta(seconds=60)) is False
    assert plan.verify_signature("test-secret", now=now + timedelta(seconds=301)) is False

    tampered = plan.model_copy(update={"alert_id": "alert-999"})
    assert tampered.verify_signature("test-secret", now=now + timedelta(seconds=60)) is False


def test_remediation_plan_rejects_excessive_ttl_or_naive_datetime() -> None:
    now = datetime.now(UTC)
    with pytest.raises(ValidationError):
        RemediationPlan(
            plan_id="plan-bad-ttl",
            tenant_id="t1",
            alert_id="a1",
            issued_at=now,
            expires_at=now + timedelta(seconds=301),
            action=_sample_action(),
            engine_source="tertiary_heuristics",
        )

    with pytest.raises(ValidationError):
        RemediationPlan(
            plan_id="plan-bad-order",
            tenant_id="t1",
            alert_id="a1",
            issued_at=now,
            expires_at=now,
            action=_sample_action(),
            engine_source="tertiary_heuristics",
        )

    naive = datetime(2026, 1, 1, 0, 0, 0)  # noqa: DTZ001
    with pytest.raises(ValidationError):
        RemediationPlan(
            plan_id="plan-naive",
            tenant_id="t1",
            alert_id="a1",
            issued_at=naive,
            expires_at=naive + timedelta(seconds=60),
            action=_sample_action(),
            engine_source="tertiary_heuristics",
        )


def test_audit_batch_and_skill_contracts() -> None:
    now = datetime.now(UTC)
    alert = SecurityAlert(alert_id="a1", tenant_id="t1", summary="Port scan")
    batch = TelemetryBatch(batch_id="b1", tenant_id="t1", alerts=(alert,))
    assert len(batch.alerts) == 1

    event = AuditEvent(
        event_id="ev-1",
        plan_id="plan-1",
        tenant_id="t1",
        event_type="PLAN_CREATED",
        action_type="LOG_BENIGN_ALERT",
        risk_tier="GREEN",
        quarantined=False,
        actor="system",
    )
    assert event.quarantined is False

    mem = MemoryRecord(
        memory_id="m1",
        tenant_id="t1",
        entity_key="203.0.113.42",
        summary="Prior scanner",
        expires_at=now + timedelta(days=90),
    )
    assert mem.tenant_id == "t1"

    skill = SkillManifest(
        name="ip-containment",
        version="1.0.0",
        description="Block external malicious IPs",
        allowed_actions=("BLOCK_EXTERNAL_IP",),
        entrypoint_prompt="ip_containment.md",
    )
    assert skill.requires_hitl is True

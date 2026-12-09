"""Deterministic user/service account lockout heuristics."""

from __future__ import annotations

from ai_security_incident_responder.guardrails.quarantine import GuardrailEngine
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert


def evaluate_account_alert(
    alert: SecurityAlert,
    guardrails: GuardrailEngine,
) -> tuple[ProposedAction, ExecutionPayload | None]:
    """Evaluate anomalous authentication or account compromise deterministically."""
    target = alert.target_principal or alert.alert_id
    return guardrails.evaluate(
        action_type="LOCK_USER_ACCOUNT",
        target=target,
        requires_hitl=True,
        mitigations=("revoke_active_sessions", "require_mfa_reset"),
        rollback_token=f"rb-acct-{alert.alert_id}",
        rationale=f"Anomalous auth activity on principal {target}; HITL lockout queued.",
    )

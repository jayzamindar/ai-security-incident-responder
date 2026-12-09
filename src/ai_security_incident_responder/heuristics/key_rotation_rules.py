"""Deterministic compromised API key rotation heuristics."""

from __future__ import annotations

from ai_security_incident_responder.guardrails.quarantine import GuardrailEngine
from ai_security_incident_responder.guardrails.redaction import mask_api_key
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert


def evaluate_key_alert(
    alert: SecurityAlert,
    guardrails: GuardrailEngine,
) -> tuple[ProposedAction, ExecutionPayload | None]:
    """Evaluate a leaked or compromised API key alert deterministically."""
    raw_key = alert.leaked_key_fingerprint or alert.alert_id
    masked = mask_api_key(raw_key)
    target = alert.target_principal or alert.alert_id
    return guardrails.evaluate(
        action_type="ROTATE_COMPROMISED_KEY",
        target=target,
        requires_hitl=True,
        mitigations=("revoke_old_key", "notify_key_owner"),
        rollback_token=f"rb-key-{alert.alert_id}",
        rationale=f"Compromised credential detected ({masked}); rotation requires HITL.",
    )

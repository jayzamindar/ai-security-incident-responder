"""Deterministic production host isolation heuristics."""

from __future__ import annotations

from ai_security_incident_responder.guardrails.quarantine import GuardrailEngine
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert


def evaluate_host_alert(
    alert: SecurityAlert,
    guardrails: GuardrailEngine,
) -> tuple[ProposedAction, ExecutionPayload | None]:
    """Evaluate compromised host telemetry deterministically."""
    target = alert.target_host or alert.alert_id
    return guardrails.evaluate(
        action_type="ISOLATE_PRODUCTION_HOST",
        target=target,
        requires_hitl=True,
        mitigations=("preserve_memory_snapshot", "drain_load_balancer"),
        rollback_token=f"rb-host-{alert.alert_id}",
        rationale=f"Host compromise indicators on {target}; HITL isolation queued.",
    )

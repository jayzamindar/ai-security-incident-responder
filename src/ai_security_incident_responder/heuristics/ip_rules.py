"""Deterministic IP containment heuristics."""

from __future__ import annotations

from ai_security_incident_responder.guardrails.quarantine import GuardrailEngine
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert


def evaluate_ip_alert(
    alert: SecurityAlert,
    guardrails: GuardrailEngine,
) -> tuple[ProposedAction, ExecutionPayload | None]:
    """Evaluate a suspicious source IP alert deterministically."""
    if not alert.source_ip:
        return guardrails.evaluate(
            action_type="ESCALATE_INCIDENT_REVIEW",
            target=alert.alert_id,
            rationale="Missing source_ip on IP alert; escalating for SOC review.",
        )
    if alert.severity == "LOW":
        return guardrails.evaluate(
            action_type="LOG_BENIGN_ALERT",
            target=alert.alert_id,
            rationale=f"Low-severity IP alert from {alert.source_ip} logged as benign.",
        )
    return guardrails.evaluate(
        action_type="BLOCK_EXTERNAL_IP",
        target=alert.source_ip,
        rationale=f"Deterministic IP containment for {alert.severity} alert {alert.alert_id}.",
    )

"""Deterministic 1-5 risk scoring and Traffic-Light tier mapping."""

from __future__ import annotations

from ai_security_incident_responder.models.telemetry import ActionType, RiskTier

_ACTION_RISK_MAP: dict[ActionType, tuple[int, RiskTier]] = {
    "LOG_BENIGN_ALERT": (1, "GREEN"),
    "BLOCK_EXTERNAL_IP": (2, "YELLOW"),
    "ESCALATE_INCIDENT_REVIEW": (2, "YELLOW"),
    "ROTATE_COMPROMISED_KEY": (3, "RED"),
    "LOCK_USER_ACCOUNT": (4, "RED"),
    "ISOLATE_PRODUCTION_HOST": (5, "RED"),
}


def score_action(action_type: str) -> tuple[int, RiskTier]:
    """Return deterministic (risk_score, risk_tier) for a valid ActionType."""
    if action_type not in _ACTION_RISK_MAP:
        raise ValueError(f"Invalid ActionType: {action_type!r}")
    typed_action: ActionType = action_type
    return _ACTION_RISK_MAP[typed_action]

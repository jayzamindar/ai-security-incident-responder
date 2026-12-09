"""Fail-closed quarantine engine and protected asset enforcement."""

from __future__ import annotations

import ipaddress
from typing import Any

from ai_security_incident_responder.guardrails.redaction import (
    normalize_identifier,
    redact_emails,
)
from ai_security_incident_responder.guardrails.risk_scorer import score_action
from ai_security_incident_responder.guardrails.templates import build_execution_payload
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import ACTION_TYPES, ActionType

_PROTECTED_PRINCIPAL_PREFIXES: tuple[str, ...] = ("prod-svc-", "admin-")


def is_protected_ip(target: str, protected_cidrs: tuple[str, ...] = ()) -> bool:
    """Return True if target IP/CIDR is private, loopback, link-local, or allowlisted."""
    try:
        net = ipaddress.ip_network(normalize_identifier(target), strict=False)
    except ValueError:
        return True  # Fail closed on malformed IP/CIDR
    if net.is_private or net.is_loopback or net.is_link_local or net.is_reserved:
        return True
    for raw_cidr in protected_cidrs:
        protected_net = ipaddress.ip_network(raw_cidr, strict=False)
        if net.version == protected_net.version and net.overlaps(protected_net):
            return True
    return False


def is_protected_principal(
    target: str,
    protected_prefixes: tuple[str, ...] = _PROTECTED_PRINCIPAL_PREFIXES,
) -> bool:
    """Return True if NFKC-normalized target matches protected service/admin prefixes."""
    normalized = normalize_identifier(target)
    normalized_prefixes = tuple(normalize_identifier(prefix) for prefix in protected_prefixes)
    return normalized.startswith(normalized_prefixes)


class GuardrailEngine:
    """Deterministic safety guardrail and execution payload synthesizer."""

    def __init__(
        self,
        protected_cidrs: tuple[str, ...] = (),
        protected_principal_prefixes: tuple[str, ...] = _PROTECTED_PRINCIPAL_PREFIXES,
        require_hitl_for_yellow: bool = True,
    ) -> None:
        self._protected_cidrs = protected_cidrs
        self._protected_principal_prefixes = protected_principal_prefixes
        self._require_hitl_for_yellow = require_hitl_for_yellow

    def evaluate(
        self,
        *,
        action_type: str,
        target: str,
        rationale: str,
        requires_hitl: bool = False,
        mitigations: tuple[str, ...] = (),
        rollback_token: str | None = None,
        auto_dispatch: bool = False,
        llm_execution_payload: dict[str, Any] | None = None,
    ) -> tuple[ProposedAction, ExecutionPayload | None]:
        """Validate action against enum, protected floors, and mitigation rules."""
        # Unconditionally discard LLM-supplied execution payload; synthesis is deterministic.
        _ = llm_execution_payload
        sanitized_rationale = redact_emails(rationale)
        if action_type not in ACTION_TYPES:
            return (
                ProposedAction(
                    action_type="ESCALATE_INCIDENT_REVIEW",
                    target=target or "unknown",
                    risk_score=5,
                    risk_tier="QUARANTINE",
                    requires_hitl=True,
                    auto_dispatch=False,
                    quarantined=True,
                    quarantine_reason="INVALID_ACTION_ENUM_TYPE",
                    rationale=f"Quarantined invalid action {action_type!r}: {sanitized_rationale}",
                ),
                None,
            )

        typed_action: ActionType = action_type
        risk_score, risk_tier = score_action(typed_action)

        if typed_action == "BLOCK_EXTERNAL_IP" and is_protected_ip(target, self._protected_cidrs):
            return (
                ProposedAction(
                    action_type=typed_action,
                    target=target,
                    risk_score=risk_score,
                    risk_tier="QUARANTINE",
                    requires_hitl=True,
                    auto_dispatch=False,
                    quarantined=True,
                    quarantine_reason="PROTECTED_INTERNAL_ASSET",
                    rationale=f"Blocked internal/protected IP containment: {sanitized_rationale}",
                ),
                None,
            )

        needs_mandatory_mitigation = risk_score >= 3 or (
            typed_action in {"LOCK_USER_ACCOUNT", "ROTATE_COMPROMISED_KEY"}
            and is_protected_principal(target, self._protected_principal_prefixes)
        )
        if needs_mandatory_mitigation and (
            not requires_hitl or not mitigations or not rollback_token
        ):
            return (
                ProposedAction(
                    action_type=typed_action,
                    target=target,
                    risk_score=risk_score,
                    risk_tier="QUARANTINE",
                    requires_hitl=True,
                    auto_dispatch=False,
                    mitigations=mitigations,
                    rollback_token=rollback_token,
                    quarantined=True,
                    quarantine_reason="MISSING_MANDATORY_ROLLBACK",
                    rationale=f"Missing HITL/mitigations/rollback: {sanitized_rationale}",
                ),
                None,
            )

        try:
            payload = build_execution_payload(typed_action, target)
        except ValueError as exc:
            return (
                ProposedAction(
                    action_type=typed_action,
                    target=target,
                    risk_score=risk_score,
                    risk_tier="QUARANTINE",
                    requires_hitl=True,
                    auto_dispatch=False,
                    quarantined=True,
                    quarantine_reason="INVALID_TARGET_IDENTIFIER",
                    rationale=f"Template synthesis failed ({exc}): {sanitized_rationale}",
                ),
                None,
            )

        effective_auto_dispatch = False
        if risk_tier == "GREEN":
            effective_auto_dispatch = True
        elif risk_tier == "YELLOW":
            effective_auto_dispatch = (not self._require_hitl_for_yellow) and auto_dispatch

        return (
            ProposedAction(
                action_type=typed_action,
                target=target,
                risk_score=risk_score,
                risk_tier=risk_tier,
                requires_hitl=requires_hitl or (risk_tier != "GREEN"),
                auto_dispatch=effective_auto_dispatch,
                mitigations=mitigations,
                rollback_token=rollback_token,
                quarantined=False,
                quarantine_reason=None,
                rationale=sanitized_rationale,
            ),
            payload,
        )

"""Tertiary Deterministic SRE Heuristics Engine and protected catalog loader."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from ai_security_incident_responder.guardrails.quarantine import GuardrailEngine
from ai_security_incident_responder.heuristics.account_rules import evaluate_account_alert
from ai_security_incident_responder.heuristics.host_isolation_rules import evaluate_host_alert
from ai_security_incident_responder.heuristics.ip_rules import evaluate_ip_alert
from ai_security_incident_responder.heuristics.key_rotation_rules import evaluate_key_alert
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert


class CatalogNotFoundError(RuntimeError):
    """Raised when config/protected_assets.json is missing, unreadable, or invalid."""


class ProtectedAssetsCatalog(BaseModel):
    """Validated schema for protected CIDRs and principal prefixes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protected_cidrs: tuple[str, ...]
    protected_principal_prefixes: tuple[str, ...]


def load_protected_assets(path: Path) -> ProtectedAssetsCatalog:
    """Load and validate protected assets catalog with explicit UTF-8 encoding."""
    if not path.exists() or path.is_symlink():
        raise CatalogNotFoundError(f"Protected assets catalog missing or symlinked: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        return ProtectedAssetsCatalog.model_validate(data)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise CatalogNotFoundError(f"Failed to load protected assets catalog: {exc}") from exc


class HeuristicsEngine:
    """Offline deterministic security triage engine."""

    def __init__(
        self,
        protected_cidrs: tuple[str, ...] = (),
        protected_principal_prefixes: tuple[str, ...] = ("prod-svc-", "admin-"),
        require_hitl_for_yellow: bool = True,
    ) -> None:
        self._guardrails = GuardrailEngine(
            protected_cidrs=protected_cidrs,
            protected_principal_prefixes=protected_principal_prefixes,
            require_hitl_for_yellow=require_hitl_for_yellow,
        )

    @classmethod
    def from_catalog(
        cls,
        catalog_path: Path,
        require_hitl_for_yellow: bool = True,
    ) -> HeuristicsEngine:
        """Instantiate HeuristicsEngine from validated protected_assets.json."""
        catalog = load_protected_assets(catalog_path)
        return cls(
            protected_cidrs=catalog.protected_cidrs,
            protected_principal_prefixes=catalog.protected_principal_prefixes,
            require_hitl_for_yellow=require_hitl_for_yellow,
        )

    def evaluate(self, alert: SecurityAlert) -> tuple[ProposedAction, ExecutionPayload | None]:
        """Route alert deterministically to specialized security rule engines."""
        if alert.leaked_key_fingerprint:
            return evaluate_key_alert(alert, self._guardrails)
        if alert.target_host and alert.severity in {"HIGH", "CRITICAL"}:
            return evaluate_host_alert(alert, self._guardrails)
        if alert.target_principal:
            return evaluate_account_alert(alert, self._guardrails)
        if alert.source_ip:
            return evaluate_ip_alert(alert, self._guardrails)
        if alert.severity == "LOW":
            return self._guardrails.evaluate(
                action_type="LOG_BENIGN_ALERT",
                target=alert.alert_id,
                rationale=f"Low-severity alert {alert.alert_id} logged as benign.",
            )
        return self._guardrails.evaluate(
            action_type="ESCALATE_INCIDENT_REVIEW",
            target=alert.alert_id,
            rationale=f"Unclassified {alert.severity} alert {alert.alert_id} escalated.",
        )

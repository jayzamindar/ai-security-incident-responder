"""Total Exception Cascade orchestrating Primary, Secondary, and Tertiary engines."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Literal

import httpx

from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.guardrails.quarantine import GuardrailEngine
from ai_security_incident_responder.heuristics.engine import (
    CatalogNotFoundError,
    HeuristicsEngine,
    load_protected_assets,
)
from ai_security_incident_responder.models.remediation import ExecutionPayload, ProposedAction
from ai_security_incident_responder.models.telemetry import SecurityAlert
from ai_security_incident_responder.reasoner.client import GeminiReasonerClient
from ai_security_incident_responder.reasoner.openrouter import OpenRouterFallbackClient

logger = logging.getLogger(__name__)

EngineSource = Literal["primary_gemini", "secondary_openrouter", "tertiary_heuristics"]


@dataclass(frozen=True)
class CascadeResult:
    """Outcome of tiered reasoning + deterministic guardrail validation."""

    action: ProposedAction
    execution_payload: ExecutionPayload | None
    engine_source: EngineSource
    fallback_reasons: tuple[str, ...] = ()


class ReasonerCascade:
    """3-tier resilient incident reasoner with deterministic guardrail enforcement."""

    def __init__(
        self,
        settings: Settings,
        *,
        primary: GeminiReasonerClient | None = None,
        secondary: OpenRouterFallbackClient | None = None,
        heuristics: HeuristicsEngine | None = None,
    ) -> None:
        self._settings = settings
        self.primary = primary if primary is not None else GeminiReasonerClient(settings)
        self.secondary = secondary if secondary is not None else OpenRouterFallbackClient(settings)
        self._heuristics = heuristics

    def _build_guardrails_and_heuristics(self) -> tuple[GuardrailEngine, HeuristicsEngine]:
        if self._heuristics is not None:
            guardrails = GuardrailEngine(
                require_hitl_for_yellow=self._settings.require_hitl_for_yellow
            )
            return guardrails, self._heuristics

        try:
            catalog = load_protected_assets(self._settings.protected_assets_path)
            protected_cidrs = catalog.protected_cidrs
        except CatalogNotFoundError as exc:
            logger.warning("Protected assets catalog unavailable, using fail-safe floor: %s", exc)
            protected_cidrs = ()

        guardrails = GuardrailEngine(
            protected_cidrs=protected_cidrs,
            require_hitl_for_yellow=self._settings.require_hitl_for_yellow,
        )
        heuristics = HeuristicsEngine(
            protected_cidrs=protected_cidrs,
            require_hitl_for_yellow=self._settings.require_hitl_for_yellow,
        )
        return guardrails, heuristics

    async def evaluate(
        self,
        alert: SecurityAlert,
        *,
        system_instruction: str = "",
        http_client: httpx.AsyncClient | None = None,
    ) -> CascadeResult:
        """Evaluate an alert through Primary -> Secondary -> Tertiary with zero crashes."""
        guardrails, heuristics = self._build_guardrails_and_heuristics()
        reasons: list[str] = []

        if self.primary.budget.tripped:
            reasons.append("budget_circuit_breaker_tripped")
            action, payload = heuristics.evaluate(alert)
            return CascadeResult(
                action=action,
                execution_payload=payload,
                engine_source="tertiary_heuristics",
                fallback_reasons=tuple(reasons),
            )

        try:
            proposed = await self.primary.evaluate_alert(
                alert,
                system_instruction=system_instruction,
                client=http_client,
            )
            validated, payload = guardrails.evaluate(
                action_type=proposed.action_type,
                target=proposed.target,
                rationale=proposed.rationale,
                requires_hitl=proposed.requires_hitl,
                mitigations=proposed.mitigations,
                rollback_token=proposed.rollback_token,
                auto_dispatch=proposed.auto_dispatch,
            )
            return CascadeResult(
                action=validated,
                execution_payload=payload,
                engine_source="primary_gemini",
                fallback_reasons=(),
            )
        except Exception as exc:
            reasons.append(f"primary_failed:{type(exc).__name__}")
            logger.warning("Primary Gemini reasoner failed, cascading to Secondary: %s", exc)

        try:
            proposed_sec = await self.secondary.evaluate_alert(
                alert,
                system_instruction=system_instruction,
                client=http_client,
            )
            validated_sec, payload_sec = guardrails.evaluate(
                action_type=proposed_sec.action_type,
                target=proposed_sec.target,
                rationale=proposed_sec.rationale,
                requires_hitl=proposed_sec.requires_hitl,
                mitigations=proposed_sec.mitigations,
                rollback_token=proposed_sec.rollback_token,
                auto_dispatch=proposed_sec.auto_dispatch,
            )
            return CascadeResult(
                action=validated_sec,
                execution_payload=payload_sec,
                engine_source="secondary_openrouter",
                fallback_reasons=tuple(reasons),
            )
        except Exception as exc:
            reasons.append(f"secondary_failed:{type(exc).__name__}")
            logger.warning("Secondary OpenRouter failed, cascading to Tertiary: %s", exc)

        action_tert, payload_tert = heuristics.evaluate(alert)
        return CascadeResult(
            action=action_tert,
            execution_payload=payload_tert,
            engine_source="tertiary_heuristics",
            fallback_reasons=tuple(reasons),
        )

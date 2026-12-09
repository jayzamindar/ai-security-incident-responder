"""Remediation plan, action, and cryptographic sealing contracts."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ai_security_incident_responder.models.telemetry import ActionType, RiskTier

MAX_PLAN_TTL_SECONDS = 300


class ExecutionPayload(BaseModel):
    """Deterministically synthesized execution payload (never LLM-generated)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    firewall_rule: str | None = None
    iam_policy: dict[str, Any] | None = None
    cli_command: str = Field(min_length=1)
    rollback: str = Field(min_length=1)


class ProposedAction(BaseModel):
    """Scored and guardrail-validated security containment action."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_type: ActionType
    target: str = Field(min_length=1, max_length=256)
    risk_score: int = Field(ge=1, le=5)
    risk_tier: RiskTier
    requires_hitl: bool
    auto_dispatch: bool = False
    mitigations: tuple[str, ...] = ()
    rollback_token: str | None = None
    quarantined: bool = False
    quarantine_reason: str | None = None
    rationale: str = Field(min_length=1, max_length=2000)


class RemediationPlan(BaseModel):
    """Cryptographically sealed remediation plan with anti-replay TTL."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    alert_id: str = Field(min_length=1, max_length=128)
    issued_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    action: ProposedAction
    execution_payload: ExecutionPayload | None = None
    engine_source: Literal["primary_gemini", "secondary_openrouter", "tertiary_heuristics"]
    plan_digest: str = ""
    plan_signature: str = ""

    @model_validator(mode="before")
    @classmethod
    def _default_timestamps(cls, data: Any) -> Any:
        if isinstance(data, dict):
            working = dict(data)
            if "issued_at" not in working or working["issued_at"] is None:
                working["issued_at"] = datetime.now(UTC)
            if "expires_at" not in working or working["expires_at"] is None:
                issued = working["issued_at"]
                if isinstance(issued, str):
                    issued = datetime.fromisoformat(issued)
                working["expires_at"] = issued + timedelta(seconds=MAX_PLAN_TTL_SECONDS)
            return working
        return data

    @model_validator(mode="after")
    def _validate_ttl_and_timezone(self) -> RemediationPlan:
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("issued_at and expires_at must be timezone-aware UTC datetimes.")
        delta = (self.expires_at - self.issued_at).total_seconds()
        if delta <= 0:
            raise ValueError("expires_at must be strictly after issued_at.")
        if delta > MAX_PLAN_TTL_SECONDS:
            raise ValueError(f"Plan TTL ({delta}s) exceeds maximum {MAX_PLAN_TTL_SECONDS}s.")
        return self

    def canonical_json(self) -> str:
        """Return deterministic canonical JSON excluding digest and signature."""
        payload = self.model_dump(mode="json", exclude={"plan_digest", "plan_signature"})
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def sign(self, secret: str) -> RemediationPlan:
        """Compute SHA-256 digest and HMAC-SHA256 signature over canonical JSON."""
        if not secret or not secret.strip():
            raise RuntimeError("PLAN_SIGNING_SECRET must not be empty.")
        canonical = self.canonical_json().encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        signature = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return self.model_copy(update={"plan_digest": digest, "plan_signature": signature})

    def verify_signature(self, secret: str, now: datetime | None = None) -> bool:
        """Verify HMAC-SHA256 signature in constant time and enforce anti-replay TTL."""
        if not secret or not secret.strip():
            return False
        check_time = now if now is not None else datetime.now(UTC)
        if check_time >= self.expires_at:
            return False
        canonical = self.canonical_json().encode("utf-8")
        expected_digest = hashlib.sha256(canonical).hexdigest()
        expected_sig = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.plan_digest, expected_digest) and hmac.compare_digest(
            self.plan_signature, expected_sig
        )


def require_signing_secret(secret: str | None, environment: str = "production") -> str:
    """Enforce fail-closed RuntimeError when signing secret is unset in production."""
    if secret and secret.strip():
        return secret
    if environment.strip().casefold() == "production":
        raise RuntimeError("PLAN_SIGNING_SECRET is required in production mode.")
    raise RuntimeError("PLAN_SIGNING_SECRET must not be empty.")


class PlanIdempotencyStore:
    """Monotonic plan_id and idempotency_key deduplication & anti-replay cache."""

    def __init__(self) -> None:
        self._by_plan_id: dict[str, RemediationPlan] = {}
        self._by_idempotency_key: dict[str, RemediationPlan] = {}

    def register_or_get(
        self,
        plan: RemediationPlan,
        idempotency_key: str | None = None,
    ) -> tuple[RemediationPlan, bool]:
        """Return (cached_plan, True) on retry or store and return (plan, False)."""
        if idempotency_key and idempotency_key in self._by_idempotency_key:
            return self._by_idempotency_key[idempotency_key], True
        if plan.plan_id in self._by_plan_id:
            return self._by_plan_id[plan.plan_id], True
        self._by_plan_id[plan.plan_id] = plan
        if idempotency_key:
            self._by_idempotency_key[idempotency_key] = plan
        return plan, False

    def is_replayed(self, plan_id: str) -> bool:
        """Return True if plan_id has already been processed."""
        return plan_id in self._by_plan_id

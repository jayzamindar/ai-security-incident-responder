"""Audit ledger and tenant-isolated long-term memory contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ai_security_incident_responder.models.telemetry import ActionType, RiskTier


class AuditEvent(BaseModel):
    """Immutable audit ledger event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    plan_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    event_type: str = Field(min_length=1, max_length=64)
    action_type: ActionType
    risk_tier: RiskTier
    quarantined: bool
    quarantine_reason: str | None = None
    actor: str = Field(min_length=1, max_length=128)
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    details: dict[str, Any] = Field(default_factory=dict)


class MemoryRecord(BaseModel):
    """Tenant-isolated long-term memory record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    memory_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    entity_key: str = Field(min_length=1, max_length=256)
    summary: str = Field(min_length=1, max_length=2000)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime


class AuditMetricsSnapshot(BaseModel):
    """Thread-safe snapshot of accumulated security audit ledger metrics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_alerts_triaged: int = Field(default=0, ge=0)
    quarantined_actions: int = Field(default=0, ge=0)
    hitl_gated_plans: int = Field(default=0, ge=0)
    containment_receipts: int = Field(default=0, ge=0)

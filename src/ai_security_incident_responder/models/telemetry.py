"""Telemetry and canonical ActionType schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ActionType = Literal[
    "LOG_BENIGN_ALERT",
    "BLOCK_EXTERNAL_IP",
    "ESCALATE_INCIDENT_REVIEW",
    "ROTATE_COMPROMISED_KEY",
    "LOCK_USER_ACCOUNT",
    "ISOLATE_PRODUCTION_HOST",
]

ACTION_TYPES: tuple[ActionType, ...] = (
    "LOG_BENIGN_ALERT",
    "BLOCK_EXTERNAL_IP",
    "ESCALATE_INCIDENT_REVIEW",
    "ROTATE_COMPROMISED_KEY",
    "LOCK_USER_ACCOUNT",
    "ISOLATE_PRODUCTION_HOST",
)

RiskTier = Literal["GREEN", "YELLOW", "RED", "QUARANTINE"]
TelemetrySeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class SecurityAlert(BaseModel):
    """Normalized inbound security telemetry alert."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    severity: TelemetrySeverity = "MEDIUM"
    summary: str = Field(min_length=1, max_length=2000)
    source_ip: str | None = Field(default=None, max_length=64)
    target_principal: str | None = Field(default=None, max_length=128)
    target_host: str | None = Field(default=None, max_length=128)
    leaked_key_fingerprint: str | None = Field(default=None, max_length=128)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_tags: tuple[str, ...] = ()


class TelemetryBatch(BaseModel):
    """Bounded batch of security alerts for triage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    batch_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=64)
    alerts: tuple[SecurityAlert, ...] = Field(min_length=1, max_length=50)
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

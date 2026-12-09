"""Centralized configuration for AI Security Incident Responder."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_SECRET_DEFAULTS: frozenset[str] = frozenset(
    {
        "",
        "changeme",
        "secret",
        "local-demo-mcp-key",
        "local-demo-signing-secret",
        "local-demo-webhook-secret",
    }
)


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Primary & Secondary AI Reasoning Engines
    gemini_api_key: str = ""
    gemini_model_name: str = "gemini-3.8-flash-high"
    gemini_thinking_budget: int = 2048
    max_output_tokens: int = 8192
    openrouter_api_key: str = ""
    openrouter_model_name: str = "qwen/qwen-2.5-coder-32b-instruct"

    # Security, Payload & FinOps Circuit Breakers
    max_payload_size_bytes: int = 10_485_760
    max_session_token_budget: int = 500_000
    daily_api_cost_limit_usd: float = 10.00
    ram_watchdog_mb: int = 1750

    # Authentication & Cryptographic Signing Secrets
    mcp_api_key: str = "local-demo-mcp-key"
    plan_signing_secret: str = "local-demo-signing-secret"
    webhook_secret: str = Field(
        default="local-demo-webhook-secret",
        validation_alias=AliasChoices(
            "AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET",
            "WEBHOOK_SECRET",
        ),
    )

    # Runtime & Persistence Settings
    environment: Literal["development", "staging", "production"] = "development"
    require_auth: bool = True
    require_hitl_for_yellow: bool = True
    db_path: Path = Path("data/security_ledger.db")
    audit_log_dir: Path = Path("audit_logs")
    protected_assets_path: Path = Path("config/protected_assets.json")
    filelock_timeout_sec: float = 10.0
    long_term_memory_ttl_days: int = 90
    audit_log_max_retention_days: int = 30
    audit_log_max_size_mb: int = 500
    port: int = 8080

    def validate_production_secrets(self) -> None:
        """Fail closed if production environment uses missing or default secrets."""
        if self.environment != "production":
            return
        if self.plan_signing_secret.strip() in _INSECURE_SECRET_DEFAULTS:
            raise RuntimeError(
                "PLAN_SIGNING_SECRET must be set to a non-default secret in production."
            )
        if self.webhook_secret.strip() in _INSECURE_SECRET_DEFAULTS:
            raise RuntimeError(
                "AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET must be set in production."
            )
        if self.require_auth and self.mcp_api_key.strip() in _INSECURE_SECRET_DEFAULTS:
            raise RuntimeError("MCP_API_KEY must be set to a non-default secret in production.")


def get_settings() -> Settings:
    """Return a validated Settings instance."""
    return Settings()

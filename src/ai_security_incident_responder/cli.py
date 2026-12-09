"""Click CLI entrypoint for AI Security Incident Responder."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import click
import uvicorn

from ai_security_incident_responder.config import get_settings
from ai_security_incident_responder.heuristics.engine import HeuristicsEngine
from ai_security_incident_responder.mcp.server_sse import create_app
from ai_security_incident_responder.mcp.server_stdio import MCPStdioServer
from ai_security_incident_responder.models.remediation import (
    MAX_PLAN_TTL_SECONDS,
    RemediationPlan,
    require_signing_secret,
)
from ai_security_incident_responder.models.telemetry import SecurityAlert


@click.group()
def main() -> None:
    """AI Security Incident Responder CLI."""


@main.command()
@click.option("--alert-id", required=True, help="Unique alert identifier.")
@click.option("--tenant-id", default="default-tenant", show_default=True)
@click.option("--summary", required=True, help="Incident summary.")
@click.option("--source-ip", default=None, help="Source IP or CIDR.")
@click.option("--target-principal", default=None, help="Target user or service principal.")
@click.option("--target-host", default=None, help="Target host identifier.")
@click.option("--severity", default="MEDIUM", show_default=True)
@click.option(
    "--dry-run/--dispatch",
    default=True,
    show_default=True,
    help="Simulate Tier-2 YELLOW plans in dry-run mode (default) or dispatch when allowed.",
)
def triage(
    alert_id: str,
    tenant_id: str,
    summary: str,
    source_ip: str | None,
    target_principal: str | None,
    target_host: str | None,
    severity: str,
    dry_run: bool,
) -> None:
    """Run deterministic triage and emit a signed remediation plan."""
    settings = get_settings()
    secret = require_signing_secret(settings.plan_signing_secret, settings.environment)
    engine = HeuristicsEngine.from_catalog(
        settings.protected_assets_path,
        require_hitl_for_yellow=settings.require_hitl_for_yellow or dry_run,
    )
    alert = SecurityAlert(
        alert_id=alert_id,
        tenant_id=tenant_id,
        severity=severity,  # type: ignore[arg-type]
        summary=summary,
        source_ip=source_ip,
        target_principal=target_principal,
        target_host=target_host,
    )
    action, payload = engine.evaluate(alert)
    now = datetime.now(UTC)
    plan = RemediationPlan(
        plan_id=f"plan-{uuid.uuid4().hex[:12]}",
        tenant_id=tenant_id,
        alert_id=alert.alert_id,
        issued_at=now,
        expires_at=now + timedelta(seconds=MAX_PLAN_TTL_SECONDS),
        action=action,
        execution_payload=payload,
        engine_source="tertiary_heuristics",
    ).sign(secret)
    click.echo(json.dumps(plan.model_dump(mode="json"), indent=2, ensure_ascii=False))


@main.command("dry-run")
@click.option("--alert-id", default="dry-run-001", show_default=True)
@click.option("--source-ip", default="93.184.216.34", show_default=True)
def dry_run(alert_id: str, source_ip: str) -> None:
    """Execute a dry-run IP containment check."""
    settings = get_settings()
    engine = HeuristicsEngine.from_catalog(
        settings.protected_assets_path,
        require_hitl_for_yellow=settings.require_hitl_for_yellow,
    )
    alert = SecurityAlert(
        alert_id=alert_id,
        tenant_id="dry-run",
        severity="HIGH",
        summary="Dry-run external IP probe",
        source_ip=source_ip,
    )
    action, payload = engine.evaluate(alert)
    click.echo(
        json.dumps(
            {
                "action": action.model_dump(mode="json"),
                "execution_payload": payload.model_dump(mode="json") if payload else None,
            },
            indent=2,
            ensure_ascii=False,
        )
    )


@main.command("eval")
def eval_suite() -> None:
    """Display baseline configuration summary for evaluation checks."""
    settings = get_settings()
    click.echo(
        json.dumps(
            {
                "model": settings.gemini_model_name,
                "max_output_tokens": settings.max_output_tokens,
                "environment": settings.environment,
            },
            ensure_ascii=False,
        )
    )


@main.command("serve-stdio")
def serve_stdio() -> None:
    """Start the line-delimited JSON-RPC 2.0 MCP stdio server."""
    settings = get_settings()
    MCPStdioServer(settings).serve()


@main.command("serve-sse")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8080, type=int, show_default=True)
def serve_sse(host: str, port: int) -> None:
    """Start the FastAPI SSE MCP server."""
    settings = get_settings()
    app = create_app(settings)
    uvicorn.run(app, host=host, port=port)

"""Shared MCP JSON-RPC 2.0 protocol handler for stdio and SSE transports."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError

from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.heuristics.engine import (
    HeuristicsEngine,
    load_protected_assets,
)
from ai_security_incident_responder.ledger.memory import MemoryService
from ai_security_incident_responder.ledger.store import AuditLedgerStore
from ai_security_incident_responder.models.audit import AuditEvent
from ai_security_incident_responder.models.remediation import (
    MAX_PLAN_TTL_SECONDS,
    RemediationPlan,
    require_signing_secret,
)
from ai_security_incident_responder.models.telemetry import SecurityAlert

PROTOCOL_VERSION = "2024-11-05"

SECURITY_RESOURCES: tuple[dict[str, str], ...] = (
    {
        "uri": "security://audit/ledger",
        "name": "Security Audit Ledger",
        "description": "Real-time cumulative audit metrics in JSON format.",
        "mimeType": "application/json",
    },
    {
        "uri": "security://policies/risk-matrix",
        "name": "Risk Scoring Matrix",
        "description": "Safety scoring rules (1-5) and mandatory mitigation criteria.",
        "mimeType": "application/json",
    },
    {
        "uri": "security://config/protected-assets",
        "name": "Protected Assets Catalog",
        "description": "Active protected CIDRs, corporate gateways, and prod-svc-/admin- prefixes.",
        "mimeType": "application/json",
    },
    {
        "uri": "security://runbooks/incident-triage",
        "name": "SOC Incident Triage Runbook",
        "description": "Markdown-formatted operational SOC runbook.",
        "mimeType": "text/markdown",
    },
)

MCP_PROMPTS: tuple[dict[str, Any], ...] = (
    {
        "name": "incident_triage_runbook",
        "description": "Step-by-step SOC incident triage runbook for agents.",
        "arguments": [
            {
                "name": "alert_id",
                "description": "Optional alert identifier to scope triage.",
                "required": False,
            }
        ],
    },
    {
        "name": "remediation_rollback_procedure",
        "description": "Emergency containment rollback execution prompt.",
        "arguments": [
            {
                "name": "plan_id",
                "description": "Signed remediation plan ID to roll back.",
                "required": False,
            }
        ],
    },
)

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "lookup_asset_context",
        "description": (
            "Inspect asset criticality, corporate allowlists, and prod-svc-*/admin-* tags."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset": {
                    "type": "string",
                    "description": "IP, CIDR, host, or principal identifier.",
                }
            },
            "required": ["asset"],
        },
    },
    {
        "name": "recall_tenant_memory",
        "description": (
            "Query tenant-isolated MemoryService (top_k <= 5) wrapped in untrusted tags."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tenant_id": {"type": "string"},
                "entity_key": {"type": "string"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 5, "default": 5},
            },
            "required": ["tenant_id"],
        },
    },
    {
        "name": "triage_security_incident",
        "description": "Analyze a security alert and produce a signed containment plan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "string"},
                "tenant_id": {"type": "string", "default": "default-tenant"},
                "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                "summary": {"type": "string"},
                "source_ip": {"type": "string"},
                "target_principal": {"type": "string"},
                "target_host": {"type": "string"},
                "leaked_key_fingerprint": {"type": "string"},
                "dry_run": {"type": "boolean", "default": True},
            },
            "required": ["alert_id", "summary"],
        },
    },
    {
        "name": "get_security_audit_summary",
        "description": "Return cumulative security audit ledger metrics.",
        "inputSchema": {"type": "object", "properties": {}},
    },
)


def _json_rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class MCPProtocolHandler:
    """Synchronous MCP JSON-RPC 2.0 dispatcher shared by stdio and SSE."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._store = AuditLedgerStore(
            settings.db_path,
            filelock_timeout_sec=settings.filelock_timeout_sec,
        )
        self._memory = MemoryService(
            self._store,
            ttl_days=settings.long_term_memory_ttl_days,
        )

    @property
    def store(self) -> AuditLedgerStore:
        """Return underlying AuditLedgerStore."""
        return self._store

    def get_audit_summary(self) -> dict[str, int]:
        """Query cumulative ledger metrics via SQLite WAL MVCC (no FileLock)."""
        conn = self._store._connect()
        try:
            plans_row = conn.execute("SELECT COUNT(*) AS cnt FROM remediation_plans;").fetchone()
            events_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_events;").fetchone()
            quarantined_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_events WHERE quarantined = 1;"
            ).fetchone()
            memories_row = conn.execute("SELECT COUNT(*) AS cnt FROM tenant_memories;").fetchone()
            return {
                "total_plans": int(plans_row["cnt"]) if plans_row else 0,
                "total_events": int(events_row["cnt"]) if events_row else 0,
                "quarantined_actions": int(quarantined_row["cnt"]) if quarantined_row else 0,
                "tenant_memories": int(memories_row["cnt"]) if memories_row else 0,
            }
        finally:
            conn.close()

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "lookup_asset_context":
            asset = str(arguments.get("asset", "")).strip()
            if not asset:
                raise ValueError("Missing required argument: asset")
            catalog = load_protected_assets(self._settings.protected_assets_path)
            lowered = asset.lower()
            is_protected_principal = any(
                lowered.startswith(prefix) for prefix in catalog.protected_principal_prefixes
            )
            is_protected_cidr = asset in catalog.protected_cidrs
            result: dict[str, Any] = {
                "asset": asset,
                "is_protected_principal": is_protected_principal,
                "is_protected_cidr": is_protected_cidr,
                "protected_principal_prefixes": list(catalog.protected_principal_prefixes),
                "protected_cidrs": list(catalog.protected_cidrs),
            }
            return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]}

        if name == "recall_tenant_memory":
            tenant_id = str(arguments.get("tenant_id", "")).strip()
            if not tenant_id:
                raise ValueError("Missing required argument: tenant_id")
            entity_key = arguments.get("entity_key")
            top_k = int(arguments.get("top_k", 5))
            memories = self._memory.recall_tenant_memory(
                tenant_id=tenant_id,
                entity_key=str(entity_key) if entity_key is not None else None,
                top_k=top_k,
            )
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"tenant_id": tenant_id, "memories": memories},
                            ensure_ascii=False,
                        ),
                    }
                ]
            }

        if name == "triage_security_incident":
            dry_run = bool(arguments.get("dry_run", True))
            alert = SecurityAlert(
                alert_id=str(arguments["alert_id"]),
                tenant_id=str(arguments.get("tenant_id", "default-tenant")),
                severity=arguments.get("severity", "MEDIUM"),
                summary=str(arguments["summary"]),
                source_ip=arguments.get("source_ip"),
                target_principal=arguments.get("target_principal"),
                target_host=arguments.get("target_host"),
                leaked_key_fingerprint=arguments.get("leaked_key_fingerprint"),
            )
            engine = HeuristicsEngine.from_catalog(
                self._settings.protected_assets_path,
                require_hitl_for_yellow=self._settings.require_hitl_for_yellow or dry_run,
            )
            action, payload = engine.evaluate(alert)
            now = datetime.now(UTC)
            secret = require_signing_secret(
                self._settings.plan_signing_secret,
                self._settings.environment,
            )
            plan = RemediationPlan(
                plan_id=f"plan-{uuid.uuid4().hex[:12]}",
                tenant_id=alert.tenant_id,
                alert_id=alert.alert_id,
                issued_at=now,
                expires_at=now + timedelta(seconds=MAX_PLAN_TTL_SECONDS),
                action=action,
                execution_payload=payload,
                engine_source="tertiary_heuristics",
            ).sign(secret)
            saved_plan = self._store.save_plan(plan)
            self._store.append_event(
                AuditEvent(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    plan_id=saved_plan.plan_id,
                    tenant_id=saved_plan.tenant_id,
                    event_type="INCIDENT_TRIAGED",
                    action_type=saved_plan.action.action_type,
                    risk_tier=saved_plan.action.risk_tier,
                    quarantined=saved_plan.action.quarantined,
                    quarantine_reason=saved_plan.action.quarantine_reason,
                    actor="mcp",
                    recorded_at=now,
                    details={"alert_id": alert.alert_id, "dry_run": dry_run},
                )
            )
            return {
                "content": [
                    {
                        "type": "text",
                        "text": saved_plan.model_dump_json(),
                    }
                ]
            }

        if name == "get_security_audit_summary":
            summary = self.get_audit_summary()
            return {"content": [{"type": "text", "text": json.dumps(summary, ensure_ascii=False)}]}

        raise KeyError(f"Unknown tool: {name}")

    def _get_prompt(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "incident_triage_runbook":
            alert_id = arguments.get("alert_id", "<alert_id>")
            text = (
                f"# SOC Incident Triage Runbook ({alert_id})\n"
                "1. Call `lookup_asset_context` on target IP, host, or principal.\n"
                "2. Call `recall_tenant_memory` for prior tenant incident context.\n"
                "3. Call `triage_security_incident` with `dry_run=true` first.\n"
                "4. Escalate any Tier-3 RED or QUARANTINE plan for HITL approval."
            )
            return {
                "description": "Step-by-step SOC incident triage runbook for agents.",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
        if name == "remediation_rollback_procedure":
            plan_id = arguments.get("plan_id", "<plan_id>")
            text = (
                f"# Emergency Containment Rollback Procedure ({plan_id})\n"
                "1. Verify plan signature and `plan_digest` before executing rollback.\n"
                "2. Execute deterministic `execution_payload.rollback` command.\n"
                "3. Record rollback completion in the security audit ledger."
            )
            return {
                "description": "Emergency containment rollback execution prompt.",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
        raise KeyError(f"Unknown prompt: {name}")

    def _read_resource(self, uri: str) -> dict[str, Any]:
        if uri == "security://audit/ledger":
            text = json.dumps(self.get_audit_summary(), ensure_ascii=False)
            return {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]}
        if uri == "security://policies/risk-matrix":
            matrix = {
                "tiers": {
                    "GREEN": {"risk_score": 1, "requires_hitl": False},
                    "YELLOW": {"risk_score": 2, "dry_run_default": True},
                    "RED": {"risk_score_min": 3, "requires_hitl": True, "requires_rollback": True},
                    "QUARANTINE": {"fail_closed": True},
                }
            }
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(matrix, ensure_ascii=False),
                    }
                ]
            }
        if uri == "security://config/protected-assets":
            catalog = load_protected_assets(self._settings.protected_assets_path)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": catalog.model_dump_json(),
                    }
                ]
            }
        if uri == "security://runbooks/incident-triage":
            runbook = (
                "# Security Incident Triage Runbook\n\n"
                "- **Tier 1 (GREEN):** Benign alert logging.\n"
                "- **Tier 2 (YELLOW):** External IP block / escalation (dry-run by default).\n"
                "- **Tier 3 (RED):** Key rotation, account lockout, host isolation "
                "(HITL required).\n"
                "- **Tier 4 (QUARANTINE):** Protected internal assets or missing rollback.\n"
            )
            return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": runbook}]}
        raise KeyError(f"Unknown resource URI: {uri}")

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Dispatch a parsed JSON-RPC 2.0 request dict."""
        if not isinstance(request, dict):
            return _json_rpc_error(None, -32600, "Invalid Request.")
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            return _json_rpc_error(req_id, -32602, "Invalid params: expected object.")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"resources": {}, "tools": {}, "prompts": {}},
                    "serverInfo": {
                        "name": "ai-security-incident-responder",
                        "version": "0.1.0",
                    },
                },
            }
        if method == "notifications/initialized":
            return None if req_id is None else {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list(MCP_TOOLS)}}
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _json_rpc_error(req_id, -32602, "Tool arguments must be an object.")
            try:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self._call_tool(tool_name, arguments),
                }
            except KeyError as exc:
                return _json_rpc_error(req_id, -32601, str(exc))
            except (ValueError, ValidationError, TypeError) as exc:
                return _json_rpc_error(req_id, -32602, f"Invalid tool parameters: {exc}")
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": list(MCP_PROMPTS)}}
        if method == "prompts/get":
            prompt_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return _json_rpc_error(req_id, -32602, "Prompt arguments must be an object.")
            try:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self._get_prompt(prompt_name, arguments),
                }
            except KeyError as exc:
                return _json_rpc_error(req_id, -32602, str(exc))
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"resources": list(SECURITY_RESOURCES)},
            }
        if method == "resources/read":
            uri = str(params.get("uri", ""))
            try:
                return {"jsonrpc": "2.0", "id": req_id, "result": self._read_resource(uri)}
            except KeyError as exc:
                return _json_rpc_error(req_id, -32602, str(exc))

        if req_id is None:
            return None
        return _json_rpc_error(req_id, -32601, f"Method not found: {method}")

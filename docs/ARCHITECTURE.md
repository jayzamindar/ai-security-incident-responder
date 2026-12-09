# System Architecture (`docs/ARCHITECTURE.md`)

**Project:** AI Security Incident Responder (`ai-security-incident-responder`)  
**Version:** 1.0.0  
**Status:** Phase 0.5 Approved Specification

---

## 0. Architectural Overview (C4 Container Flow)

```mermaid
flowchart LR
    SOC["SOC Analyst / SIEM / MCP Client"] -->|"CLI / stdio / HTTPS SSE (10MB Cap)"| GW["FastAPI & MCP Gateway (auth + NFKC + XML isolation)"]
    GW -->|"lookup_asset_context"| CAT["Protected Assets Catalog (config/protected_assets.json)"]
    GW -->|"recall_tenant_memory"| MEM["MemoryService (SQLite WAL, tenant_id isolated)"]
    GW -->|"In-Process A2A (/v1/a2a/tasks)"| A2A["Compliance & Blast-Radius Policy Agent"]
    GW -->|"3-Tier Cascade"| RSN["Primary Gemini -> Secondary OpenRouter -> Tertiary Heuristics"]
    RSN -->|"Action Proposal"| GRD["GuardrailEngine (Enum + Safety Floors + Deterministic Overwrite)"]
    GRD -->|"HMAC-SHA256 + PII Redaction"| LDG["SQLite WAL Ledger & Rotating JSONL"]
```

---

## 1. Subsystem Boundaries

| Subsystem | Module Path | Responsibility |
|---|---|---|
| **Config & Secrets** | `src/ai_security_incident_responder/config.py` | `pydantic-settings` loader, fail-closed production secret checks |
| **Data Contracts** | `models/` (`telemetry.py`, `remediation.py`, `audit.py`, `skills.py`) | Frozen Pydantic v2 (`extra="forbid"`) schemas & 6-member `ActionType` Enum |
| **Perimeter & Transports** | `mcp/` (`server_stdio.py`, `server_sse.py`, `a2a.py`) | Dual MCP transports, 10MB streaming guard, timing-safe auth, in-process A2A |
| **Reasoning Cascade** | `reasoner/` (`client.py`, `openrouter.py`, `prompt_compiler.py`) | Gemini `responseSchema` + `thinkingBudget`, OpenRouter `<think>` strip, XML isolation |
| **Deterministic Heuristics** | `heuristics/` (`ip_rules.py`, `key_rotation_rules.py`, `account_rules.py`, `host_isolation_rules.py`, `engine.py`) | 100% offline `<500ms` fallback rules + `CatalogNotFoundError` handling |
| **Guardrails & Redaction** | `guardrails/` (`risk_scorer.py`, `quarantine.py`, `templates.py`, `redaction.py`) | Risk 1–5 scoring, Traffic-Light tiers, deterministic payload overwrite, key/email masking |
| **Persistence & Memory** | `ledger/` (`store.py`, `memory.py`) | SQLite WAL MVCC read-bypass, per-op `FileLock` writes, `MemoryService`, JSONL rotation |
| **Observability** | `observability.py` | OpenTelemetry spans/metrics, `SensitiveQueryParamFilter`, `1750MB` RAM watchdog |

---

## 2. End-to-End Triage & A2A Sequence

```mermaid
sequenceDiagram
    participant C as SOC Client / SIEM
    participant G as FastAPI / MCP Gateway
    participant M as MemoryService & Catalog
    participant R as 3-Tier Reasoner
    participant A as A2A Policy Sub-Router
    participant E as GuardrailEngine
    participant L as SQLite WAL Ledger

    C->>G: Submit Alert (API Key + idempotency_key)
    G->>G: Timing-safe auth + 10MB check + NFKC + XML wrap
    G->>L: Check idempotency_key (MVCC Read, no FileLock)
    G->>M: lookup_asset_context + recall_tenant_memory
    G->>R: Primary Gemini -> Secondary OpenRouter -> Tertiary Heuristics
    R-->>G: Proposed ActionType + Risk Score
    G->>A: POST /v1/a2a/tasks (depth <= 3, visited_agents check)
    A-->>G: Blast-Radius & Compliance Verdict
    G->>E: Validate Enum, CIDR/prod-svc floors, overwrite execution_payload
    E-->>G: Sealed Plan (HMAC-SHA256, TTL <= 300s) or Quarantine
    G->>L: Redact keys/emails + FileLock Write (asyncio.to_thread)
    G-->>C: Signed Containment Plan / Audit Receipt
```

---

## 3. SQLite WAL MVCC Read-Bypass & Lock Isolation

```mermaid
flowchart TD
    REQ["Async FastAPI Route / MCP Handler"] -->|"Read Query (SELECT / idempotency / ledger)"| MVCC["Direct SQLite MVCC Read (Zero FileLock)"]
    REQ -->|"Write Mutation (INSERT / UPDATE / PRAGMA wal_checkpoint)"| TH["asyncio.to_thread() Worker"]
    TH -->|"Per-Operation FileLock(timeout=FILELOCK_TIMEOUT_SEC)"| WR["SQLite WAL Write Transaction"]
    WR -->|"try...finally close()"| CHK["Periodic PASSIVE / Shutdown TRUNCATE Checkpoint"]
```

- **Why MVCC Read-Bypass:** Concurrent `/v1/sse` streams and read queries never block behind `filelock.FileLock`, preventing writer starvation and event-loop stalls.
- **Per-Operation `FileLock`:** Instantiated inside each write call (never shared across threads) to prevent Windows file-descriptor conflicts.

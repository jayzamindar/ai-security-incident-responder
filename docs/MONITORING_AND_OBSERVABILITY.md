# Post-Deployment Monitoring & Observability Manual

**Project:** AI Security Incident Responder (`ai-security-incident-responder`)  
**Scope:** Phase 11 (Tasks 11.1–11.5) — Four Golden Signals, Container & Persistence Health, AI Model Governance, and Security Audit Integrity  
**Status:** Production Standard (`v1.0.0`)

---

## 1. Operational Telemetry Architecture & Verified `src/` Symbols

All observability metrics, traces, log filters, and persistence health checks in this manual map directly to shipped symbols in `src/ai_security_incident_responder/`:

| Component | Shipped Symbol | File Path | Telemetry / Governance Role |
|---|---|---|---|
| OpenTelemetry Registry | `ObservabilityRegistry`, `get_observability`, `trace_span`, `shutdown_observability` | [`observability.py`](../src/ai_security_incident_responder/observability.py) | Isolated `TracerProvider` & `MeterProvider` (`service.name="ai-security-incident-responder"`), span status/exception recording, latency histogram, and domain counters. |
| Access-Log Secret Filter | `SensitiveQueryParamFilter`, `attach_uvicorn_access_filter` | [`observability.py`](../src/ai_security_incident_responder/observability.py) | Attached to `uvicorn.access`; masks `?apiKey=...` query parameters in `record.msg` and `record.args` as `apiKey=***`. |
| Audit Metrics Snapshot | `AuditMetricsSnapshot` | [`models/audit.py`](../src/ai_security_incident_responder/models/audit.py) | Frozen Pydantic v2 snapshot (`extra="forbid"`, `frozen=True`) exposing `total_alerts_triaged`, `quarantined_actions`, `hitl_gated_plans`, `containment_receipts`. |
| SQLite WAL Ledger | `AuditLedgerStore` | [`ledger/store.py`](../src/ai_security_incident_responder/ledger/store.py) | Thread-safe SQLite WAL (`PRAGMA journal_mode=WAL;`, `SCHEMA_VERSION = 2`) with write-only `FileLock`, MVCC reads, `get_metrics()`, and `maybe_checkpoint_wal()` (`50 MB` threshold). |
| JSONL Audit Exporter | `JsonlAuditExporter` | [`ledger/jsonl_exporter.py`](../src/ai_security_incident_responder/ledger/jsonl_exporter.py) | Daily UTF-8 JSONL rotation (`audit-YYYY-MM-DD.jsonl`, `50 MB` file cap) and automatic pruning (`30 days` retention, `500 MB` directory cap). |
| 3-Tier Reasoning Cascade | `ReasonerCascade`, `CascadeResult` | [`reasoner/cascade.py`](../src/ai_security_incident_responder/reasoner/cascade.py) | Orchestrates `primary_gemini` → `secondary_openrouter` → `tertiary_heuristics`, tracks `fallback_reasons`, checks `primary.budget.tripped`, and handles `CatalogNotFoundError`. |
| MCP & A2A HTTP Gateway | `create_app`, `A2ATaskRequest`, `_verify_api_key` | [`mcp/server_sse.py`](../src/ai_security_incident_responder/mcp/server_sse.py) | Enforces 10 MB body limit (`HTTP 413`), timing-safe `hmac.compare_digest` auth (`HTTP 401`), `/v1/health` & `/v1/ready` probes, `active_sse_streams`, and A2A HMAC/anti-replay checks. |
| Runtime Configuration | `Settings`, `get_settings` | [`config.py`](../src/ai_security_incident_responder/config.py) | Centralizes `ram_watchdog_mb=1750`, `max_payload_size_bytes=10_485_760`, `max_output_tokens=8192`, `gemini_thinking_budget=2048`, `audit_log_max_retention_days=30`, `audit_log_max_size_mb=500`. |

### 1.1 OpenTelemetry Instruments (`ObservabilityRegistry`)

`ObservabilityRegistry` exports the following OpenTelemetry instruments:

- **Histogram:** `incident_responder.operation.duration_ms` (`unit="ms"`) — recorded automatically in `trace_span()` with attribute `{"span.name": name}`.
- **Counter:** `incident_responder.alerts.triaged` (`unit="1"`) — incremented via `record_alert_triaged()`.
- **Counter:** `incident_responder.actions.quarantined` (`unit="1"`) — incremented via `record_quarantined_action()`.
- **Counter:** `incident_responder.plans.hitl_gated` (`unit="1"`) — incremented via `record_hitl_gated()`.
- **Counter:** `incident_responder.containment.receipts` (`unit="1"`) — incremented via `record_containment_receipt()`.
- **Counter:** `incident_responder.operation.errors` (`unit="1"`) — incremented inside `trace_span()` on any unhandled exception with `{"span.name": name}`.

```mermaid
flowchart LR
    REQ["HTTP / MCP / A2A Request"] --> GW["server_sse.py (10MB & Auth Gate)"]
    GW --> OTEL["ObservabilityRegistry (trace_span + Meters)"]
    GW --> CAS["ReasonerCascade (Primary -> Secondary -> Tertiary)"]
    CAS --> LED["AuditLedgerStore (SQLite WAL + FileLock)"]
    LED --> EXP["JsonlAuditExporter (audit_logs/)"]
    OTEL --> OTLP["OTLP Collector"]
    OTEL --> CW["AWS CloudWatch Alarms"]
    CW --> HOOK["Slack / PagerDuty Webhooks"]
```

---

## 2. Infrastructure & Container Health Monitoring (Task 11.2)

### 2.1 Threshold Matrix

| Signal | Metric / Source | Warning Threshold | Critical / Action Threshold | Automated & SRE Response |
|---|---|---|---|---|
| **Container CPU Utilization** | ECS / Cloud Run / Kubernetes / Docker `cpu_utilization` | `> 80%` sustained for `5m` | `> 95%` sustained for `2m` | Scale horizontal replicas; inspect `incident_responder.operation.duration_ms` for hot loops. |
| **Memory Ceiling & OOM Watch** | Container RSS vs. `2048 MB` hard limit (`Settings.ram_watchdog_mb = 1750`) | `>= 1750 MB` (`~85.4%`–`88%` OOM watch trigger) | `>= 2048 MB` (`100%` container hard cap / OOMKill) | Proactively drop active Gemini reasoning round and fall back to Secondary/Tertiary engine before OOMKill. |
| **SQLite WAL File Size** | `data/security_ledger.db-wal` (`AuditLedgerStore._wal_checkpoint_threshold_bytes`) | `> 35 MB` (`70%` of threshold) | `>= 50 MB` (`50 * 1024 * 1024` bytes) | `AuditLedgerStore.maybe_checkpoint_wal()` triggers `PRAGMA wal_checkpoint(TRUNCATE);` under write `FileLock`. Alert if WAL remains `> 50 MB` after checkpoint (indicates long-lived reader lock). |
| **JSONL Audit Directory Disk** | `audit_logs/` (`JsonlAuditExporter`, `Settings.audit_log_max_size_mb`, `audit_log_max_retention_days`) | `> 400 MB` (`80%` of cap) or oldest file `> 28 days` | `> 500 MB` cumulative or file age `> 30 days` | `JsonlAuditExporter.prune_logs()` removes expired/over-quota files (`_prune_unlocked`). Alert if disk remains `> 500 MB` (e.g., active single-day burst or permissions error). |
| **Container Restart Loops** | Orchestrator `RestartCount` / `OOMKilled` | `>= 2` restarts in `15m` | `>= 3` restarts in `15m` or exit code `137` | Inspect startup `validate_production_secrets()` failures, missing `config/protected_assets.json`, or memory exhaustion. |
| **Health & Readiness Probes** | `GET /v1/health` (alias `/health`), `GET /v1/ready` (alias `/ready`) | `1` failed probe | `>= 3` consecutive failed probes (`HTTP != 200` or timeout `> 5s`) | Orchestrator removes task from load balancer and restarts container; `/v1/health` returns `{"status": "ok", "service": "ai-security-incident-responder"}`. |

### 2.2 Runbook: SQLite WAL Growth (`security_ledger.db-wal > 50 MB`)

1. Verify whether an unclosed MVCC read connection or external backup process is holding a shared WAL snapshot lock.
2. Confirm `AuditLedgerStore.maybe_checkpoint_wal()` is executing on `append_event()` and `shutdown()`.
3. If disk pressure persists, trigger an out-of-band `checkpoint_wal("TRUNCATE")` during a low-traffic window and verify `data/security_ledger.db-wal` shrinks to `0` bytes.

---

## 3. API & MCP Transport Telemetry (Task 11.3)

### 3.1 Four Golden Signals & Transport Thresholds

| Signal | Endpoint / Component | Target / Warning | Critical Alert Threshold | Notes |
|---|---|---|---|---|
| **Throughput** | `/v1/messages`, `/v1/sse`, `/v1/a2a/tasks` | Baseline RPS tracked per tenant | Sudden `> 3x` spike or `0 RPS` during active business hours | Correlate with `alerts_triaged_total` and `a2a_task_store` volume. |
| **p50 / p95 / p99 Latency (Heuristics)** | `HeuristicsEngine` (`tertiary_heuristics`) | p50 `< 50 ms`, p95 `< 250 ms` | p99 `>= 500 ms` | Measured via `incident_responder.operation.duration_ms`. |
| **p50 / p95 / p99 Latency (Gemini Reasoning)** | `GeminiReasonerClient` (`primary_gemini`) | p50 `< 1500 ms`, p95 `< 2800 ms` | p99 `>= 3500 ms` | Includes `thinkingBudget=2048` and `responseSchema` decoding. |
| **HTTP 4xx/5xx Error Budget** | FastAPI Gateway (`server_sse.py`) | `>= 0.05%` error rate (`50%` burn) | `> 0.1%` error rate over `5m` rolling window | Excludes intentional client `401`/`413` security blocks when computing service availability SLO, but tracks total `5xx` against `< 0.1%` budget. |
| **HTTP 413 Payload Too Large** | `enforce_payload_ceiling` middleware (`max_payload_size_bytes = 10_485_760`) | `>= 1` event (`> 10 MB` breach) | `>= 5` events in `5m` from single source | Dual-layer check: `Content-Length` header + streaming byte counter (`request.stream()`). Also covers `stdio` `-32600` `> 10 MB` frame rejections. |
| **HTTP 401 Auth Failure Spike** | `_verify_api_key` (`hmac.compare_digest`) | `> 3` failures/min | `> 5` failures/min (brute-force indicator) | Applies to `/v1/sse`, `/v1/messages`, `/v1/a2a/tasks`, and `/v1/a2a/tasks/{task_id}`. Ensure `SensitiveQueryParamFilter` masks `?apiKey=***` in `uvicorn.access`. |
| **Active Concurrent SSE Connections** | `active_sse_streams` in `server_sse.py` | `> 80%` of worker connection pool | `>= 95%` of pool or stalled lifespan drainage on `SIGTERM` | Each stream emits `: heartbeat\n\n` every `15s` (`150 * 0.1s` ticks) and drains cleanly via `shutdown_event`. |

---

## 4. AI & Model Governance Telemetry (Task 11.4)

| Governance Signal | Shipped Control / Config | Warning Threshold | Critical Alert Threshold | Operational Action |
|---|---|---|---|---|
| **Gemini 3.8 Flash Token Consumption** | `Settings.gemini_model_name="gemini-3.8-flash-high"`, `max_output_tokens=8192`, `gemini_thinking_budget=2048` | `>= 80%` of `max_session_token_budget` (`500,000`) or `daily_api_cost_limit_usd` (`$10.00`) | `budget.tripped == True` (`100%` ceiling reached) | `ReasonerCascade.evaluate()` automatically short-circuits to `tertiary_heuristics` with `fallback_reasons=("budget_circuit_breaker_tripped",)`. |
| **`responseSchema` Validation Failure Rate** | `GeminiReasonerClient` OpenAPI 3.0 schema decoding & Pydantic v2 validation | `> 0.25%` over `15m` | `> 0.5%` over `15m` | Inspect schema drift or prompt truncation; `ReasonerCascade` falls back to `secondary_openrouter` (`primary_failed:ValidationError`). |
| **HTTP 429 / 503 Rate-Limit & Backoff** | `GeminiReasonerClient` 3-attempt full-jitter backoff | `>= 3` retries in `5m` | Sustained `429`/`503` exhaustion causing cascade fallback | Verify upstream Gemini quota; monitor `secondary_openrouter` (`qwen/qwen-2.5-coder-32b-instruct`) latency and `<think>` stripping. |
| **`ReasonerCascade` Fallback Rate** | `CascadeResult.engine_source != "primary_gemini"` | `> 1.0%` over `15m` | `> 2.0%` over `15m` | Page on-call SRE if `secondary_openrouter` or `tertiary_heuristics` exceeds `2.0%` of total evaluations. |
| **High-Risk Quarantine Rate** | `AuditMetricsSnapshot.quarantined_actions` / `quarantined_actions_total` | `> 5.0%` of triaged alerts | `> 15.0%` or spike in `INVALID_ACTION_ENUM_TYPE` / `PROTECTED_INTERNAL_ASSET` | Indicates either adversarial prompt injection attempting forbidden actions/CIDRs or misconfigured upstream alert payloads. |
| **`CatalogNotFoundError` Occurrences** | `ReasonerCascade._build_guardrails_and_heuristics()` | `>= 1` occurrence (logs `WARNING`) | Any occurrence in `production` environment | Verify `config/protected_assets.json` mount path (`Settings.protected_assets_path`) and file permissions for UID `10001`. |

---

## 5. Security & Audit Integrity Telemetry (Task 11.5)

### 5.1 Integrity & Anti-Injection Signals

| Security Signal | Detection Point | Severity | Alert & Incident Response |
|---|---|---|---|
| **HMAC-SHA256 Signature Verification Failure** | `server_sse.py` (`_verify_api_key`, `/v1/a2a/tasks` `hmac.compare_digest`), `RemediationPlan.verify()` | **CRITICAL (Immediate PagerDuty / Sev-1)** | Alert immediately on **any single failure** (`>= 1` event). Potential payload tampering, secret mismatch, or replay attack (`expires_at`, `seen_a2a_task_ids`, `PlanIdempotencyStore`). |
| **Prompt-Injection Sanitization Triggers** | `<untrusted_telemetry_data>` compiler, `MemoryService` sanitization, `<think>` tag stripping | **HIGH** | Track frequency of stripped control tags, NFKC homoglyph normalizations, and suspicious instructions in `SecurityAlert` payloads. Escalate to SOC if targeted at `prod-svc-*` or `admin-*` principals. |
| **SSRF / A2A Delegation Guardrail Blocks** | `_validate_ssrf_url()`, `MAX_A2A_DELEGATION_DEPTH = 3`, `visited_agents` cycle check | **HIGH** | Alert on any blocked RFC 1918/loopback/link-local `callback_url` or delegation cycle (`HTTP 400`). |
| **Access-Log Secret Hygiene** | `SensitiveQueryParamFilter` on `uvicorn.access` | **CRITICAL (Compliance)** | Periodically audit log sinks to confirm zero plaintext `apiKey=` strings appear outside `***` masking. |

### 5.2 Alert Routing Architecture

1. **OpenTelemetry OTLP Collector:**
   - Configure `OTEL_EXPORTER_OTLP_ENDPOINT` (gRPC `:4317` or HTTP `:4318`) to ingest `ObservabilityRegistry` spans (`trace_span`) and metrics (`incident_responder.*`).
   - Route `incident_responder.operation.errors` and `incident_responder.actions.quarantined` to centralized APM dashboards.
2. **AWS CloudWatch Alarms:**
   - **Infrastructure Alarms:** ECS/Container Insights `CPUUtilization > 80%` (Warn) / `> 95%` (Crit), `MemoryUtilization > 85%` (`1750 MB` OOM watch), and ALB `HTTPCode_Target_5XX_Count` (`> 0.1%` error budget).
   - **Log Metric Filters:** Structured JSON log filters for `HMAC_VERIFICATION_FAILED`, `CatalogNotFoundError`, `HTTP 401` (`> 5/min`), `HTTP 413`, and `ReasonerCascade` fallback events (`> 2.0%`).
3. **Slack & PagerDuty Webhooks:**
   - **Warning Tier (`Slack #soc-ops-alerts`):** CPU `> 80%`, WAL `> 35 MB`, `audit_logs/ > 400 MB`, `ReasonerCascade` fallback `> 1.0%`, `responseSchema` failure `> 0.25%`.
   - **Critical / Sev-1 Tier (`PagerDuty` + `Slack #soc-incident-critical`):** Any HMAC-SHA256 verification failure, `HTTP 401` brute-force spike (`> 5/min`), `CatalogNotFoundError` in production, container restart loop (`>= 3` in `15m`), `Memory >= 2048 MB` OOMKill, or error budget breach (`> 0.1%`).

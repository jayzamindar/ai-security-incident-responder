# Technical Requirements Document (`docs/TRD.md`)

**Project:** AI Security Incident Responder (`ai-security-incident-responder`)  
**Version:** 1.0.0  
**Status:** Phase 0.3 Approved Specification

---

## 1. System & Runtime Specifications

- **Runtime:** Python 3.13+ (`python:3.13-slim` non-root container `sentinel:sentinel`, UID `10001`).
- **Memory & Token Ceilings:** Hard container limit `2048MB` RAM; proactive watchdog at `1750MB` (drops active reasoning round to Secondary/Tertiary). Max output tokens per LLM request: `8192`. Session circuit breakers: `MAX_SESSION_TOKEN_BUDGET=500_000`, `DAILY_API_COST_LIMIT_USD=10.00`.
- **Payload Ceiling:** Strict `10MB` (`10,485,760` bytes) across FastAPI `/v1/sse`, `/v1/messages`, `/v1/a2a/tasks`, and `stdio` JSON-RPC 2.0 (fast-path `Content-Length` check + streaming chunk byte counter returning HTTP 413 / JSON-RPC `-32600`).
- **Cross-Platform UTF-8:** Every file read/write, log handler, and subprocess text stream explicitly sets `encoding="utf-8"`.

---

## 2. Canonical Data Contracts (`pydantic` v2)

All domain models enforce `ConfigDict(extra="forbid", frozen=True)`:
- **`ActionType` Enum:**
  `Literal["LOG_BENIGN_ALERT", "BLOCK_EXTERNAL_IP", "ESCALATE_INCIDENT_REVIEW", "ROTATE_COMPROMISED_KEY", "LOCK_USER_ACCOUNT", "ISOLATE_PRODUCTION_HOST"]`
- **Traffic-Light Risk Tiers:**
  - `GREEN` (Risk `1`): `LOG_BENIGN_ALERT` — Auto-approved closure + audit receipt.
  - `YELLOW` (Risk `2`): `BLOCK_EXTERNAL_IP`, `ESCALATE_INCIDENT_REVIEW` — Dry-run/plan mode by default (`auto_dispatch=False`); requires `REQUIRE_HITL_FOR_YELLOW=false` + explicit dispatch flag for live execution.
  - `RED` (Risk `3–4`): `ROTATE_COMPROMISED_KEY`, `LOCK_USER_ACCOUNT`, `ISOLATE_PRODUCTION_HOST` — Mandatory `requires_hitl=True` + validated rollback token.
  - `QUARANTINE`: Any violation (`INVALID_ACTION_ENUM_TYPE`, `PROTECTED_INTERNAL_ASSET`, `MISSING_MANDATORY_ROLLBACK`).
- **Anti-Replay & Idempotency Fields:** `plan_id` (monotonic nonce / `idempotency_key`), `issued_at` (ISO-8601 UTC), `expires_at` (`issued_at + <=300s`), `plan_digest` (SHA-256), `plan_signature` (HMAC-SHA256).

---

## 3. Gemini `thinkingBudget` & OpenAPI 3.0 `responseSchema` Sanitization

- **Model Loading:** Dynamically loaded from `GEMINI_MODEL_NAME` (default `gemini-3.8-flash-high`).
- **Payload Config:** `thinkingConfig.thinkingBudget=2048` (configurable via `GEMINI_THINKING_BUDGET`), `maxOutputTokens=8192`.
- **`clean_gemini_schema()`:**
  - Inlines `$defs` / `$ref` pointers.
  - Collapses `anyOf: [{"type": T}, {"type": "null"}]` into `{"type": T, "nullable": True}`.
  - Filters keys to `ALLOWED_GEMINI_FIELDS = {"type", "description", "nullable", "enum", "properties", "items", "required", "title"}`.
  - Excludes `execution_payload` from LLM `responseSchema` (populated deterministically post-inference by `GuardrailEngine`).

---

## 4. Cryptographic Sealing, Auth & PII Redaction

- **Canonical JSON Serialization:**
  `json.dumps(plan.model_dump(mode="json", exclude={"plan_digest", "plan_signature"}), sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
- **Verification:** Constant-time `hmac.compare_digest()`; rejects `current_time >= expires_at` or replayed `plan_id`. Fails closed with `RuntimeError` at startup if `ENVIRONMENT=production` and `PLAN_SIGNING_SECRET` or `AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET` is unset/default.
- **Auth:** `Authorization: Bearer`, `X-API-Key`, or `?apiKey=` compared via `hmac.compare_digest()`. `SensitiveQueryParamFilter` masks `?apiKey=...` to `?apiKey=***` in `uvicorn.access`.
- **PII & Secret Redaction:** Before writing to `data/security_ledger.db` or `MemoryService`, raw leaked API keys are masked to `<4-char-prefix>...[sha256:<hex>]` and user emails are redacted to `[REDACTED_EMAIL]`, while external attacker source IPs are preserved for threat correlation.

---

## 5. Dual-Transport MCP & In-Process A2A Contracts

- **MCP `stdio`:** Line-delimited JSON-RPC 2.0 on `sys.stdin` / `sys.stdout` (all logs to `sys.stderr`), raw-byte newline buffering, `10MB` frame cap (`-32600`), graceful `BrokenPipeError` / `EOFError` exit, `protocolVersion: "2024-11-05"`.
- **MCP `SSE`:** `/v1/sse`, `/v1/messages`, `/v1/health`, `/v1/ready` (+ root compatibility aliases).
- **MCP URIs (`security://`):** `security://audit/ledger`, `security://policies/risk-matrix`, `security://config/protected-assets`, `security://runbooks/incident-triage`.
- **A2A In-Process Sub-Router:** `GET /.well-known/agent.json` (`AgentCard`) and `POST /v1/a2a/tasks` (Compliance & Blast-Radius Policy Agent) enforcing timing-safe auth, HMAC-SHA256 sealing, SSRF URL blocking (RFC 1918, loopback, `169.254.169.254`, non-HTTPS in prod), `delegation_depth <= 3`, and `visited_agents` cycle detection.

---

## 6. Persistence & Concurrency (SQLite WAL + `MemoryService`)

- **Ledger:** `data/security_ledger.db` (`PRAGMA journal_mode=WAL;`, `PRAGMA busy_timeout=5000;`, `PRAGMA user_version` migrations).
- **Lock Isolation:** Per-operation `filelock.FileLock(..., timeout=FILELOCK_TIMEOUT_SEC)` wrapped around **writes only** and offloaded via `asyncio.to_thread()`. Reads bypass `filelock` via SQLite MVCC.
- **Checkpoints & Log Rotation:** Periodic `PRAGMA wal_checkpoint(PASSIVE)` and shutdown/`>50MB` `PRAGMA wal_checkpoint(TRUNCATE)`. JSONL logs rotate daily (`audit-YYYY-MM-DD.jsonl`, `50MB` max file, `30-day` retention, `500MB` cumulative cap).

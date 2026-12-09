# User Requirements Document (`docs/URD.md`)

**Project:** AI Security Incident Responder (`ai-security-incident-responder`)  
**Version:** 1.0.0  
**Status:** Phase 0.4 Approved Specification

---

## 1. User & Operator Workflows

### 1.1 SOC Analyst Triage Workflow (CLI & MCP)
1. Analyst or SIEM submits a security alert payload (leaked key, brute-force IP, suspicious login, or host compromise) via `ai-security-incident-responder triage` or MCP tool `triage_security_incident`.
2. System normalizes identifiers (Unicode NFKC), checks `idempotency_key` deduplication, and masks raw leaked keys/emails before persistence.
3. Agent executes mandatory trajectory: `lookup_asset_context` (`config/protected_assets.json` / `security://config/protected-assets`) and `recall_tenant_memory` (`MemoryService`, `tenant_id` isolated).
4. For Tier-3 (`RED`) or ambiguous multi-vector alerts, Triage Agent delegates blast-radius verification to the in-process Compliance & Blast-Radius Policy Agent via `/v1/a2a/tasks`.
5. `GuardrailEngine` scores risk (`1–5`), enforces protected CIDR/account floors, deterministically overwrites `execution_payload`, seals the plan with HMAC-SHA256 (`<=300s` TTL), and returns:
   - `GREEN` (Tier 1): Auto-approved closure receipt.
   - `YELLOW` (Tier 2): Signed dry-run plan (`auto_dispatch=False` by default).
   - `RED` (Tier 3): `requires_hitl=True` awaiting analyst approval + validated rollback.
   - `QUARANTINE`: Blocked fail-closed with explicit `quarantine_reason`.

### 1.2 Multi-Model Fallback & Offline Uptime Workflow
- **Primary:** Gemini (`gemini-3.8-flash-high`) with `thinkingBudget=2048` and `responseSchema`.
- **Secondary:** OpenRouter (`openrouter/qwen-2.5-coder-32b-instruct`) with `<think>` stripping on Gemini 429/503, timeout, validation error, or `>1750MB` RAM trigger.
- **Tertiary:** 100% offline Deterministic Security Heuristics (`< 500ms` p99) on Secondary failure, `CatalogNotFoundError`, or token/cost circuit-breaker breach.

### 1.3 Audit Reviewer & Compliance Workflow
- Reviewers query `security://audit/ledger` or inspect `data/security_ledger.db` and `audit_logs/audit-YYYY-MM-DD.jsonl`.
- Every persisted record contains redacted PII/secrets, `plan_digest`, `plan_signature`, `issued_at`, `expires_at`, and `quarantine_reason` (if applicable).

---

## 2. Dual-Transport & CLI Requirements

| Interface | Transport / Entrypoint | Auth & Limits |
|---|---|---|
| **CLI** | `ai-security-incident-responder` (`triage`, `dry-run`, `eval`, `serve-stdio`, `serve-sse`) | `--dry-run` default for Tier 2; UTF-8 I/O |
| **MCP `stdio`** | `sys.stdin` / `sys.stdout` JSON-RPC 2.0 | Logs to `sys.stderr`; 10MB frame cap |
| **MCP `SSE`** | FastAPI `/v1/sse`, `/v1/messages`, `/v1/health`, `/v1/ready` | `hmac.compare_digest()` API key; 10MB streaming cap |
| **A2A Sub-Router** | `GET /.well-known/agent.json`, `POST /v1/a2a/tasks` | Same auth + HMAC seal + SSRF check + `depth <= 3` |

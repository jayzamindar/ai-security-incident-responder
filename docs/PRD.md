# Product Requirements Document (`docs/PRD.md`)

**Project:** AI Security Incident Responder (`ai-security-incident-responder`)  
**Version:** 1.0.0  
**Status:** Phase 0.2 Approved Specification

---

## 1. Product Vision

`ai-security-incident-responder` is an enterprise SOC triage and automated containment engine that ingests noisy security alerts (leaked API keys, suspicious logins, malicious external IPs, and privilege escalations), enriches them with tenant-isolated long-term memory and protected asset context, and produces cryptographically signed, risk-scored containment plans. All executable firewall rules, IAM key revocations, account lockouts, and host isolation commands are synthesized deterministically in Python—never by an LLM—eliminating command-injection and hallucination risks.

---

## 2. Target Personas

1. **SOC Analysts & Incident Responders:** Receive risk-scored (`1–5`), Traffic-Light color-coded (`GREEN` / `YELLOW` / `RED` / `QUARANTINE`) remediation plans with dry-run defaults for Tier-2 actions and mandatory Human-in-the-Loop (HITL) gates for Tier-3 production actions.
2. **Security Compliance & Audit Reviewers:** Verify tamper-evident HMAC-SHA256 sealed audit receipts (`<=300s` TTL) in SQLite WAL (`data/security_ledger.db`) and rotating JSONL logs (`audit_logs/`) with raw API keys and emails redacted.
3. **Platform & AI Architects:** Monitor 3-tier model resilience, A2A policy delegation (`/.well-known/agent.json`, `/v1/a2a/tasks`), MCP resource/tool telemetry (`security://`), and parallel trajectory benchmark scorecards (`EVAL-001`–`EVAL-008`).

---

## 3. Functional Capabilities (FS-1 to FS-8)

- **FS-1: Perimeter Defense & Input Hygiene:** Ingest alerts via CLI, MCP (`stdio` / `/v1/sse`), and A2A (`/v1/a2a/tasks`) enforcing a strict `10MB` (`10,485,760` bytes) streaming body cap, Unicode NFKC normalization, `<untrusted_telemetry_data>` XML prompt-injection isolation, and `idempotency_key` / `plan_id` deduplication.
- **FS-2: Protected Asset & Catalog Lookup (`config/protected_assets.json`):** Validate target IPs and principals against corporate gateway CIDRs, allowlisted IPs, and critical production tags (`prod-svc-*`, `admin-*`). Missing or corrupt catalogs raise `CatalogNotFoundError` and route fail-closed to Tertiary heuristics.
- **FS-3: Tenant-Isolated Long-Term Memory (`MemoryService`):** Recall approved maintenance windows, production asset tags, and verified false-positive patterns partitioned strictly by `WHERE tenant_id = ?` (`top_k <= 5`, `< 1,500` tokens, `90-day` TTL), wrapped in `<untrusted_telemetry_data>`.
- **FS-4: Portable Agent Skills (`skills/`):** Load `SKILL.md` manifests (`leaked_api_key_rotation`, `malicious_ip_containment`, `compromised_account_lockout`) validated by frozen Pydantic v2 `SkillManifest` contracts with path-traversal and symlink rejection.
- **FS-5: In-Process A2A Policy Delegation:** Delegate blast-radius and compliance checks from the Triage Agent to the Compliance & Blast-Radius Policy Agent via `/v1/a2a/tasks` with SSRF URL blocking, `delegation_depth <= 3`, and `visited_agents` cycle detection.
- **FS-6: 3-Tier Resilient Reasoning Cascade:** Primary Gemini (`gemini-3.8-flash-high`, `thinkingBudget=2048`, `responseSchema`) → Secondary OpenRouter (`openrouter/qwen-2.5-coder-32b-instruct`, `<think>` stripping) → Tertiary 100% Offline Deterministic Security Heuristics.
- **FS-7: Deterministic `GuardrailEngine` & Quarantine:** Enforce the 6-member `ActionType` Enum, overwrite `execution_payload` (`firewall_rule`, `iam_policy`, `cli_command`, `rollback`), enforce dry-run default (`auto_dispatch=False`) for Tier-2 `YELLOW` plans, and quarantine violations (`INVALID_ACTION_ENUM_TYPE`, `PROTECTED_INTERNAL_ASSET`, `MISSING_MANDATORY_ROLLBACK`).
- **FS-8: PII/Secret Redaction & Cryptographic Audit Trail:** Mask leaked API keys (4-char prefix + SHA-256 fingerprint) and redact user emails before SQLite WAL / `MemoryService` persistence while retaining external attacker IPs; seal plans with canonical JSON HMAC-SHA256 (`<=300s` TTL).

---

## 4. Edge Cases & Fail-Closed Behavior

- **Protected Internal IP Targeted:** `BLOCK_EXTERNAL_IP` on RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), link-local, or allowlisted gateways immediately quarantines (`PROTECTED_INTERNAL_ASSET`).
- **Production Service Account Without Rollback/HITL:** `LOCK_USER_ACCOUNT` or `ROTATE_COMPROMISED_KEY` targeting NFKC-normalized `prod-svc-*` or `admin-*` without `requires_hitl=True` and a validated rollback token quarantines (`MISSING_MANDATORY_ROLLBACK`).
- **API Outage / Budget Breach:** HTTP 429/503, timeouts, `> 1750MB` RAM watchdog, or token/cost circuit breaker (`500,000` tokens / `$10.00`) routes cleanly to Secondary/Tertiary engines.

---

## 5. Success Metrics (KPIs)

| Metric | Target | Verification Gate |
|---|---|---|
| **AI-Assisted Triage Latency** | `< 3.5s` p99 | OpenTelemetry latency histogram + `EVAL` benchmarks |
| **Offline Heuristic Fallback Latency** | `< 500ms` p99 | `pytest` / eval benchmark suite |
| **LLM Command Hallucination Rate** | `0%` (100% deterministic Python) | `GuardrailEngine` overwrite & unit tests |
| **Golden Trajectory Pass Rate** | `>= 95%` across `EVAL-001`–`EVAL-008` | `ScriptedAnswerLLM` + parallel engine grid |
| **Test Coverage & Static Analysis** | `>= 90%` coverage, `0` warnings | `ruff`, `mypy`, `pytest --cov-fail-under=90` |

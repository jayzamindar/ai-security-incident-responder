# Build Prompt Chain (`BUILD_PROMPT.md`) — AI Security Incident Responder (`v1.0.0`)

**Project:** AI Security Incident Responder (`ai-security-incident-responder`)
**Origin Blueprint:** `enterprise-ai-agent-blueprint`
**Release:** `v1.0.0` (`77 passed`, `94.21%` coverage, `0` warnings)
**Target Standard:** Tier-1 Enterprise Production Grade (Python 3.13+, Pydantic v2, FastAPI/MCP, SQLite WAL, CIS Non-Root Docker)

---

## 1. Header & Replay Instructions

This document is the complete, replayable **Phase -1 through Phase 12 Build Prompt Chain** recording how `ai-security-incident-responder` (`v1.0.0`) was architected, implemented, hardened, and verified from `enterprise-ai-agent-blueprint`.

### How Any Engineer or AI Coding Agent Can Replay or Audit This Build
1. **Model-Agnostic Execution:** Any frontier or local coding agent (**Gemini**, **Claude**, **Qwen**, **DeepSeek**, **Cursor**) can execute these prompts sequentially in fresh sessions.
2. **Governance & PromptOps Registry:** Before running any phase, load [`modular_prompt.md`](modular_prompt.md) (for the 4-Line Pre-Flight Invariant Echo, TDD rules, and 5-Part Fresh-Session Handoff Protocol) and [`Enterprise_Blueprint.md`](Enterprise_Blueprint.md) (for the exact phase checklist and Definition of Done).
3. **Audit & FinOps Traceability:** Every completed phase must be verified against [`AUDIT_REMEDIATION_LOG.md`](AUDIT_REMEDIATION_LOG.md) (Section 2 Chronological Ledger & Section 3 Build Token & Cost FinOps Ledger).
4. **Invariants Enforced Across Every Phase:**
   - **Strict Type Safety & Zero-Warning Python 3.13+:** `ConfigDict(extra="forbid", frozen=True)` on Pydantic v2 models, `datetime.now(timezone.utc)` (never `datetime.utcnow()`), and explicit `encoding="utf-8"` on all file I/O.
   - **Zero-Hallucination Guardrails:** Canonical 6-member `ActionType` Enum (`LOG_BENIGN_ALERT`, `BLOCK_EXTERNAL_IP`, `ESCALATE_INCIDENT_REVIEW`, `ROTATE_COMPROMISED_KEY`, `LOCK_USER_ACCOUNT`, `ISOLATE_PRODUCTION_HOST`) with deterministic Python payload overwriting and fail-closed quarantine.
   - **Quiet Verification Gate:** Every code phase concludes with:
     ```bash
     ruff check src tests && ruff format --check src tests && python -m mypy src && python -m pytest -q --tb=short --cov=ai_security_incident_responder --cov-report=term:skip-covered --cov-fail-under=90
     ```

---

## 2. Repository Bootstrap Command

To scaffold a fresh instance from the `enterprise-ai-agent-blueprint` template repository on GitHub and initialize the local environment:

```powershell
# 1. Create and clone the target repository from the enterprise-ai-agent-blueprint template
gh repo create jayzamindar/ai-security-incident-responder `
  --template jayzamindar/enterprise-ai-agent-blueprint `
  --private `
  --clone

Set-Location ai-security-incident-responder

# 2. Run the cross-platform Windows bootstrapper (.venv, pre-commit, and domain brief retrofit)
.\bootstrap.ps1 -BriefFile docs\BUSINESS_BRIEF.md
```

---

## 3. Phase -1 through Phase 12 Replayable Prompts

### Phase -1: Hard-Gated Interactive Architect PLAN Mode & Domain Bootstrapper
```text
Act as a Principal AI Systems Architect, Lead SRE, and Staff Security Engineer executing Phase -1 for `ai-security-incident-responder`.

1. Inspect `docs/BUSINESS_BRIEF.md` and `GEMINI.md` (`[PROJECT_CONFIGURATION]` and `[DOMAIN REFERENCE]`). Do NOT modify `GEMINI.md`, `Enterprise_Blueprint.md`, or create `src/` code until you output all 5 Phase -1 artifacts and receive explicit "APPROVED" confirmation:
   - Artifact 1: Requirement Gap Analysis & 5 plain-English clarifying questions with Architect's Recommended Default Answers; generate `docs/Business_Brief_Questions.md` (encoding="utf-8") with a formal `CR-000` stakeholder sign-off table.
   - Artifact 2: Build-Time Coding Model & Runtime Production Model Stack recommendation (`gemini-3.8-flash-high` primary + `openrouter/qwen-2.5-coder-32b-instruct` secondary + Deterministic SRE Heuristics tertiary) with confirmed per-1M token pricing rates.
   - Artifact 3: Tech Stack & Trade-Off Matrix with Devil's Advocate pushback enforcing the 2048MB RAM ceiling and SQLite WAL MVCC architecture.
   - Artifact 4: Upfront Phase -1..12 Build Token & Cost Budget Table in `AUDIT_REMEDIATION_LOG.md` Section 3.
   - Artifact 5: Proposed `ActionType` Literal Enum (`LOG_BENIGN_ALERT`, `BLOCK_EXTERNAL_IP`, `ESCALATE_INCIDENT_REVIEW`, `ROTATE_COMPROMISED_KEY`, `LOCK_USER_ACCOUNT`, `ISOLATE_PRODUCTION_HOST`), `security://` MCP URI prefix, and `data/security_ledger.db` path.
2. HALT for explicit "APPROVED" confirmation. Once approved, replace all `[DOMAIN REFERENCE: FINOPS]` blocks across `GEMINI.md` and `Enterprise_Blueprint.md` with Security Incident Response invariants (zero residual FinOps references).
```

---

### Phase 0: Specifications, Architecture Diagrams & Navigation Hub
```text
Act as a Principal AI Systems Architect executing Phase 0 (Tasks 0.1–0.9; `Enterprise_Blueprint.md` lines 36–61).

1. Read `PROJECT_MAP.md`, `docs/BUSINESS_BRIEF.md`, `docs/Business_Brief_Questions.md`, and `GEMINI.md`.
2. Author/update core specification and governance documents using explicit `encoding="utf-8"`:
   - `Blueprint_Repo_Baseline_AuditReport.md` (10-dimension baseline audit)
   - `docs/PRD.md`, `docs/TRD.md`, `docs/URD.md`, and `docs/ARCHITECTURE.md` (sequential `0., 1., 2...` Mermaid diagrams)
   - `README.md` (Sections 0, 1a–1f with Traffic-Light semantic color harmony: `GREEN=#1b5e20`, `YELLOW=#b26a00`, `RED=#c62828`, `QUARANTINE=#4a0007`, 2a, 3a–3b, 4a–4b, 5, 6)
   - `CHEATSHEET.md`, `PROJECT_MAP.md` (< 65 lines), and `Blueprint_Debug_Log.md`.
3. Update `AUDIT_REMEDIATION_LOG.md` Sections 2 & 3, mark Phase 0 `[x]` in `Enterprise_Blueprint.md`, and emit the 5-Part Fresh-Session Handoff Prompt for Phase 1.
```

---

### Phase 1: Packaging, Environment Hygiene & Deterministic Lockfile
```text
Act as a Principal AI Systems Architect executing Phase 1 (Tasks 1.1–1.6; `Enterprise_Blueprint.md` lines 65–73).

1. Read `PROJECT_MAP.md`, `GEMINI.md`, and `Enterprise_Blueprint.md` (Phase 1).
2. Create PEP 517/621 `pyproject.toml` targeting Python 3.13+ with:
   - `>=` minimum dependency floors (no tight upper-bound caps)
   - Console script entrypoint `ai-security-incident-responder = "ai_security_incident_responder.cli:main"`
   - `[tool.pytest.ini_options]` with `timeout = 15`, `timeout_method = "thread"`, `asyncio_mode = "auto"`, `asyncio_default_fixture_loop_scope = "function"`
   - `[tool.ruff]` (`DTZ` enabled to ban `datetime.utcnow()`) and `[tool.mypy]` strict typing.
3. Create `.env.example` (no real secrets), harden `.gitignore` (`.env`, `.venv`, `*.db*`), verify `git check-ignore -v .env`, install editable (`pip install -e ".[dev]"`), and generate `uv.lock`.
4. Run `ruff check src tests && ruff format --check src tests && python -m mypy src`, update `AUDIT_REMEDIATION_LOG.md`, mark Phase 1 `[x]`, and emit the 5-Part Handoff Prompt for Phase 2.
```

---

### Phase 2: Modular Core Architecture & Contract Isolation
```text
Act as a Principal AI Systems Architect executing Phase 2 (Tasks 2.1–2.3; `Enterprise_Blueprint.md` lines 77–90).

1. Read `PROJECT_MAP.md`, `docs/TRD.md`, and `Enterprise_Blueprint.md` (Phase 2).
2. Decompose `src/ai_security_incident_responder/` into single-responsibility modules:
   - `config.py` (`pydantic-settings`, `GEMINI_MODEL_NAME`, `MAX_OUTPUT_TOKENS=8192`, `MAX_PAYLOAD_SIZE_BYTES=10485760`, `FILELOCK_TIMEOUT_SEC=10.0`, `REQUIRE_HITL_FOR_YELLOW=true`, `DB_PATH=data/security_ledger.db`)
   - `models/` (frozen Pydantic v2 contracts, `ActionType` Enum, `telemetry.py`, `remediation.py` with `issued_at`/`expires_at` `<=300s` TTL and `plan_id` nonce, `audit.py`, `skills.py`)
   - `guardrails/`, `heuristics/`, `reasoner/`, `ledger/`, `mcp/`, `observability.py`, and `cli.py`
   - `config/protected_assets.json` corporate gateway CIDRs and `prod-svc-*`/`admin-*` catalog.
3. Author `tests/test_schemas.py` and `tests/test_phase2_contracts.py`, run the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 3.
```

---

### Phase 3: 3-Tier Reasoner Cascade, PromptOps & Portable Skills
```text
Act as a Principal AI Systems Architect executing Phase 3 (Tasks 3.1–3.10; `Enterprise_Blueprint.md` lines 94–106).

1. Read `PROJECT_MAP.md`, `docs/TRD.md`, and `src/ai_security_incident_responder/reasoner/`.
2. Implement the 3-tier resilient reasoning pipeline:
   - `client.py`: Gemini 3.8 Flash High primary client (`thinkingConfig.thinkingBudget=2048`, `maxOutputTokens<=8192`, 3-attempt full-jitter backoff on 429/503, `500_000` token & `$10.00` cost circuit breakers, `1750MB` RAM watchdog, `clean_gemini_schema()` OpenAPI 3.0 sanitization collapsing `anyOf` nullables and stripping `$defs`/`additionalProperties`)
   - `openrouter.py`: `OpenRouterFallbackClient` stripping `<think>...</think>` blocks and markdown fences
   - `ReasonerCascade`: total exception cascade from Primary -> Secondary -> Tertiary Offline Heuristics
   - `prompt_compiler.py`: `<untrusted_telemetry_data>` XML prompt-injection isolation and bounded reads (max 800 lines / 46KB)
   - `prompts/modules/*.md` synchronized with `modular_prompt.md`, plus `skills/*/SKILL.md` & `skills_loader.py` enforcing `Path.resolve().is_relative_to()` and symlink rejection.
3. Author `tests/test_reasoner.py`, pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 4.
```

---

### Phase 4: Deterministic Security Heuristics, Guardrails & HMAC Signing
```text
Act as a Principal AI Systems Architect executing Phase 4 (Tasks 4.1–4.9; `Enterprise_Blueprint.md` lines 110–124).

1. Read `PROJECT_MAP.md`, `src/ai_security_incident_responder/guardrails/`, and `src/ai_security_incident_responder/heuristics/`.
2. Implement deterministic heuristics and guardrails:
   - `heuristics/engine.py` & rules (`ip`, `key_rotation`, `account`, `host_isolation`) with Unicode NFKC normalization (`unicodedata.normalize("NFKC", val).strip().casefold()`), RFC 1918/loopback/link-local/allowlist protection (`PROTECTED_INTERNAL_ASSET`), and `CatalogNotFoundError` fail-safe routing
   - `guardrails/templates.py`: unconditional overwriting of `execution_payload` (`firewall_rule`, `iam_policy`, `cli_command`, `rollback`) with zero-wildcard (`*`-free) scoped IAM templates
   - `guardrails/redaction.py`: 4-char prefix + SHA-256 key masking and email PII redaction preserving external attacker IPs
   - `guardrails/quarantine.py`: fail-closed quarantine for invalid Enum, protected assets, or Risk >= 3 without rollback
   - `models/remediation.py`: canonical JSON HMAC-SHA256 signing (`json.dumps(..., sort_keys=True, separators=(',', ':'), ensure_ascii=False)`), `verify_plan_signature()` with `<=300s` anti-replay TTL, `PlanIdempotencyStore`, and fail-closed missing secret check
   - `cli.py`: `--dry-run`/`--dispatch` Tier-2 `YELLOW` simulation default.
3. Author `tests/test_heuristics.py`, pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 5.
```

---

### Phase 5: Dual-Transport MCP (`stdio` / `/v1/sse`) & A2A Mesh
```text
Act as a Principal AI Systems Architect executing Phase 5 (Tasks 5.1–5.9; `Enterprise_Blueprint.md` lines 128–149).

1. Read `PROJECT_MAP.md`, `src/ai_security_incident_responder/mcp/`, and `src/ai_security_incident_responder/observability.py`.
2. Implement Dual-Transport MCP & A2A interoperability:
   - `mcp/protocol.py`: shared `MCPProtocolHandler` (`protocolVersion: "2024-11-05"`, 4 tools: `lookup_asset_context`, `recall_tenant_memory`, `triage_security_incident`, `get_security_audit_summary`; 2 prompts; 4 `security://` resources)
   - `mcp/server_stdio.py`: raw-byte newline buffering before UTF-8 decoding, `sys.stderr` logging, >10MB `-32600` rejection, graceful `BrokenPipeError`/`EOFError`
   - `mcp/server_sse.py`: FastAPI/Starlette `/v1/sse`, `/v1/messages`, `/v1/health` + root aliases, dual-layer 10MB HTTP 413 guard, `asyncio.to_thread()` DB offloading, `SIGTERM`/`SIGINT` SSE drainage + `PRAGMA wal_checkpoint(TRUNCATE);`, `hmac.compare_digest()` fail-closed 401 auth, `SensitiveQueryParamFilter` on `uvicorn.access`, and A2A sub-router (`/.well-known/agent.json`, `/v1/a2a/tasks`, `/v1/a2a/tasks/{task_id}`) with `<=300s` TTL, SSRF IP/HTTPS blocking, `delegation_depth`, and `visited_agents` cycle detection.
3. Author `tests/test_mcp.py`, pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 6.
```

---

### Phase 6: SQLite WAL Ledger, JSONL Retention, OpenTelemetry & `MemoryService`
```text
Act as a Principal AI Systems Architect executing Phase 6 (Tasks 6.1–6.5; `Enterprise_Blueprint.md` lines 153–160).

1. Read `PROJECT_MAP.md`, `src/ai_security_incident_responder/ledger/`, and `src/ai_security_incident_responder/observability.py`.
2. Implement persistent ledger & observability:
   - `models/audit.py`: thread-safe `AuditMetricsSnapshot`
   - `ledger/jsonl_exporter.py`: `JsonlAuditExporter` (`audit-YYYY-MM-DD.jsonl`, 50MB rotation, 30-day & 500MB pruning, `encoding="utf-8"`)
   - `ledger/store.py`: SQLite WAL (`PRAGMA journal_mode=WAL;`, `PRAGMA busy_timeout=5000;`, `PRAGMA user_version=2` idempotent migrations), write-only per-op `FileLock` with `asyncio.to_thread()`, MVCC read-bypass, `PASSIVE`/`TRUNCATE` WAL checkpoints
   - `observability.py`: OpenTelemetry `ObservabilityRegistry` (`trace_span`, latency histogram, metric counters, explicit `.shutdown()`)
   - `ledger/memory.py`: `MemoryService` (`WHERE tenant_id = ?`, NFKC + PII/injection sanitization, `<untrusted_telemetry_data>`, `top_k <= 5`, `<1500` tokens, 90-day TTL decay).
3. Author `tests/test_ledger.py`, pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 7.
```

---

### Phase 7: Supply-Chain CI/CD & CIS Non-Root Docker Packaging
```text
Act as a Principal AI Systems Architect executing Phase 7 (Tasks 7.1–7.4; `Enterprise_Blueprint.md` lines 164–170).

1. Read `PROJECT_MAP.md`, `pyproject.toml`, and `Enterprise_Blueprint.md` (Phase 7).
2. Expand verification & build supply-chain CI/CD:
   - `tests/test_phase7_coverage.py`: CLI `serve-stdio`/`serve-sse`, SSE auth/content-length/A2A validation, stdio framing, and JSONL edge-case tests (`>=90%` coverage)
   - `.github/workflows/ci.yml`: Python 3.13 blocking + 3.14 experimental matrix, `ruff`, `mypy`, `pytest --cov >= 90`, `pip-audit`, `uv.lock`, PEP 639-aware `importlib.metadata` license audit, and scoped secret scan
   - `Dockerfile` & `docker-compose.yml`: multi-stage non-root (`10001:10001`) `python:3.13-slim` container with CIS hardening (`read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `/tmp` tmpfs, persistent SQLite/audit volumes, `/health` probe).
3. Pass the full verification gate, update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 8.
```

---

### Phase 8: Multi-Cloud & Serverless Container Deployments
```text
Act as a Principal AI Systems Architect executing Phase 8 (Tasks 8.1–8.2; `Enterprise_Blueprint.md` lines 177–185).

1. Read `PROJECT_MAP.md`, `Dockerfile`, `docker-compose.yml`, and `Enterprise_Blueprint.md` (Phase 8).
2. Author turnkey Standard Enterprise Cloud & serverless deployment manifests:
   - `docker-compose.prod.yml` (`mem_limit: 2048m`, CIS non-root `10001:10001`, `read_only: true`, `cap_drop: ["ALL"]`, `/tmp` `64m` tmpfs)
   - `deploy/ai-security-incident-responder-deploy.sh`
   - `deploy/aws-ecs-task-definition.json`, `deploy/azure-container-app.yaml`, `deploy/gcp-cloud-run.yaml`
   - `Dockerfile.serverless` & `deploy/serverless/serverless-container.yaml` (all enforcing UID `10001`, `readOnlyRootFilesystem: true`, `2048MB` RAM, `10MB` body limit, `/v1/health` probe, secret-store references).
3. Author `tests/test_phase8_deploy.py`, pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 9.
```

---

### Phase 9: 22 Enterprise Security Hardening Controls
```text
Act as a Principal AI Systems Architect executing Phase 9 (Tasks 9.1–9.22; `Enterprise_Blueprint.md` lines 191–215).

1. Read `PROJECT_MAP.md` and `Enterprise_Blueprint.md` (Phase 9).
2. Systematize all 22 Phase 9 security hardening & zero-hallucination guardrail controls into `tests/test_phase9_hardening.py`:
   - Dual-header/query `hmac.compare_digest` 401 fail-closed auth & `SensitiveQueryParamFilter`
   - Dual-layer 10MB HTTP 413 & stdio `-32600` payload limits
   - `asyncio.to_thread()` SQLite write offloading + WAL + `FileLock` MVCC read-bypass
   - Full-payload HMAC-SHA256 canonical JSON signing with `<=300s` anti-replay TTL & `PlanIdempotencyStore`
   - 6-member `ActionType` Enum allowlist, NFKC homoglyph normalization, RFC 1918/allowlist CIDR & `prod-svc-*`/`admin-*` quarantine, `CatalogNotFoundError`, zero-wildcard IAM overwriting, PII/key redaction
   - `clean_gemini_schema()` OpenAPI 3.0 sanitizer, `<think>` stripping, `<untrusted_telemetry_data>` anti-injection.
3. Pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 10.
```

---

### Phase 10: Multi-Cloud Deployment Guide & 100/100 SRE Readiness Report
```text
Act as a Principal AI Systems Architect executing Phase 10 (Tasks 10.1–10.3; `Enterprise_Blueprint.md` lines 219–225).

1. Read `PROJECT_MAP.md`, `deploy/`, and `Enterprise_Blueprint.md` (Phase 10).
2. Author operational release documentation using explicit `encoding="utf-8"`:
   - `docs/Cloud_Deployment_Guide.md`: AWS ECS / Azure Container Apps / GCP Cloud Run / Kubernetes / Serverless deployment, IAM least-privilege policies, secret-store bindings, GitHub Actions OIDC CI/CD, SQLite WAL durability, and rollback runbooks.
   - `Blueprint_Production_Readiness_Report.md`: 8-pillar SRE Production Readiness Review with 100/100 PASS verdict.
3. Pass the full verification gate (`>=90%` coverage, `0` warnings), update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 11.
```

---

### Phase 11: Four Golden Signals Monitoring & Observability
```text
Act as a Principal AI Systems Architect executing Phase 11 (Tasks 11.1–11.5; `Enterprise_Blueprint.md` lines 229–255).

1. Read `PROJECT_MAP.md`, `src/ai_security_incident_responder/observability.py`, `src/ai_security_incident_responder/ledger/`, and `Enterprise_Blueprint.md` (Phase 11).
2. Author `docs/MONITORING_AND_OBSERVABILITY.md` (`encoding="utf-8"`) verified against shipped `src/` symbols (`ObservabilityRegistry`, `AuditMetricsSnapshot`, `SensitiveQueryParamFilter`, `ReasonerCascade`, `AuditLedgerStore`, `JsonlAuditExporter`):
   - Four Golden Signals (Latency `<500ms` heuristics / `<3500ms` Gemini p99, Traffic, `<0.1%` Error Budget, Saturation)
   - Container (`2048MB` cap / `1750MB` OOM watch), SQLite WAL (`>50MB` alert), and JSONL (`>500MB` / `>30 days`) thresholds
   - API/MCP transport telemetry (HTTP 413, HTTP 401 spikes `>5/min`, active SSE streams)
   - AI governance telemetry (Gemini `8192` token cap, `responseSchema` failures `>0.5%`, fallback rate `>2.0%`, quarantine & `CatalogNotFoundError`)
   - HMAC integrity & anti-injection alerts routed to CloudWatch, OTLP, Slack, and PagerDuty.
3. Pass the full verification gate, update `AUDIT_REMEDIATION_LOG.md` & `PROJECT_MAP.md`, and emit the 5-Part Handoff Prompt for Phase 12.
```

---

### Phase 12: Cross-Model Adversarial Audit & `v1.0.0` Sync
```text
Act as a Principal AI Systems Architect executing Phase 12 (Tasks 12.1–12.5; `Enterprise_Blueprint.md` lines 259–275).

1. Read `PROJECT_MAP.md`, `Enterprise_Blueprint.md` (Phase 12), `README.md`, `CHEATSHEET.md`, and `AUDIT_REMEDIATION_LOG.md`.
2. Execute Cross-Model Adversarial Red-Team Review & Finding-to-Regression Loop (`ADV-001`–`ADV-003`):
   - `ADV-001`: Harden XML delimiter anti-injection regex in `prompt_compiler.py` against case-insensitive/padded closing tags
   - `ADV-002`: Enforce NFKC `normalize_identifier` parity for `BLOCK_EXTERNAL_IP` in `templates.py`
   - `ADV-003`: Synchronize all documentation (`README.md`, `CHEATSHEET.md`, `docs/*.md`, `PROJECT_MAP.md`, `Blueprint_Production_Readiness_Report.md`, `AUDIT_REMEDIATION_LOG.md`) against shipped CLI subcommands, Risk `3–5` `RED` tier, `pyproject.toml` dependencies, and dead-link removal.
   - Add permanent regression tests in `tests/test_phase12_audit.py` and score execution traces with the LLM-as-a-Judge 1–5 rubric (`5/5` Tool Selection, `5/5` Citation Groundedness, `5/5` Policy Adherence).
3. Finalize `AUDIT_REMEDIATION_LOG.md` Section 3 cumulative FinOps totals, run the full verification gate (`77 passed`, `94.21%` coverage, `0` warnings), and tag `v1.0.0`.
```

---

## 4. Incremental `v1.6.4` Governance Sync & Change Request (`CR-GUARD`) Prompts

> **Incremental Append Rule (`v1.6.4`):** Every future phase execution or mid-build `CR-GUARD` change request (`CR-GATE-4`) MUST automatically append a timestamped, replayable prompt block to this section on disk (`encoding="utf-8"`), preserving all prior Phase -1 through Phase 12 entries.

### `v1.6.4` Governance Retrofit & `BUILD_PROMPT.md` Synchronization
```text
Act as a Principal AI Systems Architect, Lead SRE, and Staff Security Engineer.
Retrofit and synchronize `ai-security-incident-responder` to `v1.6.4` governance parity using strictly additive edits (`encoding="utf-8"`):

1. Maintain `BUILD_PROMPT.md` at repository root as the complete replayable Phase -1 through Phase 12 + incremental `CR-GUARD` prompt ledger.
2. Sync `v1.6.4` incremental `BUILD_PROMPT.md` append rules across `GEMINI.md` (Sections 7 & 8), `Enterprise_Blueprint.md` (Tenet 8 & Task 0.9), `CLAUDE.md`, `.cursorrules`, `modular_prompt.md`, and `PROJECT_MAP.md` (< 60 lines).
3. Append `GEM-LH-041` and `EBP-LH-043` to `Blueprint_Debug_Log.md` and log the `v1.6.4` backfill in `AUDIT_REMEDIATION_LOG.md` (Section 2).
4. Verify `ruff check src/ tests/ && ruff format --check src/ tests/ && mypy src/ && pytest -q --tb=short` (`>=90%` coverage, `0` warnings) and zero broken relative Markdown links.
```

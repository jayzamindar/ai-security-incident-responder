# Project Map — Universal Enterprise AI Agent Blueprint

> Compact repository index for targeted reads (< 60 lines).
> Runtime: Python 3.13+ | Architecture: Clean Modular Hexagonal

## Master Governance Documents
- `GEMINI.md` - Master constitution, security invariants, operational rules, and Phase-Batched protocol.
- `Enterprise_Blueprint.md` - 12-phase master engineering plan, Definition of Done, and active checklist.
- `Blueprint_Debug_Log.md` - Incident debugging ledger and forensic loophole registry (`GEM-LH-*`, `EBP-LH-*`).
- `AUDIT_REMEDIATION_LOG.md` - Standardized chronological ledger of feature additions and security remediations.
- `README.md` - Root navigation hub, architecture overview, token matrix, and operational quick-start.
- [Business Brief Questions & Stakeholder Sign-Off](docs/Business_Brief_Questions.md) - Executive plain-English scope & `CR-000` sign-off.
- `README_TEMPLATE.md` - Standardized target project README template with sequential `0., 1., 2...` Mermaid diagrams.
- `CHEATSHEET_TEMPLATE.md` - Parameter-driven executive/interview study guide template (45s hook, trade-offs, 12 Q&As).
- `CLAUDE.md` - Model-agnostic entrypoint pointer for Claude, Qwen, DeepSeek, and Cline agents.
- `.cursorrules` - Model-agnostic governance ruleset for Cursor IDE agents.
- `PROJECT_MAP.md` - Compact repository symbol and component index for targeted agent reads.
- `modular_prompt.md` - 6-section operator prompt registry (Refiner, Autopilot, `AUDIT ONLY`, `CR-GUARD`, Runtime, Red-Team).
- [Build Prompt Chain (BUILD_PROMPT.md)](BUILD_PROMPT.md) - Replayable Phase -1 through Phase 12 build prompt chain.
- `QUICKSTART_INSTRUCTIONS.md` - 1-command onboarding runbook & Daily Operator Trigger Matrix.
- `INTERVIEW.md` - Live screen-share interview playbook (90s hook, plain-English table, 3 role pivots, 8 Q&As).
- `bootstrap.ps1` & `bootstrap.sh` - Cross-platform 1-command `.venv`, pre-commit, `init_project.py` (`--retrofit`), and VS Code wrappers.
- `.pre-commit-config.yaml` - Local pre-commit hooks (`ruff`, `mypy`, secret-hygiene, UTF-8 checks).
- `evals/golden_cases.json` - 5-case domain-adaptable deterministic evaluation dataset (`EVAL-001`–`EVAL-005`).
- `Forensics.md` - On-demand read-only audit report generated only during `AUDIT ONLY` runs.
- `init_project.py` - Zero-dependency bootstrapper (`--retrofit`, `--brief-file`, `--domain-brief`, `--scaffold-dirs`, `--git-init`).

## Scaffold Target Layout (`src/ai_security_incident_responder/`)
- `config.py` - Pydantic settings, model identifiers, memory/token thresholds, secrets.
- `models/` - Pydantic v2 data contracts, ActionType Enum, telemetry, signed plans (`PlanIdempotencyStore`, `require_signing_secret`).
- `guardrails/` - Safety scoring (`GREEN`/`YELLOW`/`RED`/`QUARANTINE`), deterministic templates, PII/key redaction.
- `heuristics/` - Offline deterministic security rules (`ip`, `key_rotation`, `account`, `host_isolation`) & `config/protected_assets.json`.
- `reasoner/` - Gemini client (`thinkingBudget`, `responseSchema`, backoff/RAM/cost breakers), OpenRouter fallback (`<think>` stripping), `ReasonerCascade`, `<untrusted_telemetry_data>` compiler, and `skills_loader.py`.
- `ledger/` - SQLite WAL (`data/security_ledger.db`) with per-op `FileLock`, `JsonlAuditExporter` (`audit_logs/`), `AuditMetricsSnapshot`, and `MemoryService` (`tenant_id`).
- `mcp/` - Dual-transport MCP (`protocol.py`, `server_stdio.py`, `server_sse.py`) + in-process A2A sub-router (`/.well-known/agent.json`, `/v1/a2a/tasks`).
- `observability.py` - OpenTelemetry spans, metrics, and structured logging.
- `cli.py` - Click console entrypoint commands (`ai-security-incident-responder`).

## Runtime Prompt Modules (`prompts/modules/`)
- `system_core.md`, `fallback_parser.md`, `key_rotation.md`, `ip_containment.md`, `account_lockout.md`, `host_isolation.md`, `guardrails_iam.md`, `mcp_runbooks.md` (synchronized with `modular_prompt.md`).

## Portable Agent Skills (`skills/`)
- `skills/ip-containment/SKILL.md`, `skills/key-rotation/SKILL.md`, `skills/account-lockout/SKILL.md`, `skills/host-isolation/SKILL.md` - Portable capability manifests & typed contracts (path-traversal & symlink guarded).

## Test Suite Layout (`tests/`)
- `test_schemas.py` - Contract validation, ActionType enum allowlist tests.
- `test_phase2_contracts.py` - Baseline module imports, guardrails, heuristics, reasoner, ledger, MCP, and CLI contract tests.
- `test_heuristics.py` - Heuristic rule coverage, catalog fallback verification.
- `test_reasoner.py` - LLM reasoning, responseSchema sanitization, cascade tests.
- `test_mcp.py` - stdio and SSE transport protocols, 10MB limits, auth verification.
- `test_ledger.py` - SQLite WAL concurrency, MVCC read-bypass, JSONL rotation/pruning, OpenTelemetry shutdown, and `MemoryService` tests.
- `test_phase7_coverage.py` - CLI `serve-stdio`/`serve-sse`, SSE auth/content-length/A2A validation, stdio framing, and JSONL edge-case tests.
- `test_phase8_deploy.py` - Phase 8 CIS Docker, multi-cloud manifest, and serverless blueprint invariant tests.
- `test_phase9_hardening.py` - Phase 9 security hardening regression suite (dual auth, 10MB HTTP 413/stdio, `asyncio.to_thread()`, HMAC anti-replay, NFKC/CIDR quarantine, zero-wildcard IAM, OpenAPI 3.0 sanitization, `<think>`/anti-injection, `SensitiveQueryParamFilter`, WAL+`FileLock`).
- `test_phase12_audit.py` - Phase 12 adversarial red-team & cross-document invariant regression tests (`ADV-001`–`ADV-003`).

## CI/CD & Container Packaging
- `.github/workflows/ci.yml` - Python 3.13/3.14 matrix, `ruff`, `mypy`, `pytest --cov >= 90%`, `pip-audit`, `uv.lock`, PEP 639 license & secret scans.
- `Dockerfile` & `docker-compose.yml` - Multi-stage non-root (`10001:10001`) `python:3.13-slim` MCP SSE container with CIS hardening and health probes.
- `docker-compose.prod.yml` & `Dockerfile.serverless` - Production (`2048m` cap, `/v1/health`) and serverless pay-per-request CIS-hardened container definitions.
- `deploy/` - Turnkey `ai-security-incident-responder-deploy.sh`, `aws-ecs-task-definition.json`, `azure-container-app.yaml`, `gcp-cloud-run.yaml`, and `serverless/serverless-container.yaml`.
- `docs/Cloud_Deployment_Guide.md` & `Blueprint_Production_Readiness_Report.md` - Multi-cloud production deployment guide, IAM/OIDC/WAL durability manual, and 8-pillar 100/100 SRE readiness sign-off.
- `docs/MONITORING_AND_OBSERVABILITY.md` - Post-deployment monitoring manual, Four Golden Signals, container/WAL/JSONL thresholds, AI governance & HMAC integrity alerts, and CloudWatch/OTLP/Slack/PagerDuty routing.

# Business Brief — AI Security Incident Responder (`ai-security-incident-responder`)

## 1. Business Problem
- **Problem Statement:** Enterprise Security Operations Centers (SOCs) are overwhelmed by noisy security alerts (leaked API keys, suspicious logins, malicious IP traffic, and unauthorized privilege escalations). Letting an AI agent execute remediation commands directly risks catastrophic outages (e.g., locking out production service accounts or blocking critical internal IPs), while manual triage takes hours.
- **Target Personas:**
  - **SOC Analysts & Incident Responders:** Receive enriched, risk-scored incident plans with automated containment for low-risk alerts and one-click Human-in-the-Loop (HITL) approval for high-impact production actions.
  - **Security Compliance & Audit Reviewers:** Inspect tamper-evident, HMAC-SHA256 sealed audit trails (`<=300s` TTL) proving every containment action followed least-privilege policy.
  - **Platform & AI Architects:** Monitor multi-agent delegation (A2A), tool execution (MCP), offline heuristic fallbacks, and parallel trajectory benchmark scorecards.
- **Success Metrics (KPIs):**
  - **Triage Latency:** `< 3.5s` p99 for AI-assisted triage; `< 500ms` p99 for deterministic heuristic fallback.
  - **Zero Hallucinated Commands:** `100%` of firewall rules, IAM key revocations, and account lockouts synthesized deterministically in Python—never by an LLM.
  - **Trajectory & Evaluation Accuracy:** `>= 95%` pass rate across `EVAL-001`–`EVAL-008` parallel benchmark grids (`ScriptedAnswerLLM` + live model comparison).

## 2. Core Workflows & `v1.6.2` Architecture Showcase
1. **Perimeter Defense & Input Hygiene:** Ingest security alerts via CLI, MCP (`stdio` / authenticated `/v1/sse`), or A2A (`/v1/a2a/tasks`) with `10MB` streaming body caps, Unicode NFKC normalization, `<untrusted_telemetry_data>` XML prompt-injection isolation, and `idempotency_key` deduplication.
2. **Cross-Session Long-Term Memory (`MemoryService`):** Query tenant-isolated memory (`WHERE tenant_id = ?`, `top_k <= 5`, `< 1,500` tokens, `90-day` TTL) to check approved maintenance windows, critical production asset tags, and verified past false-positive patterns—wrapping all recalled memory in `<untrusted_telemetry_data>` delimiters.
3. **Portable Agent Skills (`skills/`):** Load domain-specific `SKILL.md` capability manifests (`skills/leaked_api_key_rotation/`, `skills/malicious_ip_containment/`, `skills/compromised_account_lockout/`) validated via frozen Pydantic `SkillManifest` contracts and symlink/path-traversal guards.
4. **Peer-Agent Delegation via A2A (`/.well-known/agent.json` & `/v1/a2a/tasks`):**
   - **MCP (`security://...`)** connects agents to tools and read-only threat-intel/asset catalogs.
   - **A2A** delegates specialized verification from the **Triage Agent** to a **Compliance & Blast-Radius Policy Agent** (enforcing outbound SSRF IP/HTTPS blocking, `delegation_depth <= 3`, and `visited_agents` cycle detection).
5. **3-Tier Resilient Reasoning & Guardrail Overwrite:** Primary Gemini (`responseSchema` + `thinkingBudget=2048`) → Secondary OpenRouter (`<think>` stripping) → Tertiary 100% Offline Deterministic Security Heuristics, followed by `GuardrailEngine` deterministic payload synthesis and canonical JSON HMAC-SHA256 signing.
6. **Parallel Golden Trajectory Evals (`evals/golden_cases.json`):** Run offline `ScriptedAnswerLLM` trajectory assertions (verifying the agent inspects asset criticality and memory *before* proposing containment) and export DataFrame/Markdown/JSON comparison scorecards across Primary, Secondary, and Tertiary engines.

## 3. Domain Action Enums (`ActionType`)
Canonical `Literal[...]` allowlist enforced by `GuardrailEngine`:
- `LOG_BENIGN_ALERT` — Risk `1` (`GREEN` Tier 1: Auto-approved, read-only closure with audit receipt)
- `BLOCK_EXTERNAL_IP` — Risk `2` (`YELLOW` Tier 2: Automated firewall rule synthesis if IP is external and not allowlisted)
- `ROTATE_COMPROMISED_KEY` — Risk `3` (`RED` Tier 3: High-impact credential rotation requiring validated rollback + HITL sign-off on production keys)
- `LOCK_USER_ACCOUNT` — Risk `3` (`RED` Tier 3: Identity suspension requiring HITL sign-off for privileged/service accounts)
- `ISOLATE_PRODUCTION_HOST` — Risk `4` (`RED` Tier 3: Network quarantine of host requiring mandatory snapshot rollback + HITL sign-off)
- `ESCALATE_INCIDENT_REVIEW` — Risk `2` (`YELLOW` Tier 2: Escalate ambiguous or multi-vector alerts to Tier-2 SOC analyst)

## 4. Domain Rules & Deterministic Safety Floors
- **Protected Infrastructure & Account Floor:** Never allow `BLOCK_EXTERNAL_IP` on RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), or allowlisted corporate gateways—immediately fail-closed quarantine (`quarantined=True`, `quarantine_reason="PROTECTED_INTERNAL_ASSET"`).
- **Production Service Account Protection:** Any `LOCK_USER_ACCOUNT` or `ROTATE_COMPROMISED_KEY` targeting a `prod-svc-*` or `admin-*` principal normalized via NFKC must require HITL approval (`requires_hitl=True`) and a validated rollback token (`MISSING_MANDATORY_ROLLBACK` quarantine if absent).
- **Mandatory Trajectory Ordering Rule:** In golden trajectory evaluations, the agent MUST invoke `lookup_asset_context` and `recall_tenant_memory` before emitting any containment action (`BLOCK_EXTERNAL_IP`, `ROTATE_COMPROMISED_KEY`, `LOCK_USER_ACCOUNT`, `ISOLATE_PRODUCTION_HOST`).
- **Deterministic Execution Templates:** Python synthesizes exact JSON/CLI firewall blocks, IAM key-disable statements, and rollback commands—zero LLM command synthesis.

## 5. Target Cloud & Database
- **Deployment Target:** Standard Enterprise Cloud (`2048MB` RAM ceiling, `1750MB` watchdog, `8192` max output tokens, CIS non-root `python:3.13-slim` container + AWS ECS / Azure Container Apps / GCP Cloud Run manifests)
- **Relational & Memory Store:** SQLite WAL (`data/security_ledger.db`) with per-operation `FileLock` writes, lock-free MVCC reads, and tenant-partitioned `MemoryService` tables
- **MCP URI Prefix:** `security://`

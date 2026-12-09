# AI Security Incident Responder (`ai-security-incident-responder`)

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=github-actions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/Python-3.13%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Coverage >=90%](https://img.shields.io/badge/Coverage-%E2%89%A590%25-2EA44F)](pyproject.toml)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary-lightgrey.svg)](pyproject.toml)
[![Release](https://img.shields.io/badge/Release-v1.0.0-blue)](Enterprise_Blueprint.md)

> **AI Security Incident Responder eliminates unverified AI execution risks by pairing constrained LLM reasoning with deterministic guardrails, cryptographic HMAC-SHA256 plan sealing, and offline heuristic fallbacks inside a 2048MB container.**

---

## 0. Plain-English Overview & Real-World Use Cases

### What This System Does
`AI Security Incident Responder` is an enterprise AI decision-and-execution service that evaluates incoming operational requests and recommends safe, policy-compliant actions. Instead of letting an AI model run commands directly, every proposal passes through deterministic safety checks, is sealed with a tamper-evident cryptographic signature, and falls back to offline rules if external AI services are unavailable.

### Who It Is Built For & Real-World Use Cases
- **Operations & Domain Operators:** Submit requests via CLI, HTTP, or MCP and receive clear, risk-scored action plans with built-in rollback steps and human approval gates for high-impact changes.
- **Platform & Reliability Engineers:** Run `AI Security Incident Responder` inside a strict `2048MB` memory footprint with automatic 3-tier AI fallback, non-blocking concurrent reads, and OpenTelemetry tracing.
- **Security & Compliance Reviewers:** Inspect a tamper-evident, append-only audit ledger where every approved or quarantined decision is cryptographically signed (`<=300s` expiry) and traced end-to-end.

### Concrete Input → Signed Output Example

**Sample Request (`POST /v1/messages` or MCP `triage_security_incident`):**
```json
{
  "idempotency_key": "inc-2026-0042",
  "tenant_id": "soc-prod-us-east",
  "actor": "siem-collector@example.com",
  "alert_type": "malicious_external_ip",
  "telemetry": {
    "source_ip": "198.51.100.42",
    "target_asset": "edge-waf-01",
    "failed_auth_count": 184,
    "environment": "production"
  }
}
```

**Deterministic, HMAC-Sealed Response (Tier-2 `YELLOW` Dry-Run Default):**
```json
{
  "plan_id": "plan-9f8e7d6c",
  "action_type": "BLOCK_EXTERNAL_IP",
  "risk_score": 2,
  "governance_tier": "YELLOW",
  "auto_dispatch": false,
  "requires_hitl": false,
  "quarantined": false,
  "expires_at": "2026-12-08T02:00:00Z",
  "plan_signature": "7b9c2e4a8f10d3b5c6e1a2f4d8b0c9e7a1f3d5b7c9e2a4f6d8b0c1e3a5f7d9b1"
}
```

---

## 1. System Architecture & Message Flow

<!-- STRICT MERMAID DIAGRAM PRESERVATION RULE: When generating README.md from README_TEMPLATE.md, you MUST preserve all 5 Mermaid diagrams (1a End-to-End Data & MCP Flow, 1c Main Workflow Orchestration Walkthrough, 1d Lifecycle State Machine, 1e End-to-End Sequence Diagram, and 1f Color-Coded N-Tier HITL Governance) plus the 1b Pipeline Task Summary Table. Collapsing 1b–1e into bullet points or prose summaries is strictly forbidden. -->

### 1a. Numbered End-to-End Data & MCP Flow (0–8)

```mermaid
flowchart LR
    C["0. Client / MCP Host<br/>(CLI / stdio / SSE)"] -->|"1. Authenticated Request<br/>(<=10MB, HMAC / API Key)"| GW["2. FastAPI / MCP Gateway<br/>(Timing-Safe Auth & Body Cap)"]
    GW -->|"3. Sanitized Input<br/>(&lt;untrusted_telemetry_data&gt;)"| R["4. Primary LLM Reasoner<br/>(Gemini + responseSchema)"]
    R -.->|"4a. Cascade on Error/OOM"| FB["4b. Secondary / Tertiary<br/>(OpenRouter -> Heuristics)"]
    R -->|"5. Proposed Action Plan"| GE["6. GuardrailEngine<br/>(ActionType Enum & Overwrite)"]
    FB -->|"5. Fallback Plan"| GE
    GE -->|"7. Signed Plan (HMAC-SHA256)<br/>+ Quarantine Check"| DB["8. SQLite WAL Ledger<br/>(data/security_ledger.db)"]
```

### 1b. Pipeline Task Summary Table (T001–T008)

| Task ID | Pipeline Stage | Primary Component | Security / Reliability Invariant |
| :--- | :--- | :--- | :--- |
| **T001** | Request Ingress & Auth | `src/ai_security_incident_responder/mcp/` | Timing-safe `hmac.compare_digest()` + `SensitiveQueryParamFilter` |
| **T002** | Streaming Body Guard | `src/ai_security_incident_responder/mcp/` | Dual-layer 10MB (`10,485,760` bytes) cap before heap buffering |
| **T003** | Input Normalization | `src/ai_security_incident_responder/models/` | Unicode NFKC normalization + `<untrusted_telemetry_data>` tags |
| **T004** | Primary Reasoning | `src/ai_security_incident_responder/reasoner/` | OpenAPI 3.0 sanitized `responseSchema`, capped at `8192` tokens |
| **T005** | Resilience Cascade | `src/ai_security_incident_responder/reasoner/` | Total exception cascade + `1750MB` RAM ceiling watchdog |
| **T006** | Deterministic Guardrails | `src/ai_security_incident_responder/guardrails/` | Canonical `ActionType` Enum allowlist + deterministic template overwrite |
| **T007** | Cryptographic Sealing | `src/ai_security_incident_responder/guardrails/` | Canonical JSON HMAC-SHA256 signature + `<=300s` anti-replay TTL |
| **T008** | Audit Persistence | `src/ai_security_incident_responder/ledger/` | SQLite WAL MVCC read-bypass + per-op `FileLock` on writes + JSONL rotation |

### 1c. T001 Main Workflow Orchestration Walkthrough (Security Incident Triage & Containment)

```mermaid
flowchart TD
    S0["0. Receive Payload via CLI / stdio / SSE"] --> S1{"1. Body <= 10MB &<br/>API Key Valid?"}
    S1 -->|"No"| R1["1a. Reject Fail-Closed (HTTP 401 / 413)"]
    S1 -->|"Yes"| S2["2. Normalize NFKC & Check Idempotency Key"]
    S2 --> S3["3. Invoke Primary Reasoner (or Cascade to Tertiary)"]
    S3 --> S4{"4. Action in Allowlist &<br/>Risk &lt; 3 or Mitigated?"}
    S4 -->|"No"| Q1["4a. Quarantine Plan (quarantined=True)"]
    S4 -->|"Yes"| S5["5. Deterministically Overwrite Execution Payload"]
    Q1 --> S6["6. Seal with HMAC-SHA256 & Persist to SQLite WAL"]
    S5 --> S6
    S6 --> S7["7. Emit OpenTelemetry Span & Return Signed Response"]
```

**Screen-Share Guide (4-Step Walkthrough):**
- **Step 0–1 (Perimeter Defense):** Point to the 10MB streaming byte counter and `hmac.compare_digest()` auth gate that block DoS and timing attacks before any JSON parsing occurs.
- **Step 2–3 (Resilient Reasoning):** Highlight `<untrusted_telemetry_data>` prompt isolation, OpenAPI 3.0 `responseSchema` sanitization, and the 3-tier Gemini → OpenRouter → Deterministic Heuristics cascade.
- **Step 4–5 (Zero-Hallucination Guardrails):** Emphasize that LLM-generated commands are never executed directly; `GuardrailEngine` enforces the `ActionType` Enum and deterministically overwrites execution payloads.
- **Step 6–7 (Tamper-Evident Ledger):** Show the canonical JSON HMAC-SHA256 signature (`<=300s` TTL) written under per-operation `FileLock` while reads bypass locks via SQLite WAL MVCC.

### 1d. Security Incident Plan Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Received: 0. Request Accepted
    Received --> Validated: 1. Auth & 10MB Cap Passed
    Received --> Rejected: 1a. HTTP 401 / 413 Fail-Closed
    Validated --> Reasoned: 2. Primary / Fallback Plan Generated
    Reasoned --> Quarantined: 3a. Invalid Enum or Unmitigated Risk >= 3
    Reasoned --> Sealed: 3b. Deterministic Overwrite + HMAC-SHA256
    Quarantined --> Persisted: 4. Recorded in SQLite WAL Ledger
    Sealed --> Persisted: 4. Recorded in SQLite WAL Ledger
    Persisted --> [*]: 5. OTel Span Flushed & Response Sent
```

### 1e. End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Client as 0. Client / MCP Host
    participant Gateway as 1. FastAPI / MCP Gateway
    participant Reasoner as 2. Multi-Tier Reasoner
    participant Guardrail as 3. GuardrailEngine
    participant Ledger as 4. SQLite WAL Ledger

    Client->>Gateway: 0. Submit request (<=10MB, API Key)
    Gateway->>Gateway: 1. Verify HMAC/API Key & NFKC normalize
    Gateway->>Reasoner: 2. Evaluate wrapped telemetry
    Reasoner-->>Gateway: 3. Return structured proposal (or cascade to Tertiary)
    Gateway->>Guardrail: 4. Validate ActionType Enum & risk score
    Guardrail->>Guardrail: 5. Overwrite payload & sign canonical JSON (HMAC-SHA256)
    Guardrail->>Ledger: 6. Acquire per-op FileLock & append signed plan
    Ledger-->>Client: 7. Return sealed plan + audit receipt
```

### 1f. Architecture & Agent Execution Graph Walkthrough (Color-Coded N-Tier HITL Governance)

<!-- Adaptive N-Tier Governance Instruction: Before finalizing README.md, the AI agent MUST inspect src/ai_security_incident_responder/ (specifically models/, guardrails/risk_scorer.py, guardrails/quarantine.py, and any multi-agent graph or MCP orchestrator) to dynamically determine the exact number of governance/execution tiers (N = 3, 4, or 5 tiers) required by the domain. Never blindly hardcode a fixed tier count if the domain defines 4 or 5 distinct risk/approval paths. Update the Mermaid flowchart nodes, classDef legend, and Tier-by-Tier Governance Matrix Table below so N and every ActionType/risk threshold match the real shipped code. -->

```mermaid
flowchart TD
    N0["0. Ingress & Perimeter Gate<br/>(Auth, 10MB Cap, NFKC, Idempotency)"] --> N1["1. Multi-Tier Reasoner & A2A Policy Check<br/>(Gemini -> OpenRouter -> Heuristics)"]
    N1 --> N2{"2. GuardrailEngine Risk &<br/>ActionType Enum Classifier"}
    N2 -->|"GREEN Tier 1: Risk 1 (LOG_BENIGN_ALERT)"| T1["3. GREEN Tier 1: Auto-Approved Closure<br/>(Read-Only Audit Receipt + HMAC Seal)"]
    N2 -->|"YELLOW Tier 2: Risk 2 (BLOCK_EXTERNAL_IP / ESCALATE_INCIDENT_REVIEW)"| T2["4. YELLOW Tier 2: Dry-Run Plan Default<br/>(External CIDR Check + Rollback, auto_dispatch=False)"]
    N2 -->|"RED Tier 3: Risk 3-5 (ROTATE_COMPROMISED_KEY / LOCK_USER_ACCOUNT / ISOLATE_PRODUCTION_HOST)"| T3["5. RED Tier 3: Mandatory HITL Sign-Off<br/>(prod-svc-*/admin-* Gate + Snapshot Rollback)"]
    N2 -->|"QUARANTINE: Invalid Enum / Protected Asset / Missing Rollback"| T4["6. Fail-Closed Quarantine<br/>(quarantined=True, Zero Execution)"]
    T1 --> N7["7. SQLite WAL Ledger & OTel Audit Trail<br/>(PII/Key Redacted + FileLock Write)"]
    T2 --> N7
    T3 --> N7
    T4 --> N7

    classDef ingress fill:#263238,stroke:#90a4ae,stroke-width:2px,color:#ffffff;
    classDef tier1Green fill:#1b5e20,stroke:#4caf50,stroke-width:2px,color:#ffffff;
    classDef tier2Yellow fill:#b26a00,stroke:#fbc02d,stroke-width:2px,color:#ffffff;
    classDef tier3Red fill:#c62828,stroke:#ef5350,stroke-width:2px,color:#ffffff;
    classDef quarantine fill:#4a0007,stroke:#d32f2f,stroke-width:2px,color:#ffffff;

    class N0,N1,N2,N7 ingress;
    class T1 tier1Green;
    class T2 tier2Yellow;
    class T3 tier3Red;
    class T4 quarantine;
```

| Governance Tier | Color Legend | Trigger Condition (`src/ai_security_incident_responder/`) | Automated vs. Human Gate | Audit Trail & Persistence |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 1: `GREEN`** | Green (`#1b5e20`) | `LOG_BENIGN_ALERT` (Safety Risk Score `1`, read-only closure) | **100% Automated** — Deterministic audit receipt & canonical HMAC-SHA256 seal | Redacted receipt + OTel span written to SQLite WAL ledger |
| **Tier 2: `YELLOW`** | Yellow (`#b26a00`) | `BLOCK_EXTERNAL_IP` or `ESCALATE_INCIDENT_REVIEW` (Risk Score `2`, non-allowlisted external IP) | **Dry-Run Default (`auto_dispatch=False`)** — Signed plan + deterministic rollback; live dispatch requires `REQUIRE_HITL_FOR_YELLOW=false` + dispatch flag | Signed plan (`<=300s` TTL) + rollback script persisted |
| **Tier 3: `RED`** | Red (`#c62828`) | `ROTATE_COMPROMISED_KEY`, `LOCK_USER_ACCOUNT`, or `ISOLATE_PRODUCTION_HOST` (Risk Score `3–5`, or `prod-svc-*`/`admin-*`) | **Human-in-the-Loop (HITL)** — `requires_hitl=True` + validated rollback token required before execution | Pending/approved HITL state + operator identity logged |
| **Fail-Closed `QUARANTINE`** | Dark Red (`#4a0007`) | `INVALID_ACTION_ENUM_TYPE`, `PROTECTED_INTERNAL_ASSET` (RFC 1918/loopback/allowlist), `MISSING_MANDATORY_ROLLBACK`, or `CatalogNotFoundError` | **Hard Rejection** — `quarantined=True`, zero command execution, fail-closed response | Quarantine reason code + redacted proposal sealed in ledger |

> **Semantic Color-Harmony Guardrail (Traffic-Light Override Rule):**
> Preserve the default 4-tier palette above (`#1b5e20` Green, `#0d47a1` Blue, `#e65100` Amber, `#b71c1c` Red) for numeric/policy tiers. However, whenever a domain's governance tiers explicitly use Traffic-Light color names (`GREEN` / `YELLOW` / `RED` + `QUARANTINE`), the Mermaid `classDef` fills **MUST** match the named color 1:1—never rendering a `YELLOW` label in Blue or a `RED` label in Orange:
> - `classDef tier1Green fill:#1b5e20,stroke:#4caf50,color:#ffffff;`
> - `classDef tier2Yellow fill:#b26a00,stroke:#fbc02d,color:#ffffff;`
> - `classDef tier3Red fill:#c62828,stroke:#ef5350,color:#ffffff;`
> - `classDef quarantine fill:#4a0007,stroke:#d32f2f,color:#ffffff;`

---

## 2. Key Architectural Highlights

<!-- Mandatory Inventory Rule: Explicitly highlight the concrete AI frameworks, orchestration libraries, vector stores, databases, and observability tools actually installed in pyproject.toml and imported in src/. Never list any tool not used in the repository. -->

- **Zero-Hallucination Execution:** LLMs propose structured intent; `GuardrailEngine` validates against the strict `ActionType` Enum and deterministically overwrites all executable payloads.
- **3-Tier Evaluation Uptime:** Seamless fallback from Primary Gemini (`thinkingBudget=2048`, max `8192` output tokens) → Secondary OpenRouter → Tertiary offline Deterministic Heuristics.
- **Cryptographic Tamper-Evidence:** Canonical JSON serialization (`sort_keys=True, separators=(',', ':')`) sealed with `PLAN_SIGNING_SECRET` HMAC-SHA256 and `<=300s` anti-replay TTL.
- **MVCC Concurrency & 2048MB Footprint:** SQLite WAL mode with `FileLock` on writes only, thread-offloaded async I/O, and streaming 10MB request caps.

### 2a. AI Failure Modes & Guardrail Defense Matrix

| Failure Mode / Attack Vector | Deterministic Guardrail Defense | Verified Enforcement Location |
| :--- | :--- | :--- |
| **Hallucinated Action / Command** | Strict `ActionType` Enum allowlist validation, fail-closed quarantine on unknown actions, and deterministic payload template overwriting | `src/ai_security_incident_responder/guardrails/` |
| **Prompt Injection & Homoglyph Bypass** | Unicode NFKC normalization, control-character stripping, and `<untrusted_telemetry_data>` XML delimiter isolation | `src/ai_security_incident_responder/models/` & `src/ai_security_incident_responder/reasoner/` |
| **Frontier LLM Outage / Rate Limit / OOM** | Total exception cascade (Gemini → OpenRouter → Deterministic Heuristics), `8192` output cap, and `1750MB` RAM ceiling watchdog | `src/ai_security_incident_responder/reasoner/` & `src/ai_security_incident_responder/heuristics/` |
| **Payload Replay or Tampering** | Canonical JSON HMAC-SHA256 sealing, constant-time `hmac.compare_digest()` verification, `<=300s` TTL, and monotonic `plan_id` idempotency check | `src/ai_security_incident_responder/guardrails/` & `src/ai_security_incident_responder/mcp/` |
| **Concurrent SQLite Write Contention** | SQLite WAL MVCC lock-free reads combined with per-operation `filelock.FileLock` on writes offloaded via `asyncio.to_thread()` | `src/ai_security_incident_responder/ledger/` |
| **Multi-Step Trajectory Drift & Cross-Session Context Bloat** | Deterministic `ScriptedAnswerLLM` trajectory assertions, parallel eval grids, and bounded, PII-scrubbed `MemoryService` recall | `src/ai_security_incident_responder/reasoner/` & `evals/` |

---

## 3. Tech Stack & Rationale

<!-- Mandatory Inventory Rule: List every concrete AI framework, orchestration library, vector store, database, and observability tool actually installed in pyproject.toml and imported in src/ (e.g., LangGraph, LangChain, LangSmith, CrewAI, AutoGen, Google ADK, MCP SDK, PostgreSQL + pgvector, Pinecone, Chroma, FAISS, OpenTelemetry), explaining why each was chosen over alternatives. Strictly forbid listing unused tools. -->

### 3a. Runtime AI, Data & Infrastructure Stack

| Layer | Technology (Verified in `pyproject.toml` & `src/`) | Architectural Rationale (Why Chosen Over Alternatives) |
| :--- | :--- | :--- |
| **Runtime** | Python 3.13+ (`python:3.13-slim`) | Modern typing, `asyncio` performance, minimal non-root container footprint |
| **Validation** | Pydantic v2 (`extra="forbid", frozen=True`) | Immutable data contracts and strict JSON Schema generation |
| **AI Orchestration** | Direct Typed SDK (`httpx`) + 3-Tier `ReasonerCascade` + In-Process A2A | Typed async Gemini -> OpenRouter -> offline heuristics cascade with cost and RAM circuit breakers |
| **API & MCP** | FastAPI + Uvicorn + Starlette SSE + `stdio` | Dual-transport MCP (`security://`) + in-process A2A sub-router with 10MB body guard |
| **Persistence / Vector** | SQLite WAL + `filelock` + JSONL | Zero-infrastructure ACID audit ledger with non-blocking MVCC reads |
| **Observability** | OpenTelemetry API/SDK + JSON logs | Vendor-neutral tracing, metrics, and secret-scrubbed access logs |
| **Quality Gates** | `ruff`, `mypy`, `pytest-cov`, `pytest-timeout` | Enforces $\ge 90\%$ coverage, strict typing, and deadlock prevention |

### 3b. Production Engineering, Governance & Quality Toolchain

| Toolchain Component | Role in Production Pipeline | Engineering Justification |
| :--- | :--- | :--- |
| **Gemini 3.8 Flash + OpenRouter Cascade** | Primary constrained reasoner + secondary/tertiary fallback | Prevents single-provider outages, rate limits, and OOMs with deterministic offline heuristics |
| **Pydantic v2 + OpenAPI 3.0 Sanitizer** | Schema enforcement & `responseSchema` normalization | Strips unsupported JSON Schema keywords before Gemini decoding while keeping frozen contracts |
| **SQLite WAL + Per-Op FileLock** | Concurrent audit persistence (`data/security_ledger.db`) | Eliminates Windows/Linux FD lock conflicts on writes while allowing lock-free MVCC reads |
| **OpenTelemetry API/SDK** | Distributed spans, golden metrics, and structured JSON logs | Provides vendor-neutral observability with deterministic `.shutdown()` teardown in tests |
| **`ruff` + `mypy` + `pytest-cov` ($\ge 90\%$) + `pytest-timeout`** | Static analysis, strict typing, coverage & hang protection | Catches type regressions, formatting drift, and hung async/SQLite threads in CI/CD |
| **Cross-Model Red-Team & Golden Evals** | Adversarial prompt/bypass testing & `evals/golden_cases.json` | Verifies guardrail determinism, zero regressions, and fail-closed quarantine behavior |

---

## 4. Project Structure & Specifications Hub

### 4a. Annotated Repository Structure

```text
.
├── src/ai_security_incident_responder/
│   ├── config.py                  # Fail-closed settings, secrets & resource limits
│   ├── models/                    # Frozen Pydantic v2 contracts & NFKC normalization
│   ├── guardrails/                # ActionType Enum allowlist, payload overwrite, HMAC & quarantine
│   ├── heuristics/                # Deterministic offline SRE/domain fallback engine
│   ├── reasoner/                  # Primary Gemini + OpenRouter cascade & RAM watchdog
│   ├── ledger/                    # SQLite WAL + per-op FileLock writes & JSONL rotation
│   ├── mcp/                       # FastAPI/SSE + stdio JSON-RPC 2.0 gateway & 10MB cap
│   ├── observability.py           # OpenTelemetry spans/metrics & secret-scrubbed JSON logs
│   └── cli.py                     # Click CLI entrypoint (ai-security-incident-responder)
├── tests/                         # Unit, integration, concurrency & security test suites
├── evals/
│   └── golden_cases.json          # Deterministic golden evaluation & regression cases
├── prompts/
│   └── modules/                   # Versioned, path-traversal-guarded prompt modules
├── skills/                        # Portable capability manifests (SKILL.md)
├── docs/                          # URD, PRD, TRD, Architecture, Deployment & Testing guides
├── deploy/                        # Containerfile / Dockerfile & cloud deployment manifests
├── GEMINI.md                      # Master engineering & security handbook
├── Enterprise_Blueprint.md        # Phase-by-phase production build blueprint
├── CHEATSHEET.md                  # Executive study guide & architect Q&A
├── PROJECT_MAP.md                 # Compact module-to-symbol repository index
├── modular_prompt.md              # Centralized prompt registry
├── Blueprint_Production_Readiness_Report.md # 8-pillar SRE readiness sign-off
├── AUDIT_REMEDIATION_LOG.md       # Phase completion, FinOps & security remediation trail
└── Blueprint_Debug_Log.md         # Historical incident resolutions & edge-case traps
```

### 4b. Core Specifications & Governance Hub

#### Core Specifications (`docs/`)
- [Business Brief Questions & Stakeholder Sign-Off](docs/Business_Brief_Questions.md) — Executive plain-English scope & `CR-000` approval sheet.
- [User Requirements Document (`docs/URD.md`)](docs/URD.md) — Personas, domain workflows, and use cases.
- [Product Requirements Document (`docs/PRD.md`)](docs/PRD.md) — Functional capabilities, NFRs, and KPIs.
- [Technical Requirements Document (`docs/TRD.md`)](docs/TRD.md) — Data contracts, HMAC formulas, MCP schemas, and limits.
- [System Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md) — Numbered C4 diagrams, sequence flows, and subsystem boundaries.
- [Deployment Guide (`docs/Cloud_Deployment_Guide.md`)](docs/Cloud_Deployment_Guide.md) — Turnkey deployment runbook for Standard Enterprise Cloud (AWS / Azure / Kubernetes).
- [Monitoring & Observability (`docs/MONITORING_AND_OBSERVABILITY.md`)](docs/MONITORING_AND_OBSERVABILITY.md) — Four Golden Signals, telemetry, and alerting.

#### Governance, Study Guides, Evals & Audit Logs
- [Master Engineering Handbook (`GEMINI.md`)](GEMINI.md) — Non-negotiable security invariants and engineering standards.
- [Master Production Blueprint (`Enterprise_Blueprint.md`)](Enterprise_Blueprint.md) — Phase-by-phase build checklist and Definition of Done.
- [Production Readiness Report (`Blueprint_Production_Readiness_Report.md`)](Blueprint_Production_Readiness_Report.md) — 8-pillar 100/100 SRE readiness sign-off and final FinOps summary.
- [Executive Study Cheatsheet (`CHEATSHEET.md`)](CHEATSHEET.md) — 45-second screen-share hook, quick-recall table, trade-offs, and 14 Principal AI Architect Q&As.
- [Compact Repository Index (`PROJECT_MAP.md`)](PROJECT_MAP.md) — Module-to-symbol map for targeted context reads.
- [Prompt Registry (`modular_prompt.md`)](modular_prompt.md) — Centralized versioned prompt catalog.
- [Build Prompt Chain (BUILD_PROMPT.md)](BUILD_PROMPT.md) — Replayable Phase -1 through Phase 12 build prompt chain.
- [Golden Evaluation Dataset (`evals/golden_cases.json`)](evals/golden_cases.json) — Deterministic regression and guardrail verification cases.
- [Debug & Loophole Registry (`Blueprint_Debug_Log.md`)](Blueprint_Debug_Log.md) — Historical incident resolutions and edge-case traps.
- [Audit Remediation Log (`AUDIT_REMEDIATION_LOG.md`)](AUDIT_REMEDIATION_LOG.md) — Phase completion, FinOps ledger, and security remediation trail.

---

## 5. Quickstart & Multi-Cloud Installation

### Where to Configure API Keys (`.env`)

Copy [`.env.example`](.env.example) to a local `.env` file (ignored by Git via [`.gitignore`](.gitignore)) before running the CLI or MCP server:

- **Windows (PowerShell):** `Copy-Item .env.example .env`
- **macOS / Linux (Bash):** `cp .env.example .env`

| Variable | Local Development (`ENVIRONMENT=development`) | Production (`ENVIRONMENT=production`) | Cloud Secret Manager Mapping |
|---|---|---|---|
| `GEMINI_API_KEY` | Optional (falls back to heuristics if unset) | Required for Primary Gemini reasoning | AWS Secrets Manager / Azure Key Vault / GCP Secret Manager |
| `OPENROUTER_API_KEY` | Optional (Secondary fallback) | Recommended for 3-tier resilience | Cloud Secret Manager / K8s Secret |
| `PLAN_SIGNING_SECRET` | Local placeholder (auto-signs plans) | **Required 32+ char random secret** (fail-closed) | Cloud Secret Manager / K8s Secret |
| `AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET` | Local placeholder | **Required 32+ char random secret** (fail-closed) | Cloud Secret Manager / K8s Secret |
| `MCP_API_KEY` | Optional when `REQUIRE_AUTH=false` | **Required 32+ char random secret** (`REQUIRE_AUTH=true`) | Cloud Secret Manager / K8s Secret |
| `MAX_SESSION_TOKEN_BUDGET` / `DAILY_API_COST_LIMIT_USD` | `500000` / `10.00` | Tuned per tenant SLA | Container env / ConfigMap |

```bash
# 1. Create virtual environment and install in editable mode
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# 2. Copy environment template and configure keys
cp .env.example .env  # Windows PowerShell: Copy-Item .env.example .env

# 3. Run CLI or launch MCP server
ai-security-incident-responder --help
ai-security-incident-responder dry-run
ai-security-incident-responder serve-sse --port 8080
```

For production containerization and cloud deployment (`Standard Enterprise Cloud (AWS / Azure / Kubernetes)`), follow [docs/Cloud_Deployment_Guide.md](docs/Cloud_Deployment_Guide.md).

---

## 6. Verification & Quality Gates

Run the consolidated local verification gate before every commit or phase sign-off:

```bash
ruff check src tests && ruff format --check src tests && python -m mypy src && python -m pytest --cov=ai_security_incident_responder --cov-report=term:skip-covered --cov-fail-under=90
```

# Standard Enterprise Cloud Deployment Guide

**Project:** `ai-security-incident-responder`  
**Package:** `ai_security_incident_responder`  
**Runtime Profile:** Standard Enterprise Cloud (AWS ECS Fargate / Azure Container Apps / GCP Cloud Run / Kubernetes) & Serverless Pay-Per-Request  
**Container Baseline:** `python:3.13-slim`, non-root UID/GID `10001:10001`, read-only root filesystem, `2048MB` memory ceiling  

---

## 1. Purpose & Deployment Architecture

This guide documents end-to-end production deployment, IAM least-privilege boundaries, secrets management, CI/CD OIDC federation, SQLite WAL storage durability, and rollback runbooks for `ai-security-incident-responder`. Every configuration key, port, health probe, and file path below is synchronized with the shipped manifests in [`deploy/`](../deploy/ai-security-incident-responder-deploy.sh), [`docker-compose.prod.yml`](../docker-compose.prod.yml), and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

### 1.1 Production Container & Runtime Baseline

All production manifests enforce the same CIS-hardened container invariants:

| Control | Enforced Value | Manifest / Code Reference |
|---|---|---|
| Base Image | `python:3.13-slim` (multi-stage) | [`Dockerfile`](../Dockerfile), [`Dockerfile.serverless`](../Dockerfile.serverless) |
| Execution User | `10001:10001` (`runAsNonRoot: true`) | `docker-compose.prod.yml`, `aws-ecs-task-definition.json`, `azure-container-app.yaml`, `gcp-cloud-run.yaml` |
| Root Filesystem | `read_only: true` / `readOnlyRootFilesystem: true` | All production & serverless manifests |
| Linux Capabilities | `cap_drop: ["ALL"]`, `allowPrivilegeEscalation: false` | All production & serverless manifests |
| Memory Ceiling | `2048m` / `2048Mi` / `2Gi` (`RAM_WATCHDOG_MB=1750`) | `docker-compose.prod.yml`, `config.py`, `reasoner/client.py` |
| CPU Allocation | `1.0` vCPU / `1024` ECS units / `1000m` | `docker-compose.prod.yml`, `aws-ecs-task-definition.json`, `gcp-cloud-run.yaml` |
| HTTP Port & Health | `8080`, `GET /v1/health` | `mcp/server_sse.py` |
| Max Request Body | `10485760` bytes (`10MB`, HTTP `413` on breach) | `MAX_PAYLOAD_SIZE_BYTES`, `mcp/server_sse.py` |
| Ephemeral Scratch | `/tmp` (`64m` `tmpfs` / `Memory` `emptyDir`, `noexec,nosuid`) | `docker-compose.prod.yml`, `gcp-cloud-run.yaml` |

### 1.2 Turnkey Deployment Script

[`deploy/ai-security-incident-responder-deploy.sh`](../deploy/ai-security-incident-responder-deploy.sh) provides a unified CLI wrapper with secret pre-flight validation and `--dry-run` support:

```bash
# Preview commands without executing
./deploy/ai-security-incident-responder-deploy.sh compose --dry-run
./deploy/ai-security-incident-responder-deploy.sh aws --dry-run
./deploy/ai-security-incident-responder-deploy.sh azure --dry-run
./deploy/ai-security-incident-responder-deploy.sh gcp --dry-run
./deploy/ai-security-incident-responder-deploy.sh serverless --dry-run
```

---

## 2. Environment Contract & Secrets Management

### 2.1 Fail-Closed Production Secrets

When `ENVIRONMENT=production` and `REQUIRE_AUTH=true` (enforced in all production manifests), `src/ai_security_incident_responder/config.py` and `models/remediation.py` (`require_signing_secret`) fail closed if required secrets are missing:

| Variable | Requirement | Purpose |
|---|---|---|
| `MCP_API_KEY` | **Required** in prod | Bearer / `X-API-Key` constant-time (`hmac.compare_digest`) MCP SSE & A2A authentication |
| `PLAN_SIGNING_SECRET` | **Required** in prod | HMAC-SHA256 signing & verification of `RemediationPlan` and `execution_payload` |
| `AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET` | **Required** in prod | Outbound/inbound webhook HMAC verification |
| `GEMINI_API_KEY` | Optional (Recommended) | Primary `ReasonerCascade` LLM (`GEMINI_MODEL_NAME=gemini-3.8-flash-high`, `GEMINI_THINKING_BUDGET=2048`) |
| `OPENROUTER_API_KEY` | Optional (Fallback) | Secondary `ReasonerCascade` LLM (`qwen/qwen-2.5-coder-32b-instruct`) |

> [!IMPORTANT]
> If neither `GEMINI_API_KEY` nor `OPENROUTER_API_KEY` is configured—or if the `1750MB` RAM watchdog, `500_000` token breaker, or `$10.00` cost breaker trips—`ReasonerCascade` falls back deterministically to `HeuristicsEngine` (`100%` offline availability).

### 2.2 Non-Secret Runtime Configuration

| Variable | Production Value | Description |
|---|---|---|
| `ENVIRONMENT` | `production` | Enables strict auth, signing secret, and fail-closed startup checks |
| `REQUIRE_AUTH` | `"true"` | Enforces HTTP `401` on unauthenticated `/v1/sse`, `/v1/messages`, `/v1/a2a/*` calls |
| `REQUIRE_HITL_FOR_YELLOW` | `"true"` | Keeps Tier-2 (`YELLOW`) actions (`BLOCK_EXTERNAL_IP`, `ESCALATE_INCIDENT_REVIEW`) in dry-run plan mode |
| `PORT` | `"8080"` | Uvicorn listening port |
| `MAX_PAYLOAD_SIZE_BYTES` | `"10485760"` | 10MB incoming request & stdio frame limit |
| `MAX_OUTPUT_TOKENS` | `"8192"` | Per-request Gemini output token cap |
| `RAM_WATCHDOG_MB` | `"1750"` | Memory ceiling trigger before `2048MB` container OOM |
| `SQLITE_DB_PATH` | `/app/data/security_ledger.db` | SQLite WAL ledger path (`/tmp/security_ledger.db` in serverless) |
| `AUDIT_LOG_DIR` | `/app/audit_logs` | Daily JSONL audit export directory (`/tmp/audit_logs` in serverless) |
| `PROTECTED_ASSETS_PATH` | `/app/config/protected_assets.json` | Protected CIDRs, corporate gateways, and `prod-svc-*`/`admin-*` floors |

### 2.3 Cloud Secret Store Bindings

- **AWS ECS Fargate** (`deploy/aws-ecs-task-definition.json`): Uses `secrets[].valueFrom` pointing to AWS Secrets Manager ARNs (`arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:ai-security-incident-responder/*`).
- **Azure Container Apps** (`deploy/azure-container-app.yaml`): Uses `configuration.secrets[]` with `keyVaultUrl` (`https://secops-kv.vault.azure.net/secrets/*`) and `identity: system` (`SystemAssigned` Managed Identity).
- **GCP Cloud Run & Serverless** (`deploy/gcp-cloud-run.yaml`, `deploy/serverless/serverless-container.yaml`): Uses `valueFrom.secretKeyRef` referencing GCP Secret Manager secret names (`ai-security-incident-responder-*`, `key: latest`).

---

## 3. Cloud Platform Deployment Topologies

### 3.1 Docker Compose Production (`docker-compose.prod.yml`)

Suitable for single-node hardened VM or on-premises SOC appliance deployments:

```bash
export MCP_API_KEY="<generated-32+-byte-secret>"
export PLAN_SIGNING_SECRET="<generated-32+-byte-secret>"
export AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET="<generated-32+-byte-secret>"
./deploy/ai-security-incident-responder-deploy.sh compose
```

Persistent Docker named volumes `security_ledger_data` (`/app/data`) and `security_audit_logs` (`/app/audit_logs`) preserve SQLite WAL state and JSONL audit logs across container restarts (`restart: unless-stopped`).

### 3.2 AWS ECS Fargate (`deploy/aws-ecs-task-definition.json`)

- **Compute:** `FARGATE`, `awsvpc` networking, `1024` CPU, `2048` MB memory.
- **Storage:** Amazon EFS (`transitEncryption: "ENABLED"`) mounted at `/app/data` (`security-ledger-data`) and `/app/audit_logs` (`security-audit-logs`), plus ephemeral `/tmp`.
- **Logging & Health:** `awslogs` driver to `/ecs/ai-security-incident-responder` (`us-east-1`); container health check probes `http://127.0.0.1:8080/v1/health` every `30s` (`startPeriod: 15s`).
- **Deploy:**
  ```bash
  ./deploy/ai-security-incident-responder-deploy.sh aws
  aws ecs update-service --cluster secops-cluster --service ai-security-incident-responder --task-definition ai-security-incident-responder --force-new-deployment
  ```

### 3.3 Azure Container Apps (`deploy/azure-container-app.yaml`)

- **Ingress & Scaling:** External HTTPS ingress (`allowInsecure: false`, `targetPort: 8080`), `minReplicas: 1`, `maxReplicas: 5`, `cpu: 1.0`, `memory: 2Gi`.
- **Storage:** `AzureFile` shares (`secops-ledger-fileshare` -> `/app/data`, `secops-audit-fileshare` -> `/app/audit_logs`) plus `EmptyDir` for `/tmp`.
- **Probes:** Liveness (`periodSeconds: 30`) and Readiness (`periodSeconds: 10`) on `/v1/health:8080`.
- **Deploy:**
  ```bash
  AZURE_RESOURCE_GROUP=secops-rg ./deploy/ai-security-incident-responder-deploy.sh azure
  ```

### 3.4 Google Cloud Run & Serverless (`deploy/gcp-cloud-run.yaml`, `deploy/serverless/serverless-container.yaml`)

- **Standard Cloud Run (`gcp-cloud-run.yaml`):** `minScale: "1"`, `maxScale: "10"`, `containerConcurrency: 40`, `timeoutSeconds: 300`, `gen2` execution environment, `emptyDir` (`512Mi`) for `/app/data` and `/app/audit_logs`, `Memory` `emptyDir` (`64Mi`) for `/tmp`.
- **Serverless Pay-Per-Request (`serverless-container.yaml`):** `minScale: "0"`, `cpu-throttling: "true"`, `containerConcurrency: 20`, `SQLITE_DB_PATH=/tmp/security_ledger.db`, `AUDIT_LOG_DIR=/tmp/audit_logs` (single `/tmp` `64Mi` `Memory` `emptyDir` mount).
- **Deploy:**
  ```bash
  GCP_REGION=us-central1 ./deploy/ai-security-incident-responder-deploy.sh gcp
  # Or serverless pay-per-request:
  GCP_REGION=us-central1 ./deploy/ai-security-incident-responder-deploy.sh serverless
  ```

### 3.5 Kubernetes (EKS / AKS / GKE) Hardened Deployment Pattern

When deploying to Kubernetes, apply the exact security context and probe contract from the Cloud Run / ACA manifests, backed by a `ReadWriteOnce` `PersistentVolumeClaim` (single-writer pod affinity) for `/app/data`:

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 10001
  fsGroup: 10001
containers:
  - name: ai-security-incident-responder
    image: <registry>/ai-security-incident-responder:prod
    ports:
      - containerPort: 8080
    resources:
      requests:
        cpu: "500m"
        memory: "1024Mi"
      limits:
        cpu: "1000m"
        memory: "2048Mi"
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop: ["ALL"]
    livenessProbe:
      httpGet:
        path: /v1/health
        port: 8080
      initialDelaySeconds: 10
      periodSeconds: 30
    readinessProbe:
      httpGet:
        path: /v1/health
        port: 8080
      initialDelaySeconds: 5
      periodSeconds: 10
```

---

## 4. IAM Least-Privilege Policies

All cloud IAM roles must separate **infrastructure bootstrap permissions** (pulling images, reading secrets, writing container logs) from **application runtime permissions** and strictly forbid `"Action": "*"` or `"Resource": "*"`.

### 4.1 AWS ECS Task Execution Role (`ecsTaskExecutionRole`)

Grant only ECR image pull, CloudWatch Logs delivery to `/ecs/ai-security-incident-responder`, and `secretsmanager:GetSecretValue` scoped to the exact 5 secret ARNs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadResponderSecrets",
      "Effect": "Allow",
      "Action": ["secretsmanager:GetSecretValue"],
      "Resource": [
        "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:ai-security-incident-responder/mcp-api-key*",
        "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:ai-security-incident-responder/plan-signing-secret*",
        "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:ai-security-incident-responder/webhook-secret*",
        "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:ai-security-incident-responder/gemini-api-key*",
        "arn:aws:secretsmanager:us-east-1:ACCOUNT_ID:secret:ai-security-incident-responder/openrouter-api-key*"
      ]
    },
    {
      "Sid": "WriteEcsLogs",
      "Effect": "Allow",
      "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
      "Resource": "arn:aws:logs:us-east-1:ACCOUNT_ID:log-group:/ecs/ai-security-incident-responder:*"
    }
  ]
}
```

### 4.2 Azure & GCP Least-Privilege Bindings

- **Azure (`SystemAssigned` Managed Identity):** Assign `Key Vault Secrets User` scoped solely to `https://secops-kv.vault.azure.net` and `AcrPull` scoped to `secopsregistry.azurecr.io`. Never assign `Contributor` or `Key Vault Administrator` to the container identity.
- **GCP (`ai-security-incident-responder@PROJECT_ID.iam.gserviceaccount.com`):** Assign `roles/secretmanager.secretAccessor` per secret (`ai-security-incident-responder-*`), `roles/artifactregistry.reader` on the `secops` repository, and `roles/logging.logWriter`.

---

## 5. Container Pipeline & GitHub Actions OIDC CI/CD

### 5.1 Verification Pipeline (`.github/workflows/ci.yml`)

Every push and pull request to `main` / `master` executes with minimal `permissions: contents: read`:

1. **Supply-Chain Lockfile Verification:** `uv lock --check` and `uv sync --frozen --extra dev` on Python `3.13` (blocking) and `3.14` (`experimental: true`).
2. **Static & Type Gates:** `uv run ruff check src tests`, `uv run ruff format --check src tests`, `uv run mypy src`.
3. **Test & Coverage Gate:** `uv run pytest --cov=ai_security_incident_responder --cov-report=term:skip-covered --cov-fail-under=90` (`pytest-timeout=15s`, `0` warnings).
4. **Vulnerability, License & Secret Scans:** `uv run pip-audit --strict`, PEP 639-aware `importlib.metadata` license allowlist (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `PSF-2.0`, `MPL-2.0`, `0BSD`; forbids `AGPL`/`GPL`/`LGPL`/`SSPL`), and regex secret scanning honoring `# pragma: allowlist secret`.

### 5.2 Keyless OIDC Cloud Federation Pattern

When adding a CD job after `verify` passes, grant `id-token: write` **only** to the deploy job so no static cloud credentials are stored in GitHub Secrets:

- **AWS:** `aws-actions/configure-aws-credentials@v4` assuming an IAM Role with `token.actions.githubusercontent.com` OIDC trust restricted to `repo:<org>/ai-security-incident-responder:ref:refs/heads/main`.
- **Azure:** `azure/login@v2` using a Federated Identity Credential on the target App Registration.
- **GCP:** `google-github-actions/auth@v2` using Workload Identity Federation bound to the repository subject claim.

---

## 6. SQLite WAL Durability & Storage Architecture

### 6.1 Concurrency & Checkpoint Mechanics (`ledger/store.py`)

- `AuditLedgerStore` initializes SQLite with `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=NORMAL;`, `PRAGMA busy_timeout=5000;`, and `PRAGMA user_version=2`.
- All write operations (`record_decision`, `record_audit_batch`, `save_memory`) acquire a write-only `filelock.FileLock` (`<db_path>.lock`) and execute inside `asyncio.to_thread()` so the FastAPI/Uvicorn event loop never blocks.
- Concurrent reads use SQLite MVCC snapshot isolation without acquiring the `FileLock`.
- `JsonlAuditExporter` (`ledger/jsonl_exporter.py`) writes UTF-8 daily logs (`audit-YYYY-MM-DD.jsonl`) with `50MB` file rotation and `30`-day / `500MB` retention pruning.
- On graceful FastAPI lifespan shutdown (or when the WAL file reaches `>=50MB`), `store.checkpoint_wal("TRUNCATE")` flushes pending WAL frames into `data/security_ledger.db`.

### 6.2 Persistent Volume / EFS vs. Object-Store Sync

| Deployment Target | Backing Storage | Durability Profile & Guidance |
|---|---|---|
| `docker-compose.prod.yml` | Local named volumes (`security_ledger_data`, `security_audit_logs`) | Durable across container restarts on a single host. Back up via periodic volume snapshot after `TRUNCATE` checkpoint. |
| `aws-ecs-task-definition.json` | Amazon EFS (`transitEncryption: ENABLED`) | Durable across task replacements. Run **single active writer** (`desiredCount: 1`) or pair with S3 JSONL log shipping for multi-task read-only replicas. |
| `azure-container-app.yaml` | `AzureFile` shares | Durable across revisions. Pin `minReplicas: 1` / `maxReplicas: 1` for stateful SQLite writes, or ship `audit_logs/` to Azure Blob Storage if scaling `maxReplicas > 1`. |
| `gcp-cloud-run.yaml` | `emptyDir` (`512Mi`) | **Ephemeral per instance.** Suitable for stateless triage + external SIEM/GCS log forwarding; do not rely on local SQLite for long-term retention across instance recycles. |
| `serverless-container.yaml` | `/tmp` `Memory` `emptyDir` (`64Mi`) | **Ephemeral & memory-backed.** Designed for bursty pay-per-request triage where audit events are forwarded to Cloud Logging / SIEM. |

---

## 7. Rollback Runbooks

### 7.1 Container & Cloud Revision Rollback

1. **Docker Compose (`docker-compose.prod.yml`):**
   ```bash
   docker compose -f docker-compose.prod.yml down
   # Re-tag or check out previous release commit, then rebuild & start:
   docker compose -f docker-compose.prod.yml up -d --build
   ```
2. **AWS ECS Fargate:**
   ```bash
   # Revert service to previous known-good task definition revision (e.g., :REV)
   aws ecs update-service --cluster secops-cluster --service ai-security-incident-responder --task-definition ai-security-incident-responder:<PREVIOUS_REV>
   ```
3. **Azure Container Apps:**
   ```bash
   az containerapp revision list --name ai-security-incident-responder --resource-group secops-rg -o table
   az containerapp ingress traffic set --name ai-security-incident-responder --resource-group secops-rg --revision-weight <PREVIOUS_REV>=100
   ```
4. **Google Cloud Run / Serverless:**
   ```bash
   gcloud run revisions list --service ai-security-incident-responder --region "${GCP_REGION:-us-central1}"
   gcloud run services update-traffic ai-security-incident-responder --region "${GCP_REGION:-us-central1}" --to-revisions <PREVIOUS_REV>=100
   ```

### 7.2 Emergency AI Degradation / Safety Lockout

- **Force Tier-2 Human-in-the-Loop:** Set `REQUIRE_HITL_FOR_YELLOW=true` and redeploy; all `BLOCK_EXTERNAL_IP` and `ESCALATE_INCIDENT_REVIEW` plans remain in dry-run mode until explicitly approved.
- **Force 100% Offline Deterministic Heuristics:** Unset `GEMINI_API_KEY` and `OPENROUTER_API_KEY` (or rotate/revoke in secret store); `ReasonerCascade` immediately routes all triage to `HeuristicsEngine` with zero external LLM calls.
- **Verify Post-Rollback Health:**
  ```bash
  curl -fsS https://<service-host>/v1/health
  ```

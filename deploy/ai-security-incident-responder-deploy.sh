#!/usr/bin/env bash
# Turnkey deployment script for AI Security Incident Responder
# Supports: compose (local prod), aws (ECS Fargate), azure (Container Apps), gcp (Cloud Run)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

TARGET="${1:-compose}"
DRY_RUN="${DRY_RUN:-false}"
IMAGE_TAG="${IMAGE_TAG:-ai-security-incident-responder:prod}"

usage() {
  cat <<'EOF'
Usage: ./deploy/ai-security-incident-responder-deploy.sh <target> [--dry-run]

Targets:
  compose     Build and launch CIS-hardened docker-compose.prod.yml stack
  aws         Register & deploy AWS ECS Fargate task definition
  azure       Deploy Azure Container App manifest
  gcp         Deploy Google Cloud Run service manifest
  serverless  Deploy serverless pay-per-request container manifest

Environment variables:
  DRY_RUN=true                              Print commands without executing
  MCP_API_KEY                               Required in production
  PLAN_SIGNING_SECRET                       Required in production
  AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET  Required in production
EOF
}

if [[ "${2:-}" == "--dry-run" || "${1:-}" == "--dry-run" ]]; then
  DRY_RUN="true"
fi

if [[ "${TARGET}" == "-h" || "${TARGET}" == "--help" ]]; then
  usage
  exit 0
fi

run_cmd() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

validate_secrets() {
  local missing=0
  for var in MCP_API_KEY PLAN_SIGNING_SECRET AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET; do
    if [[ -z "${!var:-}" ]]; then
      echo "ERROR: Required production secret ${var} is not set." >&2
      missing=1
    fi
  done
  if [[ "${missing}" -ne 0 && "${DRY_RUN}" != "true" ]]; then
    exit 1
  fi
}

case "${TARGET}" in
  compose)
    validate_secrets
    echo "Deploying production Docker Compose stack (mem_limit=2048m, UID 10001:10001)..."
    run_cmd docker compose -f "${ROOT_DIR}/docker-compose.prod.yml" build
    run_cmd docker compose -f "${ROOT_DIR}/docker-compose.prod.yml" up -d
    ;;
  aws)
    echo "Deploying AWS ECS Fargate task definition..."
    run_cmd aws ecs register-task-definition \
      --cli-input-json "file://${SCRIPT_DIR}/aws-ecs-task-definition.json"
    ;;
  azure)
    echo "Deploying Azure Container App..."
    run_cmd az containerapp update \
      --name ai-security-incident-responder \
      --resource-group "${AZURE_RESOURCE_GROUP:-secops-rg}" \
      --yaml "${SCRIPT_DIR}/azure-container-app.yaml"
    ;;
  gcp)
    echo "Deploying Google Cloud Run service..."
    run_cmd gcloud run services replace "${SCRIPT_DIR}/gcp-cloud-run.yaml" \
      --region "${GCP_REGION:-us-central1}"
    ;;
  serverless)
    echo "Deploying serverless pay-per-request container..."
    run_cmd docker build -f "${ROOT_DIR}/Dockerfile.serverless" -t "${IMAGE_TAG}-serverless" "${ROOT_DIR}"
    run_cmd gcloud run services replace "${SCRIPT_DIR}/serverless/serverless-container.yaml" \
      --region "${GCP_REGION:-us-central1}"
    ;;
  *)
    echo "ERROR: Unknown target '${TARGET}'." >&2
    usage
    exit 1
    ;;
esac

echo "Deployment step completed for target '${TARGET}' (dry_run=${DRY_RUN})."

"""Phase 8 deployment manifest and serverless blueprint verification tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _load_yaml(rel_path: str) -> dict[str, Any]:
    raw = (ROOT / rel_path).read_text(encoding="utf-8")
    loaded = yaml.safe_load(raw)
    assert isinstance(loaded, dict), f"{rel_path} must parse as a YAML mapping"
    return loaded


def test_docker_compose_prod_cis_hardening() -> None:
    compose = _load_yaml("docker-compose.prod.yml")
    svc = compose["services"]["ai-security-incident-responder"]

    assert svc["mem_limit"] == "2048m"
    assert svc["user"] == "10001:10001"
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert "/tmp:rw,noexec,nosuid,size=64m" in svc["tmpfs"]

    env = svc["environment"]
    assert env["ENVIRONMENT"] == "production"
    assert env["REQUIRE_AUTH"] == "true"
    assert env["MAX_PAYLOAD_SIZE_BYTES"] == "10485760"
    assert "/v1/health" in " ".join(svc["healthcheck"]["test"])


def test_aws_ecs_task_definition_invariants() -> None:
    raw = (ROOT / "deploy/aws-ecs-task-definition.json").read_text(encoding="utf-8")
    task_def = json.loads(raw)

    assert task_def["memory"] == "2048"
    assert "FARGATE" in task_def["requiresCompatibilities"]
    container = task_def["containerDefinitions"][0]
    assert container["user"] == "10001:10001"
    assert container["readonlyRootFilesystem"] is True
    assert container["linuxParameters"]["capabilities"]["drop"] == ["ALL"]
    assert "/v1/health" in " ".join(container["healthCheck"]["command"])

    secret_names = {item["name"] for item in container["secrets"]}
    assert {
        "MCP_API_KEY",
        "PLAN_SIGNING_SECRET",
        "AI_SECURITY_INCIDENT_RESPONDER_WEBHOOK_SECRET",
    } <= secret_names


def test_azure_container_app_invariants() -> None:
    manifest = _load_yaml("deploy/azure-container-app.yaml")
    props = manifest["properties"]
    container = props["template"]["containers"][0]

    assert container["resources"]["memory"] == "2Gi"
    sec = container["securityContext"]
    assert sec["runAsUser"] == 10001
    assert sec["runAsGroup"] == 10001
    assert sec["runAsNonRoot"] is True
    assert sec["readOnlyRootFilesystem"] is True
    assert sec["capabilities"]["drop"] == ["ALL"]

    probe_paths = {p["httpGet"]["path"] for p in container["probes"]}
    assert "/v1/health" in probe_paths

    secret_names = {s["name"] for s in props["configuration"]["secrets"]}
    assert {"mcp-api-key", "plan-signing-secret", "webhook-secret"} <= secret_names


def test_gcp_cloud_run_and_serverless_invariants() -> None:
    for rel_path, expected_min_scale in (
        ("deploy/gcp-cloud-run.yaml", "1"),
        ("deploy/serverless/serverless-container.yaml", "0"),
    ):
        svc = _load_yaml(rel_path)
        tmpl = svc["spec"]["template"]
        annotations = tmpl["metadata"]["annotations"]
        assert annotations["autoscaling.knative.dev/minScale"] == expected_min_scale

        container = tmpl["spec"]["containers"][0]
        assert container["resources"]["limits"]["memory"] == "2048Mi"
        sec = container["securityContext"]
        assert sec["runAsUser"] == 10001
        assert sec["runAsGroup"] == 10001
        assert sec["runAsNonRoot"] is True
        assert sec["readOnlyRootFilesystem"] is True
        assert container["livenessProbe"]["httpGet"]["path"] == "/v1/health"
        assert container["startupProbe"]["httpGet"]["path"] == "/v1/health"

        env_map = {item["name"]: item for item in container["env"]}
        assert env_map["MAX_PAYLOAD_SIZE_BYTES"]["value"] == "10485760"
        assert "secretKeyRef" in env_map["MCP_API_KEY"]["valueFrom"]
        assert "secretKeyRef" in env_map["PLAN_SIGNING_SECRET"]["valueFrom"]


def test_serverless_dockerfile_and_deploy_script_exist() -> None:
    dockerfile = (ROOT / "Dockerfile.serverless").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
    assert 'MAX_PAYLOAD_SIZE_BYTES="10485760"' in dockerfile
    assert "/v1/health" in dockerfile

    deploy_sh = (ROOT / "deploy/ai-security-incident-responder-deploy.sh").read_text(
        encoding="utf-8"
    )
    assert "set -euo pipefail" in deploy_sh
    assert "docker-compose.prod.yml" in deploy_sh
    assert "aws-ecs-task-definition.json" in deploy_sh
    assert "azure-container-app.yaml" in deploy_sh
    assert "gcp-cloud-run.yaml" in deploy_sh
    assert "serverless-container.yaml" in deploy_sh

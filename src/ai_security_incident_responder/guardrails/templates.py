"""Deterministic execution payload synthesis (zero LLM command generation)."""

from __future__ import annotations

import ipaddress
import re

from ai_security_incident_responder.guardrails.redaction import normalize_identifier
from ai_security_incident_responder.models.remediation import ExecutionPayload
from ai_security_incident_responder.models.telemetry import ActionType

_SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:@/-]{0,127}$")


def _validate_target_identifier(target: str) -> str:
    normalized = normalize_identifier(target)
    if not _SAFE_ID_RE.match(normalized):
        raise ValueError(f"Unsafe or invalid target identifier: {target!r}")
    return normalized


def build_execution_payload(action_type: ActionType, target: str) -> ExecutionPayload:
    """Synthesize deterministic firewall, IAM, CLI, and rollback payloads."""
    if action_type == "LOG_BENIGN_ALERT":
        safe_id = _validate_target_identifier(target)
        return ExecutionPayload(
            cli_command=f"soc-cli alert close --alert-id {safe_id} --status benign",
            rollback=f"soc-cli alert reopen --alert-id {safe_id}",
        )

    if action_type == "BLOCK_EXTERNAL_IP":
        network = ipaddress.ip_network(normalize_identifier(target), strict=False)
        cidr = str(network)
        return ExecutionPayload(
            firewall_rule=f"DENY INBOUND FROM {cidr} TO ANY",
            cli_command=f"soc-fw block-cidr --cidr {cidr}",
            rollback=f"soc-fw unblock-cidr --cidr {cidr}",
        )

    if action_type == "ESCALATE_INCIDENT_REVIEW":
        safe_id = _validate_target_identifier(target)
        return ExecutionPayload(
            cli_command=f"soc-cli incident escalate --target {safe_id} --queue tier2-soc",
            rollback=f"soc-cli incident deescalate --target {safe_id}",
        )

    if action_type == "ROTATE_COMPROMISED_KEY":
        safe_key = _validate_target_identifier(target)
        return ExecutionPayload(
            iam_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Action": ["iam:UpdateAccessKey", "iam:UseAccessKey"],
                        "Resource": f"arn:aws:iam::000000000000:user/{safe_key}",
                    }
                ],
            },
            cli_command=f"soc-iam rotate-key --key-id {safe_key}",
            rollback=f"soc-iam restore-key-version --key-id {safe_key}",
        )

    if action_type == "LOCK_USER_ACCOUNT":
        safe_user = _validate_target_identifier(target)
        return ExecutionPayload(
            iam_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Action": ["sts:GetSessionToken", "iam:CreateLoginProfile"],
                        "Resource": f"arn:aws:iam::000000000000:user/{safe_user}",
                    }
                ],
            },
            cli_command=f"soc-iam lock-account --principal {safe_user}",
            rollback=f"soc-iam unlock-account --principal {safe_user}",
        )

    if action_type == "ISOLATE_PRODUCTION_HOST":
        safe_host = _validate_target_identifier(target)
        return ExecutionPayload(
            firewall_rule=f"ISOLATE HOST {safe_host} ALLOW SOC-MGMT ONLY",
            cli_command=f"soc-edr isolate-host --host-id {safe_host}",
            rollback=f"soc-edr release-host --host-id {safe_host}",
        )

    raise ValueError(f"Unsupported ActionType: {action_type!r}")

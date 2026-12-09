---
name: host-isolation
version: 1.0.0
description: Isolate compromised production hosts with mandatory HITL and deterministic EDR rollback.
allowed_actions: [ISOLATE_PRODUCTION_HOST, ESCALATE_INCIDENT_REVIEW]
requires_hitl: true
entrypoint_prompt: prompts/modules/host_isolation.md
---

# Production Host Isolation Skill

## Operational Boundaries
- Enforce Risk Score 5 (`RED` tier) with `requires_hitl=True` and deterministic `rollback_token`.
- Quarantine (`MISSING_MANDATORY_ROLLBACK`) if rollback or mitigations are absent.
- Bind execution exclusively through `GuardrailEngine`.

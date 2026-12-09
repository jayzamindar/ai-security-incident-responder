---
name: key-rotation
version: 1.0.0
description: Rotate compromised API keys and service credentials with mandatory HITL and rollback.
allowed_actions: [ROTATE_COMPROMISED_KEY, ESCALATE_INCIDENT_REVIEW]
requires_hitl: true
entrypoint_prompt: prompts/modules/key_rotation.md
---

# Compromised Key Rotation Skill

## Operational Boundaries
- Mask raw credentials to 4-char prefix + SHA-256 fingerprint before logging or persistence.
- Require `requires_hitl=True`, validated mitigations, and a deterministic `rollback_token`.
- Bind execution exclusively through `GuardrailEngine` deterministic templates.

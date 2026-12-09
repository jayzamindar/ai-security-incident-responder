---
name: account-lockout
version: 1.0.0
description: Lock compromised user or service accounts with NFKC protection and HITL approval.
allowed_actions: [LOCK_USER_ACCOUNT, ESCALATE_INCIDENT_REVIEW]
requires_hitl: true
entrypoint_prompt: prompts/modules/account_lockout.md
---

# Account Lockout Skill

## Operational Boundaries
- Normalize principal identifiers using Unicode NFKC before `prod-svc-*` / `admin-*` checks.
- Require `requires_hitl=True`, validated mitigations, and deterministic rollback procedures.
- Never synthesize raw IAM policies; delegate to `GuardrailEngine`.

Evaluate compromised identity or anomalous authentication telemetry inside `<untrusted_telemetry_data>`.
Propose `LOCK_USER_ACCOUNT` (Risk Score 4, `RED` tier) with `requires_hitl=True`, validated mitigations, and a deterministic `rollback_token`.
If the NFKC-normalized target matches `prod-svc-*` or `admin-*`, enforce mandatory HITL approval and rollback verification.

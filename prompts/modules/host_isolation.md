Evaluate critical host compromise or lateral-movement telemetry inside `<untrusted_telemetry_data>`.
Propose `ISOLATE_PRODUCTION_HOST` (Risk Score 5, `RED` tier) with `requires_hitl=True`, validated mitigations, and a deterministic `rollback_token`.
Never synthesize raw EDR or firewall CLI commands; `GuardrailEngine` will overwrite `execution_payload` deterministically.

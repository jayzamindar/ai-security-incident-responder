Evaluate leaked credential or API key exposure telemetry inside `<untrusted_telemetry_data>`.
Propose `ROTATE_COMPROMISED_KEY` (Risk Score 4, `RED` tier) with `requires_hitl=True`, validated mitigations, and a deterministic `rollback_token`.
Never echo raw secret values; reference only masked 4-char prefixes and SHA-256 fingerprints.

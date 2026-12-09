Evaluate suspicious external source IP telemetry inside `<untrusted_telemetry_data>`.
Propose `BLOCK_EXTERNAL_IP` (Risk Score 2, `YELLOW` tier) only for public external IPv4/IPv6 addresses.
Never propose blocking RFC 1918 private, loopback, link-local, or allowlisted corporate gateway CIDRs.

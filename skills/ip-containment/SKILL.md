---
name: ip-containment
version: 1.0.0
description: Contain external malicious IP addresses via GuardrailEngine firewall rules.
allowed_actions: [BLOCK_EXTERNAL_IP, ESCALATE_INCIDENT_REVIEW]
requires_hitl: true
entrypoint_prompt: prompts/modules/ip_containment.md
---

# External IP Containment Skill

## Operational Boundaries
- Accept only public IPv4/IPv6 addresses or external CIDRs.
- Reject RFC 1918 private, loopback, link-local, and allowlisted corporate gateways (`PROTECTED_INTERNAL_ASSET`).
- Default to `YELLOW` dry-run (`auto_dispatch=False`) unless explicitly overridden.

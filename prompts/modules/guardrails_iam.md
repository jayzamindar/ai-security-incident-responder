Enforce least-privilege IAM and deterministic guardrail invariants on all proposed containment actions.
Reject wildcard IAM permissions (`"Action": "*"`, `"Resource": "*"`), unallowlisted `ActionType` values, and unmitigated high-risk actions (`risk_score >= 3`).
Escalate ambiguous or policy-violating actions to `QUARANTINE` (`quarantined=True`).

---
name: 28-identity-access-review
description: Use to review stale IAM roles, access recertification, or privilege drift.
metadata:
  version: '1.0.0'
---

# Identity Access Review

## Inputs

Collect approved entitlement exports, role owners, activity evidence, and policy. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Resolve effective access including inherited roles.
2. distinguish human, workload, and emergency identities.
3. route proposed changes to owners before revocation.

## Output

Principal, effective privilege, evidence, decision, owner, and review date.

## Acceptance scenario

No sign-in for a break-glass account does not alone justify revocation; verify emergency controls and owner.

## Reference

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

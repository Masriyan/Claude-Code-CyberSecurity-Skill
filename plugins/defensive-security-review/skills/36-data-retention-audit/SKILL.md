---
name: 36-data-retention-audit
description: Use to compare security log or evidence retention against policy and legal holds.
metadata:
  version: '1.0.0'
---

# Data Retention Audit

## Inputs

Collect policy, storage lifecycle configuration, sampled dates, and hold status. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Separate searchable availability from archive retention.
2. compare configured and observed coverage.
3. preserve hold scope and escalate conflicts without deleting data.

## Output

Dataset, policy window, observed window, hold, gap, and action owner.

## Acceptance scenario

Expired retention does not authorize deleting data subject to a legal hold.

## Reference

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

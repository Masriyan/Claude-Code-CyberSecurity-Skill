---
name: 27-recovery-readiness
description: Use to validate backups, restore drills, RTO, or RPO.
metadata:
  version: '1.0.0'
---

# Recovery Readiness

## Inputs

Collect backup history, restore timings, service dependencies, recovery objectives. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Restore only into an approved isolated environment.
2. check data and application integrity.
3. compare achieved recovery duration and data loss to objectives separately.

## Output

Service, restore point, elapsed recovery, data gap, objective result, and owner.

## Acceptance scenario

Restore takes 40 minutes against 60-minute RTO, but loses 25 minutes against 15-minute RPO: RTO passes, RPO fails.

## Reference

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final)

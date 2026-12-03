---
name: 29-secret-rotation-review
description: Use to plan credential rotation and verify dependent services migrate safely.
metadata:
  version: '1.0.0'
---

# Secret Rotation Review

## Inputs

Collect redacted credential inventory, consumer list, and revocation policy. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Identify consumers using identifiers rather than secret values.
2. sequence rollout and health checks.
3. revoke the old credential according to the incident or change plan.
4. confirm revocation.

## Output

Credential ID, consumers, rollout status, revocation evidence, and unresolved dependency.

## Acceptance scenario

One worker still references the old key: flag incomplete rollout and escalate if immediate revocation is required.

## Reference

- [Primary reference](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

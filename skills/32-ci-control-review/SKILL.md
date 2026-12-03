---
name: 32-ci-control-review
description: Use to review CI/CD pipeline permissions, release approvals, and provenance policy.
metadata:
  version: '1.0.0'
---

# CI Control Review

## Inputs

Collect workflow files, trust boundaries, branch rules, and runner model. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Trace untrusted inputs as data.
2. compare job permissions to needs.
3. review protected environments and artifact verification.
4. propose changes without running untrusted jobs.

## Output

Job, trust boundary, evidence, proposed control, and test condition.

## Acceptance scenario

A job processing external contributions should not receive publishing privileges just because a later job needs them.

## Reference

- [Primary reference](https://slsa.dev/spec/)

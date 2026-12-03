---
name: 30-patch-verification
description: Use to verify remediation or close a vulnerability ticket after deployment.
metadata:
  version: '1.0.0'
---

# Patch Verification

## Inputs

Collect asset inventory, vendor advisory, package version or rollout evidence. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Match exact product and distribution.
2. check vendor backport and restart requirements.
3. verify deployment on affected assets.
4. keep unknown assets open.

## Output

Asset, advisory, installed and running state, evidence, and closure decision.

## Acceptance scenario

A vendor-confirmed backport is valid evidence even when the upstream version number looks older.

## Reference

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/40/r4/final)

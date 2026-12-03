---
name: 24-detection-regression
description: Use to verify a SIEM or EDR rule change against labeled fixtures.
metadata:
  version: '1.0.0'
---

# Detection Regression

## Inputs

Collect rule revision, backend, field mapping, positive and negative fixtures. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Replay saved records offline.
2. include missing fields and boundary timestamps.
3. compare alert outcomes before and after.
4. verify backend semantics separately if unavailable.

## Output

Fixture, expected outcome, observed outcome, rule version, and rollout decision.

## Acceptance scenario

A known-positive fixture stops matching after a field rename: block rollout and check field mapping.

## Reference

- [Primary reference](https://sigmahq.io/docs/)

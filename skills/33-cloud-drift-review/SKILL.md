---
name: 33-cloud-drift-review
description: Use to compare cloud deployment exports against approved IaC or baseline.
metadata:
  version: '1.0.0'
---

# Cloud Drift Review

## Inputs

Collect redacted current and expected snapshots, scope, and exception register. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Normalize provider defaults and unordered values.
2. distinguish actual drift from missing data.
3. prioritize policy impact.
4. propose reconciliation without applying changes.

## Output

Resource, expected and actual value, impact, exception expiry, and owner.

## Acceptance scenario

An omitted export field is unknown, not proof that encryption is disabled.

## Reference

- [Primary reference](https://developer.hashicorp.com/terraform/tutorials/state/resource-drift)

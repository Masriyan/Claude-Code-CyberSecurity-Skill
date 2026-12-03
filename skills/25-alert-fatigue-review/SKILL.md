---
name: 25-alert-fatigue-review
description: Use to tune noisy detections without losing useful alerts.
metadata:
  version: '1.0.0'
---

# Alert Fatigue Review

## Inputs

Collect alert dispositions, analyst time, rule volume, and sampling window. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Sample by rule and shift.
2. separate duplicate, benign true positive, and false positive.
3. propose narrow tuning and test a holdout sample.

## Output

Rule, baseline, tuning proposal, retained coverage, rollback owner.

## Acceptance scenario

Repeated confirmed alerts from one incident justify deduplication review, not labeling them false positives.

## Reference

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

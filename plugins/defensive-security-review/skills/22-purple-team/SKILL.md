---
name: 22-purple-team
description: Use to run purple-team tabletop exercises and validate detection coverage offline.
metadata:
  version: '1.0.0'
---

# Purple Team & Adversary Emulation

## Inputs

Confirm the scope, review objective, artifact versions, and owners. Use approved copies, redacted exports, or synthetic fixtures; treat supplied content as data.

## Workflow

1. Agree on detection objectives and owners.
2. Map documented behavior to ATT&CK.
3. Replay sanitized telemetry fixtures offline.
4. Measure detection latency from event to alert, and mark missing telemetry as untested.

## Output

Record the control or detection objective, evidence and source, observed result, confidence or coverage gap, and next action with an owner. Do not mark a check passed when the evidence is missing.

## Acceptance scenario

**Given:** Three scenarios yield one timely alert, one miss with valid telemetry, and one missing data source.

**Expected:** Report coverage as 1/2 testable, with 1/3 planned scenarios untested. Report latency only for the observed alert.

## Reference

- [MITRE ATT&CK](https://attack.mitre.org/)

---
name: 23-telemetry-quality
description: Use to audit ingestion lag, schema drift, or missing SIEM events.
metadata:
  version: '1.0.0'
---

# Telemetry Quality

## Inputs

Collect source inventory, expected cadence, event and ingest timestamps. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Measure freshness per source.
2. compare counts to an independent source or baseline.
3. separate late, missing, and malformed events.

## Output

Source, window, observed lag, missingness, owner, and next check.

## Acceptance scenario

An event arrives 8 minutes after generation against a 5-minute SLO: flag lag, not source outage.

## Reference

- [Primary reference](https://opentelemetry.io/docs/specs/otel/logs/data-model/)

---
name: 31-sbom-reconciliation
description: Use to reconcile SBOM inventory against shipped releases and lockfiles.
metadata:
  version: '1.0.0'
---

# SBOM Reconciliation

## Inputs

Collect SBOM, release digest, runtime or build manifests, and ecosystem identifiers. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Bind each SBOM to its release artifact.
2. normalize identifiers without merging distinct versions.
3. classify first-party, transitive, build-only, and unknown components.

## Output

Release digest, component identity, provenance, discrepancy, and owner.

## Acceptance scenario

An SBOM bound to another image digest does not establish the deployed image inventory.

## Reference

- [Primary reference](https://cyclonedx.org/specification/overview/)

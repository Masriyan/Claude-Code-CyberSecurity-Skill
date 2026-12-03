---
name: 26-evidence-integrity
description: Use to verify hashes and chain of custody for collected artifacts.
metadata:
  version: '1.0.0'
---

# Evidence Integrity

## Inputs

Collect artifact IDs, recorded hashes, copies, and custody log. If essential inputs are missing, request them or mark the affected result unknown. Use approved, redacted copies.

## Workflow

1. Hash working copies with SHA-256.
2. compare to recorded digests.
3. record handoffs and quarantine mismatches.
4. do not rewrite evidence.

## Output

Artifact ID, digest, verification state, custodian, time, and exception.

## Acceptance scenario

A digest mismatch is an integrity exception; keep both records and do not mark evidence verified.

## Reference

- [Primary reference](https://csrc.nist.gov/pubs/sp/800/86/final)

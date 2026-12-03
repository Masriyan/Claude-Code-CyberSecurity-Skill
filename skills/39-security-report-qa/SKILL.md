---
name: 39-security-report-qa
description: Check a draft security assessment report before delivery for unsupported claims, mismatched severity, missing evidence, and sensitive data exposure.
---

# Security Report QA

## Inputs

Use the draft report, approved scope, evidence index, and severity rubric. Review a redacted copy.

## Workflow

1. Check that each finding cites an evidence ID and identifies the affected asset or version.
2. Separate observed impact from plausible impact. Reconcile technical severity and business priority without treating them as identical.
3. Check that remediation has an owner and a verifiable completion criterion. Confirm that closed findings cite retest evidence.
4. Flag blockers before sharing: scope mismatches, exposed secrets, unsupported conclusions, and missing evidence for closure.

## Output

Return finding ID, blocking status, evidence gap, proposed edit, and owner. End with `ready`, `ready with caveats`, or `blocked` and state why.

## Acceptance scenario

A report marks a finding fixed based on a merged PR, but there is no deployment or retest evidence. Change the status to `not verified` and ask for evidence tied to the deployed revision.

## Reference

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final)

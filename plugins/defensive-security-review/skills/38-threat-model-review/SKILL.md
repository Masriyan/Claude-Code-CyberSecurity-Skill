---
name: 38-threat-model-review
description: Review a design or data-flow diagram for missing trust boundaries, ownership, and defensive controls before implementation. Use for architecture reviews, not live testing.
---

# Threat Model Review

## Inputs

Collect the design revision, data classification, service owners, identity model, and data-flow diagram. Mark inferred flows separately from documented flows.

## Workflow

1. Identify where each principal crosses a trust boundary and where authorization is enforced.
2. For each boundary, record the security property and the component responsible for enforcing it.
3. Flag missing controls and propose design changes and local unit tests that verify the intended behavior with synthetic data.
4. Give each unresolved assumption an owner and decision deadline.

## Output

Provide a table with boundary, required control, evidence, gap, owner, and acceptance check.

## Acceptance scenario

A worker consumes a tenant ID from a queue, but the design does not show how tenant ownership is verified. Record the missing verification point and require a unit test showing mismatched tenant work is rejected without changing state.

## Reference

- [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling)

# Appendix A — Collector Contract

The collector contract is the interface between the Physical Domain
(the collector that captures AWS state) and the Functional Domain
(the evaluation engine that checks properties).

## The Contract File

```bash
head -25 internal/collectorcontract/collector-contract.yaml
```

```yaml
# Collector Contract
#
# Axiom 1 boundary between the collector (Physical Domain) and the
# evaluation engine (Functional Domain). Each entry specifies the
# semantic postcondition a collector MUST satisfy when producing a
# boolean field.

version: "1.0"
contracts:
  ...
```

392 fields across 4,113 lines. Each entry defines:

- **field** — dotted path into the properties bag
- **type** — data type (usually boolean); left out when controls only test whether the field is present or missing, so any value will do
- **postcondition** — prose contract the collector must satisfy
- **consumers** — which controls depend on this field

## Example: The MFA Condition Field

```bash
grep -A 12 "has_mfa_condition" internal/collectorcontract/collector-contract.yaml | head -13
```

```yaml
  - field: identity.trust_policy.has_mfa_condition
    type: boolean
    postcondition: >
      True if the IAM role trust policy includes a Condition
      block requiring aws:MultiFactorAuthPresent. The
      collector MUST parse the trust policy's Condition for
      Bool: {"aws:MultiFactorAuthPresent": "true"} — both
      StringEquals and Bool operators count.
    consumers:
      - CTL.IAM.TRUST.MFA.001
```

The postcondition tells the collector exactly what to compute. The
consumer list connects the field to the controls that depend on it.

## Null Semantics

A missing or null field means "the collector did not evaluate this."
It does NOT mean false. A predicate `op: eq, value: false` will not
match null. Missing data is an unknown, not a safe state.

## CLI Commands

- `stave plan --services iam,s3` — the asset types and fields the controls for those services read
- `stave plan --observations DIR` — what Stave can and cannot evaluate given your observations, and the `missing_fields` no snapshot carries

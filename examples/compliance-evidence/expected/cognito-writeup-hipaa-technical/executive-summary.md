# HIPAA Technical Safeguards — Executive Summary

- Date: 2026-01-09
- Compliance posture: **0 of 12 requirements compliant (0%)**
- Not met: 1 non-compliant, 3 undecided, 5 not evaluated, 3 without a Stave control
- Scope: This report covers only the technical safeguards, 45 CFR 164.312, not other parts of HIPAA such as 164.308.

## Non-compliant

- **164.312(d): Person or Entity Authentication** — 1 finding(s)
    - [high] Cognito User Pool Must Enforce MFA

## Undecided

The snapshot lacks data that these requirements need.

- 164.312(a)(1): Access Control — 9 undecided control(s)
- 164.312(a)(2)(i): Access Control — Unique User Identification — 4 undecided control(s)
- 164.312(b): Audit Controls — 1 undecided control(s)

## No evidence

- 164.312(a)(2)(ii): Access Control — Emergency Access Procedure — no Stave control maps to this requirement
- 164.312(a)(2)(iii): Access Control — Automatic Logoff — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(a)(2)(iv): Access Control — Encryption and Decryption — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(c)(1): Integrity — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(c)(2): Integrity — Mechanism to Authenticate Electronic Protected Health Information — no Stave control maps to this requirement
- 164.312(e)(1): Transmission Security — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(e)(2)(i): Transmission Security — Integrity Controls — no Stave control maps to this requirement
- 164.312(e)(2)(ii): Transmission Security — Encryption — none of the mapped Stave controls applies to a resource in the snapshot

## Methodology

Stave evaluated the CEL predicates of its controls against a configuration
snapshot. No other engine ran, and no cloud credentials were used.

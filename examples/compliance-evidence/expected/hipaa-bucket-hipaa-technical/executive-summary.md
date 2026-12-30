# HIPAA Technical Safeguards — Executive Summary

- Date: 2026-01-15
- Compliance posture: **0 of 12 requirements compliant (0%)**
- Not met: 5 non-compliant, 1 undecided, 3 not evaluated, 3 without a Stave control
- Scope: This report covers only the technical safeguards, 45 CFR 164.312, not other parts of HIPAA such as 164.308.

## Non-compliant

- **164.312(a)(1): Access Control** — 1 finding(s)
    - [high] Public Access Block Must Be Enabled
- **164.312(a)(2)(iv): Access Control — Encryption and Decryption** — 1 finding(s)
    - [high] Encryption at Rest Required
- **164.312(b): Audit Controls** — 1 finding(s)
    - [medium] Access Logging Required
- **164.312(c)(1): Integrity** — 1 finding(s)
    - [medium] Versioning Required
- **164.312(e)(2)(ii): Transmission Security — Encryption** — 1 finding(s)
    - [high] Transport Encryption Required

## Undecided

The snapshot lacks data that these requirements need.

- 164.312(e)(1): Transmission Security — 1 undecided control(s)

## No evidence

- 164.312(a)(2)(i): Access Control — Unique User Identification — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(a)(2)(ii): Access Control — Emergency Access Procedure — no Stave control maps to this requirement
- 164.312(a)(2)(iii): Access Control — Automatic Logoff — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(c)(2): Integrity — Mechanism to Authenticate Electronic Protected Health Information — no Stave control maps to this requirement
- 164.312(d): Person or Entity Authentication — none of the mapped Stave controls applies to a resource in the snapshot
- 164.312(e)(2)(i): Transmission Security — Integrity Controls — no Stave control maps to this requirement

## Methodology

Stave evaluated the CEL predicates of its controls against a configuration
snapshot. No other engine ran, and no cloud credentials were used.

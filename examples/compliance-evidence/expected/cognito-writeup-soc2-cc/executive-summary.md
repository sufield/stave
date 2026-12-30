# SOC 2 Type II — Executive Summary

- Date: 2026-01-09
- Compliance posture: **0 of 22 requirements compliant (0%)**
- Not met: 1 non-compliant, 10 undecided, 11 not evaluated, 0 without a Stave control
- Scope: This report covers only the SOC 2 criteria that a Stave control maps to.

## Non-compliant

- **CC6.1: Logical and Physical Access Controls** — 2 finding(s)
    - [high] Cognito User Pool Must Enforce MFA
    - [medium] Cognito User Pools Must Disable Unrestricted Self-Registration

## Undecided

The snapshot lacks data that these requirements need.

- CC6.2: Registration and Authorization of Users — 3 undecided control(s)
- CC6.3: Role-Based Access and Least Privilege — 22 undecided control(s)
- CC6.6: System Boundary Protection — 8 undecided control(s)
- CC6.7: Transmission and Movement of Information — 7 undecided control(s)
- CC7.1: System Component Detection — 8 undecided control(s)
- CC7.2: System Monitoring — 3 undecided control(s)
- CC8.1: Change Management — 29 undecided control(s)
- CC9.2: Vendor and Partner Risk — 2 undecided control(s)
- A1.1: Processing Capacity — 8 undecided control(s)
- A1.2: Backup and Recovery Infrastructure — 3 undecided control(s)

## No evidence

- CC1.5: Accountability for Internal Control — none of the mapped Stave controls applies to a resource in the snapshot
- CC4.1: Evaluation of Internal Control — none of the mapped Stave controls applies to a resource in the snapshot
- CC6.5: Disposal of Physical Assets — none of the mapped Stave controls applies to a resource in the snapshot
- CC6.8: Unauthorized or Malicious Software — none of the mapped Stave controls applies to a resource in the snapshot
- CC7.3: Evaluation of Security Events — none of the mapped Stave controls applies to a resource in the snapshot
- CC7.4: Response to Security Incidents — none of the mapped Stave controls applies to a resource in the snapshot
- CC9.1: Risk of Business Disruption — none of the mapped Stave controls applies to a resource in the snapshot
- A1.3: Recovery Testing — none of the mapped Stave controls applies to a resource in the snapshot
- PI1.1: Information about Processing — none of the mapped Stave controls applies to a resource in the snapshot
- C1.2: Disposal of Confidential Information — none of the mapped Stave controls applies to a resource in the snapshot
- P4.2: Retention of Personal Information — none of the mapped Stave controls applies to a resource in the snapshot

## Methodology

Stave evaluated the CEL predicates of its controls against a configuration
snapshot. No other engine ran, and no cloud credentials were used.

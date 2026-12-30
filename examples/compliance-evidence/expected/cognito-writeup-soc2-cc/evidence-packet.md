# SOC 2 Type II Compliance Evidence Packet

- Generated: 2026-01-09T00:00:00Z
- Framework: SOC 2 Type II (2017)
- Tool: Stave
- Scope: This report covers only the SOC 2 criteria that a Stave control maps to.

## Summary

| Metric | Count |
|---|---:|
| Requirements | 22 |
| Compliant | 0 |
| Non-compliant | 1 |
| Undecided (data is missing) | 10 |
| Not evaluated (nothing to check in the snapshot) | 11 |
| No Stave control | 0 |

## Per-control evidence

### CC1.5: Accountability for Internal Control  [NOT EVALUATED]

- **Status:** not_evaluated

_People are accountable for their internal control responsibilities._

**Mapped Stave controls:** 6 (0 failed, 0 undecided, 0 passed, 6 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC4.1: Evaluation of Internal Control  [NOT EVALUATED]

- **Status:** not_evaluated

_Evaluations check that the internal controls are present and work._

**Mapped Stave controls:** 1 (0 failed, 0 undecided, 0 passed, 1 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC6.1: Logical and Physical Access Controls  [FAIL]

- **Status:** non_compliant

_The entity implements logical access security software, infrastructure, and architectures over protected information assets to protect them from security events to meet the entity's objectives._

**Mapped Stave controls:** 1415 (2 failed, 209 undecided, 40 passed, 1164 not evaluated).

**Findings:**
- FAIL `CTL.COGNITO.MFA.001` [high] on `arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_appPool` — Cognito User Pool Must Enforce MFA
- FAIL `CTL.COGNITO.SELFREG.001` [medium] on `arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_appPool` — Cognito User Pools Must Disable Unrestricted Self-Registration

### CC6.2: Registration and Authorization of Users  [UNDECIDED]

- **Status:** undecided

_Users are registered and authorized before they get credentials and access._

**Mapped Stave controls:** 16 (0 failed, 3 undecided, 0 passed, 13 not evaluated).

### CC6.3: Role-Based Access and Least Privilege  [UNDECIDED]

- **Status:** undecided

_The entity authorizes, modifies, or removes access to data, software, functions, and other protected information assets based on roles, responsibilities, or the system design and changes._

**Mapped Stave controls:** 180 (0 failed, 22 undecided, 25 passed, 133 not evaluated).

### CC6.5: Disposal of Physical Assets  [NOT EVALUATED]

- **Status:** not_evaluated

_Protection of a physical asset ends only after its data can no longer be read or recovered._

**Mapped Stave controls:** 4 (0 failed, 0 undecided, 0 passed, 4 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC6.6: System Boundary Protection  [UNDECIDED]

- **Status:** undecided

_The entity implements logical access security measures to protect against threats from sources outside its system boundaries._

**Mapped Stave controls:** 429 (0 failed, 8 undecided, 5 passed, 416 not evaluated).

### CC6.7: Transmission and Movement of Information  [UNDECIDED]

- **Status:** undecided

_Information is moved only by authorized users and processes, and protected on the way._

**Mapped Stave controls:** 220 (0 failed, 7 undecided, 3 passed, 210 not evaluated).

### CC6.8: Unauthorized or Malicious Software  [NOT EVALUATED]

- **Status:** not_evaluated

_Unauthorized or malicious software is prevented, or detected and acted upon._

**Mapped Stave controls:** 12 (0 failed, 0 undecided, 0 passed, 12 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC7.1: System Component Detection  [UNDECIDED]

- **Status:** undecided

_To meet its objectives, the entity uses detection and monitoring procedures to identify (1) changes to configurations that result in the introduction of new vulnerabilities, and (2) susceptibilities to newly discovered vulnerabilities._

**Mapped Stave controls:** 362 (0 failed, 8 undecided, 0 passed, 354 not evaluated).

### CC7.2: System Monitoring  [UNDECIDED]

- **Status:** undecided

_The entity monitors system components and the operation of those components for anomalies that are indicative of malicious acts, natural disasters, and errors affecting the entity's ability to meet its objectives._

**Mapped Stave controls:** 337 (0 failed, 3 undecided, 0 passed, 334 not evaluated).

### CC7.3: Evaluation of Security Events  [NOT EVALUATED]

- **Status:** not_evaluated

_Security events are evaluated to find those that are incidents._

**Mapped Stave controls:** 60 (0 failed, 0 undecided, 0 passed, 60 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC7.4: Response to Security Incidents  [NOT EVALUATED]

- **Status:** not_evaluated

_Security incidents are handled with a defined response program._

**Mapped Stave controls:** 81 (0 failed, 0 undecided, 0 passed, 81 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC8.1: Change Management  [UNDECIDED]

- **Status:** undecided

_Changes to infrastructure, data, software and procedures are authorized, tested and approved._

**Mapped Stave controls:** 403 (0 failed, 29 undecided, 8 passed, 366 not evaluated).

### CC9.1: Risk of Business Disruption  [NOT EVALUATED]

- **Status:** not_evaluated

_Measures reduce the risks of business disruptions._

**Mapped Stave controls:** 1 (0 failed, 0 undecided, 0 passed, 1 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### CC9.2: Vendor and Partner Risk  [UNDECIDED]

- **Status:** undecided

_Risks from vendors and business partners are assessed and managed._

**Mapped Stave controls:** 3 (0 failed, 2 undecided, 0 passed, 1 not evaluated).

### A1.1: Processing Capacity  [UNDECIDED]

- **Status:** undecided

_Capacity and use of system components are monitored, so that more capacity can be added when it is needed._

**Mapped Stave controls:** 171 (0 failed, 8 undecided, 0 passed, 163 not evaluated).

### A1.2: Backup and Recovery Infrastructure  [UNDECIDED]

- **Status:** undecided

_Backups, recovery infrastructure and environmental protections are in place and maintained._

**Mapped Stave controls:** 184 (0 failed, 3 undecided, 0 passed, 181 not evaluated).

### A1.3: Recovery Testing  [NOT EVALUATED]

- **Status:** not_evaluated

_Recovery procedures are tested._

**Mapped Stave controls:** 5 (0 failed, 0 undecided, 0 passed, 5 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### PI1.1: Information about Processing  [NOT EVALUATED]

- **Status:** not_evaluated

_The information that describes the processing and its data is available and of good quality._

**Mapped Stave controls:** 4 (0 failed, 0 undecided, 0 passed, 4 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### C1.2: Disposal of Confidential Information  [NOT EVALUATED]

- **Status:** not_evaluated

_Confidential information is disposed of as planned._

**Mapped Stave controls:** 3 (0 failed, 0 undecided, 0 passed, 3 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### P4.2: Retention of Personal Information  [NOT EVALUATED]

- **Status:** not_evaluated

_Personal information is kept only as long as planned._

**Mapped Stave controls:** 1 (0 failed, 0 undecided, 0 passed, 1 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

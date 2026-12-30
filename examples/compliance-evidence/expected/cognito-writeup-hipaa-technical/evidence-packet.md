# HIPAA Technical Safeguards Compliance Evidence Packet

- Generated: 2026-01-09T00:00:00Z
- Framework: HIPAA Technical Safeguards (45 CFR 164.312)
- Tool: Stave
- Scope: This report covers only the technical safeguards, 45 CFR 164.312, not other parts of HIPAA such as 164.308.

## Summary

| Metric | Count |
|---|---:|
| Requirements | 12 |
| Compliant | 0 |
| Non-compliant | 1 |
| Undecided (data is missing) | 3 |
| Not evaluated (nothing to check in the snapshot) | 5 |
| No Stave control | 3 |

## Per-control evidence

### 164.312(a)(1): Access Control  [UNDECIDED]

- **Status:** undecided

_Implement technical policies and procedures for electronic information systems that maintain electronic protected health information to allow access only to those persons or software programs that have been granted access rights._

**Mapped Stave controls:** 119 (0 failed, 9 undecided, 4 passed, 106 not evaluated).

### 164.312(a)(2)(i): Access Control — Unique User Identification  [UNDECIDED]

- **Status:** undecided

_Assign a unique name and/or number for identifying and tracking user identity._

**Mapped Stave controls:** 14 (0 failed, 4 undecided, 1 passed, 9 not evaluated).

### 164.312(a)(2)(ii): Access Control — Emergency Access Procedure  [NO CONTROL]

- **Status:** no_control

_Establish (and implement as needed) procedures for obtaining necessary electronic protected health information during an emergency._

**Mapped Stave controls:** 0 (0 failed, 0 undecided, 0 passed, 0 not evaluated).

**No evidence:** no Stave control maps to this requirement.

### 164.312(a)(2)(iii): Access Control — Automatic Logoff  [NOT EVALUATED]

- **Status:** not_evaluated

_Implement electronic procedures that terminate an electronic session after a predetermined time of inactivity._

**Mapped Stave controls:** 3 (0 failed, 0 undecided, 0 passed, 3 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### 164.312(a)(2)(iv): Access Control — Encryption and Decryption  [NOT EVALUATED]

- **Status:** not_evaluated

_Implement a mechanism to encrypt and decrypt electronic protected health information._

**Mapped Stave controls:** 39 (0 failed, 0 undecided, 0 passed, 39 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### 164.312(b): Audit Controls  [UNDECIDED]

- **Status:** undecided

_Implement hardware, software, and/or procedural mechanisms that record and examine activity in information systems that contain or use electronic protected health information._

**Mapped Stave controls:** 85 (0 failed, 1 undecided, 0 passed, 84 not evaluated).

### 164.312(c)(1): Integrity  [NOT EVALUATED]

- **Status:** not_evaluated

_Implement policies and procedures to protect electronic protected health information from improper alteration or destruction._

**Mapped Stave controls:** 19 (0 failed, 0 undecided, 0 passed, 19 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### 164.312(c)(2): Integrity — Mechanism to Authenticate Electronic Protected Health Information  [NO CONTROL]

- **Status:** no_control

_Implement electronic mechanisms to corroborate that electronic protected health information has not been altered or destroyed in an unauthorized manner._

**Mapped Stave controls:** 0 (0 failed, 0 undecided, 0 passed, 0 not evaluated).

**No evidence:** no Stave control maps to this requirement.

### 164.312(d): Person or Entity Authentication  [FAIL]

- **Status:** non_compliant

_Implement procedures to verify that a person or entity seeking access to electronic protected health information is the one claimed._

**Mapped Stave controls:** 28 (1 failed, 4 undecided, 0 passed, 23 not evaluated).

**Findings:**
- FAIL `CTL.COGNITO.MFA.001` [high] on `arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_appPool` — Cognito User Pool Must Enforce MFA

### 164.312(e)(1): Transmission Security  [NOT EVALUATED]

- **Status:** not_evaluated

_Implement technical security measures to guard against unauthorized access to electronic protected health information that is being transmitted over an electronic communications network._

**Mapped Stave controls:** 31 (0 failed, 0 undecided, 0 passed, 31 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### 164.312(e)(2)(i): Transmission Security — Integrity Controls  [NO CONTROL]

- **Status:** no_control

_Implement security measures to ensure that electronically transmitted electronic protected health information is not improperly modified without detection until disposed of._

**Mapped Stave controls:** 0 (0 failed, 0 undecided, 0 passed, 0 not evaluated).

**No evidence:** no Stave control maps to this requirement.

### 164.312(e)(2)(ii): Transmission Security — Encryption  [NOT EVALUATED]

- **Status:** not_evaluated

_Implement a mechanism to encrypt electronic protected health information whenever deemed appropriate._

**Mapped Stave controls:** 17 (0 failed, 0 undecided, 0 passed, 17 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

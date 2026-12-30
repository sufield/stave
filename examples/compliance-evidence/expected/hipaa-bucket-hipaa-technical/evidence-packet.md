# HIPAA Technical Safeguards Compliance Evidence Packet

- Generated: 2026-01-15T00:00:00Z
- Framework: HIPAA Technical Safeguards (45 CFR 164.312)
- Tool: Stave
- Scope: This report covers only the technical safeguards, 45 CFR 164.312, not other parts of HIPAA such as 164.308.

## Summary

| Metric | Count |
|---|---:|
| Requirements | 12 |
| Compliant | 0 |
| Non-compliant | 5 |
| Undecided (data is missing) | 1 |
| Not evaluated (nothing to check in the snapshot) | 3 |
| No Stave control | 3 |

## Per-control evidence

### 164.312(a)(1): Access Control  [FAIL]

- **Status:** non_compliant

_Implement technical policies and procedures for electronic information systems that maintain electronic protected health information to allow access only to those persons or software programs that have been granted access rights._

**Mapped Stave controls:** 119 (1 failed, 17 undecided, 9 passed, 92 not evaluated).

**Findings:**
- FAIL `CTL.S3.CONTROLS.001` [high] on `patient-records-east` — Public Access Block Must Be Enabled

### 164.312(a)(2)(i): Access Control — Unique User Identification  [NOT EVALUATED]

- **Status:** not_evaluated

_Assign a unique name and/or number for identifying and tracking user identity._

**Mapped Stave controls:** 14 (0 failed, 0 undecided, 0 passed, 14 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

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

### 164.312(a)(2)(iv): Access Control — Encryption and Decryption  [FAIL]

- **Status:** non_compliant

_Implement a mechanism to encrypt and decrypt electronic protected health information._

**Mapped Stave controls:** 39 (1 failed, 2 undecided, 0 passed, 36 not evaluated).

**Findings:**
- FAIL `CTL.S3.ENCRYPT.001` [high] on `patient-records-east` — Encryption at Rest Required

### 164.312(b): Audit Controls  [FAIL]

- **Status:** non_compliant

_Implement hardware, software, and/or procedural mechanisms that record and examine activity in information systems that contain or use electronic protected health information._

**Mapped Stave controls:** 85 (1 failed, 2 undecided, 2 passed, 80 not evaluated).

**Findings:**
- FAIL `CTL.S3.LOG.001` [medium] on `patient-records-east` — Access Logging Required

### 164.312(c)(1): Integrity  [FAIL]

- **Status:** non_compliant

_Implement policies and procedures to protect electronic protected health information from improper alteration or destruction._

**Mapped Stave controls:** 19 (1 failed, 0 undecided, 0 passed, 18 not evaluated).

**Findings:**
- FAIL `CTL.S3.VERSION.001` [medium] on `patient-records-east` — Versioning Required

### 164.312(c)(2): Integrity — Mechanism to Authenticate Electronic Protected Health Information  [NO CONTROL]

- **Status:** no_control

_Implement electronic mechanisms to corroborate that electronic protected health information has not been altered or destroyed in an unauthorized manner._

**Mapped Stave controls:** 0 (0 failed, 0 undecided, 0 passed, 0 not evaluated).

**No evidence:** no Stave control maps to this requirement.

### 164.312(d): Person or Entity Authentication  [NOT EVALUATED]

- **Status:** not_evaluated

_Implement procedures to verify that a person or entity seeking access to electronic protected health information is the one claimed._

**Mapped Stave controls:** 28 (0 failed, 0 undecided, 0 passed, 28 not evaluated).

**No evidence:** none of the mapped Stave controls applies to a resource in the snapshot.

### 164.312(e)(1): Transmission Security  [UNDECIDED]

- **Status:** undecided

_Implement technical security measures to guard against unauthorized access to electronic protected health information that is being transmitted over an electronic communications network._

**Mapped Stave controls:** 31 (0 failed, 1 undecided, 0 passed, 30 not evaluated).

### 164.312(e)(2)(i): Transmission Security — Integrity Controls  [NO CONTROL]

- **Status:** no_control

_Implement security measures to ensure that electronically transmitted electronic protected health information is not improperly modified without detection until disposed of._

**Mapped Stave controls:** 0 (0 failed, 0 undecided, 0 passed, 0 not evaluated).

**No evidence:** no Stave control maps to this requirement.

### 164.312(e)(2)(ii): Transmission Security — Encryption  [FAIL]

- **Status:** non_compliant

_Implement a mechanism to encrypt electronic protected health information whenever deemed appropriate._

**Mapped Stave controls:** 17 (1 failed, 0 undecided, 0 passed, 16 not evaluated).

**Findings:**
- FAIL `CTL.S3.ENCRYPT.002` [high] on `patient-records-east` — Transport Encryption Required

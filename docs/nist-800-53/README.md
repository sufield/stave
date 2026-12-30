# NIST SP 800-53 Rev 5 — Control Catalog

Ten NIST 800-53 Rev 5 control families and the Stave controls for them, one
YAML file per family. Other families aren't in this list, and 16 of the 78
requirements need a manual check.

Mapped doesn't mean covered. It says that at least one Stave control looks at
part of the requirement. An exit code of 0 means that no violation was found
and nothing was undecided, not that you are compliant.

## Coverage

| File | Family | Total | Mapped | Manual |
|---|---|---|---|---|
| nist-ac.yaml | AC — Access Control | 15 | 13 | 2 |
| nist-au.yaml | AU — Audit & Accountability | 12 | 10 | 2 |
| nist-sc.yaml | SC — System & Comms Protection | 14 | 13 | 1 |
| nist-ia.yaml | IA — Identification & Auth | 10 | 9 | 1 |
| nist-cm.yaml | CM — Configuration Management | 7 | 5 | 2 |
| nist-si.yaml | SI — System & Info Integrity | 6 | 4 | 2 |
| nist-ir.yaml | IR — Incident Response | 4 | 2 | 2 |
| nist-mp.yaml | MP — Media Protection | 4 | 3 | 1 |
| nist-ra.yaml | RA — Risk Assessment | 3 | 2 | 1 |
| nist-sa.yaml | SA — System & Services Acquisition | 3 | 1 | 2 |
| **Total** | | **78** | **62** | **16** |

## Classification

- **MAPPED (62)**: Already covered by existing HIPAA, CIS v3.0, SOC 2,
  or PCI-DSS v4.0 controls. Require `nist_800_53_r5:` tag on existing controls.
- **NEW (0)**: No requirement in this list waits for a new control.
- **MANUAL (16)**: Organizational processes (policies, procedures, training,
  risk assessments, media sanitization).

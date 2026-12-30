# ISO 27001:2022 — Control Catalog

ISO/IEC 27001:2022 Annex A controls mapped to Stave. Organized by
the four ISO 27001:2022 themes plus compliance requirements. 17 of the 41
need a manual check.

Mapped doesn't mean covered. It says that at least one Stave control looks at
part of the requirement. An exit code of 0 means that no violation was found
and nothing was undecided, not that you are compliant.

## Coverage

| File | Theme | Total | Mapped | Manual |
|---|---|---|---|---|
| iso27001-theme8-technological.yaml | Theme 8 — Technological | 20 | 20 | 0 |
| iso27001-theme5-organizational.yaml | Theme 5 — Organizational | 10 | 2 | 8 |
| iso27001-theme67-people-physical.yaml | Theme 6+7 — People & Physical | 6 | 0 | 6 |
| iso27001-compliance.yaml | A.8.10-12 + Compliance | 5 | 2 | 3 |
| **Total** | | **41** | **24** | **17** |

## Key Mapping

The 20 Theme 8 (Technological) requirements in this list have Stave controls:

| Annex A | Title | Stave Controls |
|---|---|---|
| A.8.3 | Access Restriction | S3.CONTROLS, S3.PUBLIC, RDS.PUBLIC, IAM.POLICY.ADMIN |
| A.8.5 | Authentication | IAM.ROOT.MFA, IAM.CONSOLE.MFA, IAM.PASSWORD.* |
| A.8.24 | Cryptography | S3.ENCRYPT.*, RDS.ENCRYPT, EC2.EBS.ENCRYPT, KMS.* |
| A.8.9 | Config Management | CONFIG.ENABLED, CONFIG.RULES |
| A.8.15 | Logging | CLOUDTRAIL.*, S3.LOG, VPC.FLOWLOG |
| A.8.16 | Monitoring | GUARDDUTY, SECURITYHUB, CLOUDWATCH.MONITOR.* |

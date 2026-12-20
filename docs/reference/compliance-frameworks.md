# Compliance Frameworks

Stave maps controls to compliance frameworks. Each framework directory
contains YAML mappings from framework requirements to Stave control IDs.

## Supported Frameworks

| Framework | Directory | Controls Mapped |
|-----------|-----------|-----------------|
| NIST 800-53 | [nist-800-53/](../nist-800-53/README.md) | AC, AU, CM, IA, IR, MP, RA, SA, SC, SI |
| NIST CSF 2.0 | [nist-csf-2/](../nist-csf-2/README.md) | Govern, Identify, Protect, Detect, Respond, Recover |
| ISO 27001 | [iso27001/](../iso27001/README.md) | Organizational, People, Physical, Technological |
| FFIEC | [ffiec/](../ffiec/README.md) | CAT, ISH, BCP |
| CSA CCM | [CSA coverage](../csa-coverage.md) | Cloud Controls Matrix v4 |
| HIPAA | [hipaa.md](../hipaa.md) | Security Rule technical safeguards |
| OWASP NHI Top 10 | [owasp-nhi-top10](../compliance/owasp-nhi-top10.md) | Non-Human Identity risks |

## Framework checklists

[`data/frameworks/`](../../data/README.md) holds checklists: each lists
a framework's checkable items and the Stave controls that cover them.
`stave-author catalog gaps <file>` reads one and reports which items the
catalog covers. `stave-grc compare` and `stave-grc compliance` don't read these
files.

| Checklist | File | Items |
|-----------|------|-------|
| OWASP AISVS v1.0 | `aisvs-infra.yaml` | 21 |
| AWS Incident Response Playbooks | `aws-irp.yaml` | 99 |
| AWS Certified Security - Specialty (SCS-C02) | `aws-security-specialty.yaml` | 89 |
| CIS AWS Foundations Benchmark v3.0 | `cis-aws-v3.yaml` | 39 |
| Cross-Account Mechanism Coverage v1 | `cross-account-v1.yaml` | 64 |
| CSA AI Controls Matrix | `csa-aicm-v1.1.yaml` | 247 |
| CSA Cloud Controls Matrix v4.0 | `csa-ccm-v4.yaml` | 53 |
| IAM Privilege Escalation (Pacu `iam__privesc_scan`) | `iam-privilege-escalation.yaml` | 26 |
| AWS KMS Integrated Services 2026 | `kms-integrations-2026.yaml` | 117 |
| OpenAI Hugging Face Incident Coverage July 2026 | `openai-hf-incident-2026.yaml` | 17 |
| Prowler AWS Checks (v4.x) | `prowler-aws.yaml` | 59 |
| re:Inforce 2019 Cloud Security Fundamentals | `reinforce-2019-fundamentals.yaml` | 27 |
| SAA-C03 Domain 1: Design Secure Architectures | `saa-c03-security.yaml` | 32 |
| AWS Security Hub AI Security Best Practices v1.0.0 | `securityhub-ai-best-practices.yaml` | 31 |
| Time-to-Compromise Coverage (AWS) | `ttc-aws.yaml` | 47 |

```bash
stave-author catalog gaps data/frameworks/cis-aws-v3.yaml
```

## Compliance commands

```bash
# Verify framework mapping integrity (no snapshot needed)
stave-grc compliance --verify-mapping

# doctest:skip — compare and export require assessment JSON from stave apply
# Check posture against a framework
stave-grc compliance --framework aicm-v1.1 --snapshot observations.json

# Compare two frameworks
stave-grc compare --from hipaa --to fedramp_moderate --assessment findings.json

# Export compliance evidence
stave-grc export compliance --snapshot observations.json --profile hipaa
```

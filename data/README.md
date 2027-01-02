# data/

Static reference data consumed by Stave at build time or runtime. None of this is generated — each file is maintained by hand and updated when upstream sources change.

## Directory Layout

```
data/
├── alternatives/       Prowler check inventories for coverage math
├── frameworks/         Compliance framework checklists for gap analysis
├── schemas/            JSON Schema of the Control Specification Language
├── universals/         Security statements for every service, as SMT-LIB formulas
├── capability-vocabulary.yaml  Chain capabilities, by their place in an attack path
├── deprecation-calendar.yaml   Engine/TLS/artifact EOL dates
├── services.yaml       AWS service registry
└── taxonomy.yaml       Categories of security weaknesses
```

## alternatives/

Declarative inventories of checks shipped by external tools (currently Prowler). Each YAML lists one tool's check IDs for one domain. They are embedded from this folder (`embed.go`).

Used by:
- `stave-author catalog gaps --checklist` coverage aggregation (denominator for "N of M checks covered")
- `internal/tools/genmethodologycoverage/` doc generation

Update when Prowler adds, removes, or renames checks. Source: `prowler-cloud/prowler` upstream master.

## frameworks/

Compliance framework checklists in a flat YAML format (`standard:` + `checks:` list). Each check has an `id`, `service`, `description`, and `reference`.

| File | Framework |
|------|-----------|
| `aisvs-infra.yaml` | OWASP AISVS v1.0 |
| `aws-irp.yaml` | AWS Incident Response Playbooks |
| `aws-security-specialty.yaml` | AWS Certified Security - Specialty (SCS-C02) |
| `cis-aws-v3.yaml` | CIS AWS Foundations Benchmark v3.0 |
| `cross-account-v1.yaml` | Cross-Account Mechanism Coverage v1 |
| `csa-aicm-v1.1.yaml` | CSA AI Controls Matrix |
| `csa-ccm-v4.yaml` | CSA Cloud Controls Matrix v4.0 |
| `iam-privilege-escalation.yaml` | IAM Privilege Escalation Denominator (Pacu iam__privesc_scan) |
| `kms-integrations-2026.yaml` | AWS KMS Integrated Services 2026 |
| `openai-hf-incident-2026.yaml` | OpenAI Hugging Face Incident Coverage July 2026 |
| `prowler-aws.yaml` | Prowler AWS Checks (v4.x) |
| `reinforce-2019-fundamentals.yaml` | re:Inforce 2019 Cloud Security Fundamentals |
| `saa-c03-security.yaml` | SAA-C03 Domain 1: Design Secure Architectures |
| `securityhub-ai-best-practices.yaml` | AWS Security Hub AI Security Best Practices v1.0.0 |
| `ttc-aws.yaml` | Time-to-Compromise Coverage (AWS) |

Used by: `stave-author catalog gaps --checklist <file>`.

## services.yaml

Stave's explicit AWS service universe. Each entry has an `id`, `name`, `short_name`, `category`, and implicit status (`active`, `known_not_covered`, `out_of_scope`, `retired`, `preview`). Control counts are derived at runtime by joining against the catalog — never duplicated here.

Used by: `stave-author services` command.

## deprecation-calendar.yaml

Engine version EOL dates, deprecated TLS policies, and superseded AWS artifacts. Consumed by the quarterly deprecation audit engine.

Update when AWS announces new deprecations or EOL dates.

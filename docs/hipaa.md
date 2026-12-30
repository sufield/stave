# HIPAA Compliance Evaluation

Stave evaluates infrastructure configurations against the technical
safeguards of the HIPAA Security Rule (§164.312) and some other paragraphs.
The `hipaa` pack is every control with a HIPAA mapping: **436 controls**.

It doesn't cover all of §164.312. These paragraphs have no control, so check
them in another way:

- §164.312(a)(2)(ii), emergency access procedure
- §164.312(c)(2), mechanism to authenticate ePHI
- §164.312(e)(2)(i), integrity controls for transmission

A mapped control doesn't prove that the paragraph is met. It finds one way
to miss it.

## Quick Start

```bash
# doctest:skip — requires an observations directory
# Evaluate observations against the HIPAA pack
stave apply --pack hipaa --observations ./observations

# JSON output for automation
stave apply --pack hipaa --observations ./observations --format json

# CI gating — any exit code but 0 stops the job
stave apply --pack hipaa --observations ./observations --quiet
```

Exit codes:
- `0` — no violation found, and every check was decided. It doesn't mean that
  the account is HIPAA compliant
- `2` — input or configuration error
- `3` — violations found
- `4` — internal error
- `5` — no violation found, but data is missing: some checks are undecided, or
  no control read an asset. Undecided is not a pass
- `6` — the attestation check failed
- `130` — interrupted

## Coverage

A control can count for more than one paragraph.

| Paragraph of §164.312 | Name | Controls |
|---|---|---|
| §164.312(a)(1) | Access control | 119 |
| §164.312(a)(2)(i) | Unique user identification | 14 |
| §164.312(a)(2)(ii) | Emergency access procedure | 0 |
| §164.312(a)(2)(iii) | Automatic logoff | 3 |
| §164.312(a)(2)(iv) | Encryption and decryption | 39 |
| §164.312(b) | Audit controls | 85 |
| §164.312(c)(1) | Integrity | 22 |
| §164.312(c)(2) | Mechanism to authenticate ePHI | 0 |
| §164.312(d) | Person or entity authentication | 28 |
| §164.312(e)(1) | Transmission security | 31 |
| §164.312(e)(2)(i) | Integrity controls | 0 |
| §164.312(e)(2)(ii) | Encryption | 17 |

| Other paragraph | Name | Controls |
|---|---|---|
| §164.308(a)(1)(ii)(A) | Risk analysis | 1 |
| §164.308(a)(1)(ii)(B) | Risk management | 4 |
| §164.308(a)(1)(ii)(D) | Information system activity review | 7 |
| §164.308(a)(4) | Information access management | 1 |
| §164.308(a)(4)(ii)(B) | Access authorization | 14 |
| §164.308(a)(5)(ii)(B) | Protection from malicious software | 3 |
| §164.308(a)(5)(ii)(D) | Password management | 6 |
| §164.308(a)(7) | Contingency plan | 21 |
| §164.308(a)(7)(ii)(A) | Data backup plan | 11 |
| §164.308(a)(7)(ii)(B) | Disaster recovery plan | 3 |
| §164.308(a)(8) | Evaluation | 2 |
| §164.310(d) | Device and media controls | 5 |
| §164.310(d)(2)(i) | Disposal | 7 |
| §164.316(b)(2) | Documentation: implementation specifications | 1 |
| §164.316(b)(2)(i) | Documentation: time limit | 7 |
| §164.400 | Breach notification | 1 |
| §164.502(b) | Minimum necessary | 1 |
| §164.502(e) | Business associates | 1 |
| §164.530(j) | Privacy rule documentation | 7 |

List the controls of the pack, and the fields each one reads:

```bash
stave plan --packs --format json | jq -r '.[] | select(.name == "hipaa") | .controls[]'
stave plan --pack hipaa
```

Names, severities and predicates are in the
[control reference](controls/reference.md).

## Services

Controls with this ID prefix, and the asset types most of them read. Another
38 prefixes have fewer than 10 controls each.

| Prefix | Asset types | Controls |
|---|---|---|
| `CTL.S3` | `aws_s3_access_point`, `aws_s3_bucket` | 53 |
| `CTL.IAM` | `aws_iam_password_policy`, `aws_iam_policy`, `aws_iam_role`, `aws_iam_user` | 33 |
| `CTL.VPC` | `aws_ec2_security_group`, `aws_vpc`, `aws_vpc_flow_log`, `aws_vpc_subnet` | 30 |
| `CTL.EC2` | `aws_dlm_policy`, `aws_ebs_snapshot`, `aws_ec2_account`, `aws_ec2_instance` | 27 |
| `CTL.RDS` | `aws_rds_cluster`, `aws_rds_instance`, `aws_rds_proxy`, `aws_rds_snapshot` | 26 |
| `CTL.COGNITO` | `aws_cognito_account`, `aws_cognito_app_client`, `aws_cognito_identity_pool`, `aws_cognito_user_pool` | 24 |
| `CTL.ELB` | `aws_elb`, `aws_elb_listener`, `aws_elb_target_group` | 20 |
| `CTL.LAMBDA` | `aws_cloudwatch_log_group`, `aws_lambda_function` | 20 |
| `CTL.CLOUDTRAIL` | `aws_cloudtrail_trail` | 19 |
| `CTL.BEDROCK` | `aws_bedrock_agent`, `aws_bedrock_agentcore_gateway`, `aws_bedrock_agentcore_runtime`, `aws_bedrock_knowledge_base` | 18 |
| `CTL.ECS` | `aws_ecs_cluster`, `aws_ecs_service`, `aws_ecs_task_definition`, `aws_ecs_task_definition_family` | 17 |
| `CTL.CONFIG` | `aws_config_account`, `aws_config_delivery_channel`, `aws_config_organization`, `aws_config_recorder` | 14 |
| `CTL.OPENSEARCH` | `aws_opensearch_domain` | 11 |
| `CTL.APIGATEWAY` | `aws_apigateway_authorizer`, `aws_apigateway_custom_domain`, `aws_apigateway_integration`, `aws_apigateway_rest_api` | 10 |
| `CTL.SAGEMAKER` | `aws_sagemaker_domain`, `aws_sagemaker_endpoint_config`, `aws_sagemaker_notebook_instance`, `aws_sagemaker_training_job` | 10 |

## Compound Risk Detection

Stave also reports compound chains: findings that together open an attack
path. They are in `chain_findings` of the JSON output.

## Acknowledged Exceptions

Legitimate configurations that intentionally fail controls can be
recorded as acknowledged risk with `stave exempt acknowledge`, then passed
to `stave apply --acknowledgment-file`. Acknowledged findings stay in the
output with status `SUPPRESSED`:

```bash
# doctest:skip — illustrative
stave exempt acknowledge \
  --control-id CTL.S3.PUBLIC.001 \
  --asset-id my-public-assets-bucket \
  --reason "CloudFront + OAI pattern — bucket is private to CloudFront" \
  --approver security-team@example.com \
  --expires 2027-03-28 \
  --compensating CTL.S3.ENCRYPT.001,CTL.S3.LOG.001

stave apply --pack hipaa --observations ./observations \
  --acknowledgment-file stave-acknowledgments.yaml
```

## Severity Levels

| Level | Meaning | SLA |
|---|---|---|
| CRITICAL | Immediate risk of ePHI exposure | Remediate before production use |
| HIGH | Significant compliance gap | Remediate within the current sprint |
| MEDIUM | Defense-in-depth gap | Remediate within the current quarter |
| LOW | Informational finding | Remediate when convenient |

## BAA

Stave evaluates technical controls only. A BAA with AWS is a contractual
prerequisite for HIPAA compliance that Stave cannot verify. The reports don't
repeat this.

## What Stave Does Not Decide

The controls mapped to administrative, physical and privacy paragraphs read
the configuration, such as backups or retention. The procedures behind them
are outside Stave's scope:

- **Administrative safeguards** (§164.308) — workforce training, security
  management processes, contingency planning procedures
- **Physical safeguards** (§164.310) — facility access controls, workstation
  security, device and media controls
- **Breach notification** (§164.400-414) — incident response workflows,
  notification lifecycles
- **Business Associate Agreements** — contractual requirements between
  covered entities and business associates

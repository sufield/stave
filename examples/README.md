# Examples

110 examples you can run on your machine. Find the scenario closest to
your goal, and adapt it.

The **Needs** column says what an example needs besides a built `stave`:

| Needs | Examples | What to do |
|-------|----------|------------|
| Stave alone | 46 | Run it now. These come first in every table |
| Another tool, such as Z3 or Docker | 26 | Install the tool first |
| `stave-reason` | 38 | You can't run it yet: `stave-reason` isn't published. You can still read it and, if it has fixtures, evaluate them with `stave apply` |

## Run one

```bash
make build                                      # in the stave/ folder
bash examples/s3-delegation-failure/run.sh      # an example with a run.sh
./stave apply --observations examples/s3-public-read-policy/fixtures/before/observations   # one with only fixtures
```

The scripts also use `jq`, and some use `python3`.

---

## I want to…

### Detect Public Exposure

| Example | Needs | What It Demonstrates |
|---|---|---|
| [public-bucket](public-bucket/) | Stave alone | S3 bucket with public read access — simplest starter example |
| [missing-pab](missing-pab/) | Stave alone | S3 bucket without Public Access Block — one policy change from exposure |
| [s3-public-read-policy](s3-public-read-policy/) | Stave alone | Public read via `Principal: "*"` bucket policy |
| [s3-public-list-policy](s3-public-list-policy/) | Stave alone | Public list policy enabling bucket enumeration |
| [s3-dotgit-readable](s3-dotgit-readable/) | Stave alone | Publicly readable `.git` prefix exposing source code |
| [s3-bucket-name-dangling](s3-bucket-name-dangling/) | Stave alone | Bucket-takeover via dangling bucket name |

### Track How Long Something Has Been Unsafe

| Example | Needs | What It Demonstrates |
|---|---|---|
| [duration](duration/) | Stave alone | Duration-based violation — bucket stays public across 3 snapshots over 9 days |
| [iam-cred-ttl-exceeded](iam-cred-ttl-exceeded/) | Stave alone | Credential TTL exceeded detection (no-expiry, exceeded, valid fixtures) |
| [meta-observation-stale](meta-observation-stale/) | Stave alone | Stale observation detection — are your snapshots fresh enough? |
| [staging-stale-endpoint](staging-stale-endpoint/) | `stave-reason` | Stale staging endpoint with environment-tag awareness |

### Find Privilege Escalation Paths

| Example | Needs | What It Demonstrates |
|---|---|---|
| [iam-21-privesc-5-patterns](iam-21-privesc-5-patterns/) | Stave alone | 21 IAM privilege escalation methods mapped to 5 Z3 proof patterns |
| [iam-overpermission-wildcard](iam-overpermission-wildcard/) | Stave alone | Lambda role with `s3:*` on `*` |
| [shadow-admin-detection](shadow-admin-detection/) | Stave alone | Role with readonly tag but admin-level permissions |
| [batch-escalation-chain](batch-escalation-chain/) | Soufflé, Z3 | Batch/ECS escalation — job author gets host network access |
| [iam-attach-user-policy-self](iam-attach-user-policy-self/) | `stave-reason` | Self-attach user policy (Rhino Technique #1) |
| [iam-autoscaling-privesc-bypass](iam-autoscaling-privesc-bypass/) | `stave-reason` | Auto Scaling privilege escalation bypassing deny policies |

### Trace Cross-Service Attack Chains

| Example | Needs | What It Demonstrates |
|---|---|---|
| [iam-multi-hop-trust](iam-multi-hop-trust/) | Stave alone | Multi-hop IAM trust chain traversal |
| [imds-ssrf-chain](imds-ssrf-chain/) | Stave alone | EC2 IMDS SSRF credential escalation |
| [shadow-ec2-lateral-movement](shadow-ec2-lateral-movement/) | Stave alone | EC2 lateral movement via shadow permissions |
| [ecs-ssrf-credential-theft](ecs-ssrf-credential-theft/) | Stave alone | ECS SSRF credential theft compound chain |
| [vpc-peering-exfiltration](vpc-peering-exfiltration/) | Stave alone | VPC peering data exfiltration chain |
| [cognito-self-register-to-aws-creds](cognito-self-register-to-aws-creds/) | Stave alone | Self-register → self-promote → AWS credentials chain |
| [agent-chain-sensitive-reach](agent-chain-sensitive-reach/) | Soufflé, Z3 | Agent role reaching sensitive resources via graph reachability |
| [iam-foothold-internet-reach](iam-foothold-internet-reach/) | Soufflé, Z3 | Internet-facing compute reaching sensitive resources |
| [sns-secrets-compound-chain](sns-secrets-compound-chain/) | `stave-reason` | SNS secrets cross-service compound chain |

### Audit S3 Data Governance

| Example | Needs | What It Demonstrates |
|---|---|---|
| [s3-broad-write-scope](s3-broad-write-scope/) | Stave alone | Broad write scope allowing unintended overwrites |
| [s3-delegation-failure](s3-delegation-failure/) | Stave alone | Vendor delegation failure — vendor can rewrite bucket policy |
| [scp-tag-authorization](scp-tag-authorization/) | Soufflé, Z3 | Tag-based authorization scheme completeness (4-layer check) |
| [s3-tenant-prefix-isolation](s3-tenant-prefix-isolation/) | `stave-reason` | Tenant prefix isolation failure in multi-tenant buckets |
| [s3-cross-account-replication-overperm](s3-cross-account-replication-overperm/) | `stave-reason` | Cross-account replication with over-broad permissions |

### Validate Identity & Authentication

| Example | Needs | What It Demonstrates |
|---|---|---|
| [cognito-presignup-ghost](cognito-presignup-ghost/) | Stave alone | Pre-sign-up ghost Lambda bypass end-to-end |
| [cognito-iteration1-ghosts](cognito-iteration1-ghosts/) | Stave alone | All 14 ghost controls plus compound invariants |
| [cognito-iteration2-unauth](cognito-iteration2-unauth/) | Stave alone | Identity pool unauthenticated access — anonymous AWS credentials |
| [cognito-iteration3-authbaseline](cognito-iteration3-authbaseline/) | Stave alone | Password policy and MFA authentication baseline |
| [cognito-iteration4-clientconfig](cognito-iteration4-clientconfig/) | Stave alone | App client OAuth flow, token, and callback URL configuration |
| [cognito-iteration5-authrole](cognito-iteration5-authrole/) | Stave alone | Identity pool authenticated role over-privilege |
| [cognito-iteration6-advsec](cognito-iteration6-advsec/) | Stave alone | Advanced security, verification, and custom domain controls |
| [cognito-iteration7-federation](cognito-iteration7-federation/) | Stave alone | Federation provider hygiene (SAML, OIDC, social) |
| [cognito-iteration8-monitoring](cognito-iteration8-monitoring/) | Stave alone | CloudWatch alarm and metric controls for Cognito |
| [cognito-iteration9-orphans](cognito-iteration9-orphans/) | Stave alone | Lifecycle and orphaned resource detection |
| [cognito-iteration10-tokenuicompliance](cognito-iteration10-tokenuicompliance/) | Stave alone | Token, hosted UI, resource servers, and compliance controls |
| [cognito-no-mfa-advanced-security](cognito-no-mfa-advanced-security/) | Stave alone | MFA plus advanced security gap detection |
| [cognito-advsec-tristate](cognito-advsec-tristate/) | Stave alone | Advanced Security feature tri-state (off, audit, enforced) |
| [cognito-ghost-identity](cognito-ghost-identity/) | Soufflé, Z3 | Ghost identity with privileges via external IdP without PreSignUp gate |
| [scim-provisioning-takeover](scim-provisioning-takeover/) | Soufflé, Z3 | SCIM provisioning takeover via public endpoint |

### Assess AI/ML Security

| Example | Needs | What It Demonstrates |
|---|---|---|
| [ai-shadow-and-ghosts](ai-shadow-and-ghosts/) | Stave alone | AI agent shadow identities and ghost permissions |
| [bedrock-agent-overpermissioned](bedrock-agent-overpermissioned/) | Stave alone | Bedrock agent with over-privileged execution role |
| [bedrock-agent-tool-phi](bedrock-agent-tool-phi/) | Stave alone | Bedrock agent tool access to PHI data |
| [bedrock-rag-phi-exposure](bedrock-rag-phi-exposure/) | Stave alone | RAG knowledge base exposing PHI via retrieval |
| [sagemaker-execution-role-overprivileged](sagemaker-execution-role-overprivileged/) | Stave alone | SageMaker execution role with excessive permissions |
| [sagemaker-notebook-prod-escape](sagemaker-notebook-prod-escape/) | Stave alone | SageMaker notebook escaping to production resources |
| [rag-retrieval-scope](rag-retrieval-scope/) | Soufflé, Z3 | Retrieval role reaching beyond declared knowledge base sources |
| [rag-retrieval-vs-embedding](rag-retrieval-vs-embedding/) | Soufflé, Z3 | Retrieval role broader than embedding role (permission set-difference) |

### Check Network & API Boundaries

| Example | Needs | What It Demonstrates |
|---|---|---|
| [alb-routing-nlb-bypass](alb-routing-nlb-bypass/) | Soufflé, Z3 | NLB bypassing ALB-layer security controls at Layer 4 |
| [alb-routing-path-equivalence](alb-routing-path-equivalence/) | Soufflé, Z3 | Multiple ALB paths to same backend with inconsistent security |
| [alb-routing-rule-shadow](alb-routing-rule-shadow/) | Soufflé, Z3 | ALB rule shadowing — higher-priority non-auth rule bypasses auth |
| [apigw-private-api-scoped-deny](apigw-private-api-scoped-deny/) | `stave-reason` | API Gateway private API scoped deny gap |

### Evaluate Compute Security

| Example | Needs | What It Demonstrates |
|---|---|---|
| [eks-aws-auth-template-injection](eks-aws-auth-template-injection/) | Stave alone | EKS aws-auth ConfigMap template injection |
| [eks-rbac-webhook-config-access](eks-rbac-webhook-config-access/) | Stave alone | EKS RBAC webhook config access |
| [microvm-authtoken-expiry](microvm-authtoken-expiry/) | Soufflé, Z3 | MicroVM auth-token expiration must be ≤ 30 minutes |
| [microvm-authtoken-portscope](microvm-authtoken-portscope/) | Soufflé, Z3 | MicroVM auth-token port scoping |
| [microvm-lambda-wildcard](microvm-lambda-wildcard/) | Soufflé, Z3 | `lambda:*` silently granting MicroVM actions |
| [microvm-observability-roles](microvm-observability-roles/) | Soufflé, Z3 | Production MicroVM must have execution and build roles |
| [microvm-shell-auth](microvm-shell-auth/) | Soufflé, Z3 | MicroVM shell authentication restriction |
| [microvm-shell-ingress](microvm-shell-ingress/) | Soufflé, Z3 | Production MicroVM must not have SHELL_INGRESS connector |
| [lambda-blast-radius](lambda-blast-radius/) | `stave-reason`, Soufflé | Lambda blast radius analysis via Datalog |
| [lambda-concurrency](lambda-concurrency/) | `stave-reason`, Soufflé | Lambda concurrency cascade analysis |
| [lambda-event-source](lambda-event-source/) | `stave-reason`, Soufflé | Lambda event source exposure analysis |
| [az-redundancy](az-redundancy/) | `stave-reason`, Soufflé | Availability zone redundancy analysis |

### Detect Defense Evasion

| Example | Needs | What It Demonstrates |
|---|---|---|
| [cloudtrail-stop-logging](cloudtrail-stop-logging/) | Stave alone | CloudTrail stop-logging detection (MITRE ATT&CK T1562.008) |

---

## Demos

Curated scenarios with Docker support. Good for learning without
an AWS account.

| Demo | Needs | What It Demonstrates |
|---|---|---|
| [demo-ai-security](demo-ai-security/) | Stave alone | AI agent with admin access while scanner says compliant. Skips Act 3 without `stave-reason` |
| [demo-capital-one](demo-capital-one/) | Docker | Capital One breach scenario reconstruction |
| [demo-s3-public-read](demo-s3-public-read/) | `stave-reason` | Public read via `Principal: "*"` bucket policy with PAB disabled |
| [demo-s3-acl-write](demo-s3-acl-write/) | `stave-reason` | ACL-based public write that policy-only scanners miss |
| [demo-s3-acl-escalation](demo-s3-acl-escalation/) | `stave-reason` | ACL grants enabling privilege escalation (WRITE_ACP, READ_ACP, FULL_CONTROL) |
| [demo-s3-data-governance](demo-s3-data-governance/) | `stave-reason` | Cascading governance failures: missing classification, lifecycle, MFA delete |
| [demo-s3-hipaa-compliance](demo-s3-hipaa-compliance/) | `stave-reason` | HIPAA multi-violation: no encryption, no logging, no versioning, no object lock |
| [demo-s3-tool-blind-spot](demo-s3-tool-blind-spot/) | `stave-reason` | Buckets that appear safe to tools relying on APIs the bucket policy denies |
| [demo-s3-upload-hardening](demo-s3-upload-hardening/) | `stave-reason` | Upload policies allowing prefix-scoped keys or unrestricted content types |

---

## Automate & Integrate

| Example | Needs | What It Demonstrates |
|---|---|---|
| [counterfactual-simulate](counterfactual-simulate/) | Stave alone | "What if I fixed these controls?" posture-score simulator |
| [compliance-evidence](compliance-evidence/) | Stave alone | Turns findings into compliance packets for auditors. Needs PyYAML or `uv` |
| [agents](agents/) | Steampipe, an LLM | Agent-driven Steampipe integration — collapses capture-to-finding pipeline to minutes |
| [lib/lab-metrics](lib/lab-metrics/) | Go | Load a CloudGoat lab's findings and display detection metrics using only `pkg/stave` |
| [duckdb-trends](duckdb-trends/) | DuckDB | Posture trends, churn and a 30-day forecast from `stave apply` JSON, in DuckDB SQL |
| [compatibility-check](compatibility-check/) | Z3 | Contradiction detection in requirements via SMT |

## Use Stave as a Go Library

| Example | Needs | What It Demonstrates |
|---|---|---|
| [apps/iam](apps/iam/) | Docker | A complete Go program — Steampipe collects IAM into SQLite, Stave finds the ways to become admin, prints the fix, and checks again that they are gone, on 31 vulnerable labs in Docker |
| [apps/ec2](apps/ec2/) | Docker | The same pipeline for EC2 — finds a public instance that leaks its role's keys through IMDSv1, prints the fix, and checks again that the attack chain is gone, in Docker |
| [apps/s3](apps/s3/) | Docker | The same pipeline for S3 — finds a bucket that anyone on the internet can read and list, prints the fix, and checks again that it is closed, in Docker |
| [lib/in-process](lib/in-process/) | Go | Run the full pipeline — validate, evaluate, score — in-process without shelling out to the CLI |

---

## Prove It With a Reasoning Engine

Use these when CEL detection isn't enough — you need to *prove*
an attack path exists, enumerate reachability, or quantify risk.

| Example | Needs | Engine | What It Demonstrates |
|---|---|---|---|
| [compare-engines](compare-engines/) | Stave alone | All | Multi-engine comparison harness across all fixtures. Alone, it compares only Stave; the other engines need `stave-reason` |
| [z3-public-exposure](z3-public-exposure/) | Go, Z3 | Z3 | Go program using Stave library, piping SMT-LIB into z3 |
| [apps/reason](apps/reason/) | Go, Z3, cvc5, Soufflé | Z3, cvc5, Soufflé | Three engines check 29 IAM escalation controls on saved snapshots, and must agree with each other and with Stave |
| [z3-overpermission-fixture](z3-overpermission-fixture/) | `stave-reason` | Z3 | First end-to-end SMT consumer proving export round-trips |
| [z3-compound-overperm-assumable](z3-compound-overperm-assumable/) | `stave-reason` | Z3 | First compound query: overpermission + assumable role |
| [z3-multi-hop-can-assume](z3-multi-hop-can-assume/) | `stave-reason` | Z3 | 1-to-3 hop sts:AssumeRole reachability with reciprocal trust |
| [z3-cognito-auth-chain](z3-cognito-auth-chain/) | `stave-reason` | Z3 | Registration gate as choke point in Cognito chain |
| [z3-cognito-unauth-chain](z3-cognito-unauth-chain/) | `stave-reason` | Z3 | First multi-fact cross-service chain query |
| [z3-bybit-tag-aware-compound](z3-bybit-tag-aware-compound/) | `stave-reason` | Z3 | Developer wildcard prefix-matching production-tagged bucket |
| [z3-rhino-pattern1-self-mutation](z3-rhino-pattern1-self-mutation/) | `stave-reason` | Z3 | Rhino Pattern 1 — self-mutation via compound query |
| [z3-rhino-pattern2-credential-creation](z3-rhino-pattern2-credential-creation/) | `stave-reason` | Z3 | Rhino Pattern 2 — credential creation/theft |
| [z3-rhino-pattern3-passrole-compute](z3-rhino-pattern3-passrole-compute/) | `stave-reason` | Z3 | Rhino Pattern 3 — compute + PassRole (3-asset compound) |
| [z3-rhino-pattern4-indirect-invoke](z3-rhino-pattern4-indirect-invoke/) | `stave-reason` | Z3 | Rhino Pattern 4 — indirect compute invocation |
| [z3-rhino-pattern5-trust-modification](z3-rhino-pattern5-trust-modification/) | `stave-reason` | Z3 | Rhino Pattern 5 — role trust modification |
| [souffle-reachability](souffle-reachability/) | `stave-reason` | Soufflé | Datalog reachability over JSONL fact export |
| [clingo-constraints](clingo-constraints/) | `stave-reason` | Clingo | ASP constraint enumeration over the fact set |
| [prolog-proof-trees](prolog-proof-trees/) | `stave-reason` | Prolog | SWI-Prolog reasoning with proof trees as output |
| [sat-control-regression](sat-control-regression/) | `stave-reason` | PySAT | Boolean compound-of-finding regression check |
| [tlaplus-temporal-safety](tlaplus-temporal-safety/) | `stave-reason` | TLA+ | State-space exploration over mutable configuration knobs |
| [prism-risk-prioritization](prism-risk-prioritization/) | `stave-reason` | PRISM | Probabilistic attack-path prioritization |
| [game-theory-cost](game-theory-cost/) | `stave-reason` | Game theory | Cost-to-compromise and remediation ROI ranking |
| [engines](engines/) | `stave-reason` | All | Five external reasoning engines consuming Stave's export |
| [explain](explain/) | `stave-reason` | SMT | Three human-readable translation layers around the solver |

---

## Flags Explained

| Flag | Purpose |
|------|---------|
| `--controls` | Directory containing YAML control definitions |
| `--observations` | Directory containing JSON observation snapshots |
| `--max-unsafe` | Maximum time a resource may remain unsafe before violation |
| `--eval-time` | Fixed timestamp for deterministic output |

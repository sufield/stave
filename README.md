# Stave

Open-source cloud configuration verifier. Proves your AWS
configuration is correct instead of searching for what's wrong. It works
offline without any credentials.

[![codecov](https://codecov.io/gh/sufield/stave/graph/badge.svg?token=OQ72PYGVPZ)](https://codecov.io/gh/sufield/stave)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/sufield/stave?quickstart=1)

[Documentation](docs/README.md) ·
[Control Reference](docs/controls/reference.md) ·
[Command Reference](docs/command-reference.md) ·
[How-to Guides](docs/how-to/README.md) ·
[Integrations](internal/integrations/README.md)

Stave decides and explains; it does not collect, remediate, track work,
score or count. See [Non-Goals](docs/ARCHITECTURE.md#non-goals).

## Install

```bash
go install github.com/sufield/stave/cmd/stave@latest
```

Or build from source:

```bash
git clone https://github.com/sufield/stave.git && cd stave && make build
```

### Setup with [mise](https://mise.jdx.dev/)

mise installs the exact Go and golangci-lint versions pinned in [`mise.toml`](mise.toml).

```bash
curl https://mise.run | sh
echo 'eval "$(~/.local/bin/mise activate zsh)"' >> ~/.zshrc && exec zsh

git clone https://github.com/sufield/stave.git && cd stave
mise install
make build
```

The second line activates mise in your shell, which puts the installed tools on your `PATH`;
without it, `make build` can't find Go. If your shell is bash, use `bash` and `~/.bashrc` in
place of `zsh` and `~/.zshrc`.

To build without editing your shell config, skip the activation line and run
`mise exec -- make build` instead of `make build`.

For zero-setup options, click **Open in GitHub Codespaces** above, or see [`stave-workspace/README.md`](stave-workspace/README.md) for Coder workspaces and Docker.

## Quick Start

Run these from a clone of this repo. No AWS account is needed: the sample
snapshots in [`examples/public-bucket`](examples/public-bucket) describe a
bucket that stays publicly readable for 24 hours.

```bash
# 1. Evaluate the sample against the built-in catalog (exit 3: violations found)
stave apply --observations examples/public-bucket/observations --max-unsafe 1h

# 2. See which fields the controls read, to plan your own snapshot
stave plan --observations examples/public-bucket/observations

# 3. Explain the control that fired
stave diagnose control CTL.S3.PUBLIC.001
```

**Then check one of your own S3 buckets.** With the AWS CLI, `jq` and read
access, it takes two commands. See [First S3 snapshot](docs/getting-started/first-s3-snapshot.md):

```bash
bash scripts/snapshot-s3-bucket.sh my-bucket
stave apply --observations my-snapshot --findings-only
```

For a whole account, capture a snapshot as shown below.

## Snapshots

Stave evaluates local JSON snapshots without using live APIs. Capture once,
evaluate anywhere offline, deterministic and auditable.

The contract and evaluation are always deterministic. The collection
method is your choice based on your risk posture:

| Profile | Capture path | LLM involved? | Details |
|---|---|---|---|
| Risk-averse / regulated | Bundled capture script, then a deterministic transform | No | [Capture guide](docs/transform/capture.md) |
| Pragmatic / local LLMs | LLM maps raw JSON to the contract, then deterministic eval | Local LLM only | [Extractor prompt](docs/extractor-prompt.md) |
| Stave contributors | LLM writes jq filters, team reviews them | Development tool | [Import methods](docs/getting-started/import-snapshots.md) |

### Your own AWS account

**1. Capture.** The bundled script makes read-only AWS CLI calls and writes
the raw JSON to `./my-snapshot/raw/`:

```bash
bash scripts/aws-snapshot.sh ./my-snapshot
```

Requires AWS CLI v2, `jq` and `SecurityAudit` credentials.
[Full IAM policy details →](docs/trust/collector-policy.md)

**2. Convert to obs.v0.1.** `stave apply` reads obs.v0.1 observations, not
raw AWS CLI JSON. The `transform` program from
[iam-lean](https://github.com/sufield/iam-lean) converts them; build it once
with [Lean 4](https://lean-lang.org/install/):

```bash
git clone https://github.com/sufield/iam-lean && (cd iam-lean && lake build transform)
iam-lean/.lake/build/bin/transform ./my-snapshot/raw ./my-snapshot/observations \
  --account-id 123456789012 --now 2026-05-01T11:00:00Z
```

The capture script ends by printing this command with your account ID and
time filled in. `transform` writes two snapshots an hour apart, starting at
`--now`, so set `--now` an hour before the capture.

**3. Evaluate:**

```bash
stave apply --observations ./my-snapshot/observations/
```

**4. Read your findings.**

> **What fields does a service need?** `stave plan --services iam`
> lists each control for those services, the asset type it applies to
> and the field it reads. `stave plan --observations ./my-snapshot/observations/`
> shows which controls can fire on a snapshot and which fields are missing.
>
> **Why snapshots?** Evaluation never calls AWS APIs. Your security
> data stays local. You can capture from one machine, evaluate on
> another, and diff across time.
> [How the snapshot model works →](docs/explanation/snapshot-model.md)
>
> **All capture methods:** Bundled script, Steampipe, AWS CLI + jq,
> LLM-assisted mapping, or any tool that produces `obs.v0.1` JSON.
> [Import methods →](docs/getting-started/import-snapshots.md)

### Onboarding skills (`internal/_skills/`)

Six executable skills guide you from install to real-environment evaluation. Each skill is a markdown file any AI coding agent (Claude Code, Cursor) can read and execute or you can follow manually.

| # | Skill | Time | AWS needed? |
|---|-------|------|-------------|
| 1 | [_setup](./internal/_skills/_setup/SKILL.md) | 5 min | No |
| 2 | [first-evaluation](./internal/_skills/first-evaluation/SKILL.md) | 10 min | No |
| 3 | [lab-validation](./internal/_skills/lab-validation/SKILL.md) | 30 min | Sandbox ($0) |
| 4 | [write-your-first-control](./internal/_skills/write-your-first-control/SKILL.md) | 20 min | No |
| 5 | [reasoning-engines](./internal/_skills/reasoning-engines/SKILL.md) | 30 min | No |
| 6 | [snapshot-your-account](./internal/_skills/snapshot-your-account/SKILL.md) | 30 min | Yes (read-only) |

## Why not a scanner?

CSPM tools scan for known-bad patterns. Stave verifies that
invariants hold. It is deterministic, reproducible and mathematically
grounded. It is a *verifier*, not scanner: proof, not heuristics.

Your AI agent has admin access. Your CSPM tool says you're compliant.

![AI Security Demo](docs/images/demo-ai-security.gif)

```bash
bash examples/demo-ai-security/run.sh
```

A Bedrock agent with broad Lambda invoke + no guardrail + a Lambda tool that reaches a PHI-tagged S3 bucket is the canonical AI compound failure mode: **every component-level check passes**.

- Encryption ✅
- VPC ✅
- Model allowlist ✅
- Public access blocked ✅

**The dashboard is green**. Stave's compound chains compose those individually-passing settings into the attack story they describe. agent → Lambda → S3 PHI without audit trail.

AI surface coverage spans [Bedrock](internal/controls/bedrock/) (agent, guardrail, model, logging) and [SageMaker](internal/controls/sagemaker/) (training, notebook, pipeline, endpoint) with compound chains across both. Every AI control maps to the OWASP Non-Human Identity (NHI) Top 10. See [`docs/compliance/owasp-nhi-top10.md`](docs/compliance/owasp-nhi-top10.md).

| | CSPM tools | Cloud configuration verifier |
|---|---|---|
| **Approach** | Search for known-bad patterns | Prove properties hold for all inputs |
| **Scope** | Check individual resources | Compute all paths through the relationship graph |
| **Method** | Sample and alert | Evaluate deterministically with a witness |
| **Access** | Require credentials + runtime access | Operate on an artifact, offline, credential-free |
| **Trust** | Findings you trust on faith | Findings you can independently re-derive |

Stave finds what your scanner cannot, the compound risks that exist in the relationships between individually-correct configurations.

## Non-Goals

Stave reads a snapshot, decides, and explains. It is:

- **Not a cloud collector.** No credentials, no cloud API calls. It reads
  `obs.v0.1` files that a collector and transform wrote.
- **Not a BI or trend database.** Output is rows; count, group and trend them
  in DuckDB or SQLite.
- **Not a ticketing or org-management system.** No tickets, teams or
  assignments.
- **Not a prose or executive report generator.** It explains one finding to
  one engineer; other reports are built from `out.v0.1`.
- **Never an actor.** It changes nothing: no remediation, no mutation.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#non-goals).

## Catalog at a glance

- **Built-in controls** across S3, IAM, VPC, EC2, RDS, Lambda, ECS, EKS, CloudTrail, KMS, OpenSearch, SageMaker, Bedrock, Cognito, and more.
- **Ghost-reference controls** — cross-inventory detection of pointers to deleted resources (IAM → role, agent → Lambda, CNAME → S3 bucket). Single-resource scanners can't see absence.
- **Compound chain definitions** — multi-step attack paths across identity, data, audit, and recovery surfaces, including AI agent identity (Bedrock + Lambda + S3 PHI, RAG → PHI, notebook → prod role).
- **Compliance profiles** — HIPAA, CIS AWS v3.0, SOC 2, PCI-DSS v4.0, NIST 800-53, FedRAMP, GDPR, FFIEC, ISO 27001, NIST CSF 2.0.

Current counts in [`docs/metrics.yaml`](docs/metrics.yaml).

## How Controls are Built

Every control in the catalog traces to a documented security failure such as 
HackerOne disclosures, public breach postmortems, AWS security
advisories, Mandiant/GTIG incident reports, and offensive tool
prerequisites extracted from Stratus Red Team, Pacu, and CloudFox
source code. Supply-side: exhaustive API surface diffing against
botocore response schemas, cross-cloud transposition from CIS
Azure/GCP benchmarks, and formal policy-semantics analysis grounded
in AWS's own Zelkova research.

## Contributing

See [CONTRIBUTING.md](docs/CONTRIBUTING.md) for setup, development workflow, and PR guidelines.

## License

[Apache License 2.0](LICENSE)

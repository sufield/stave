# Atlantis

Run stave as a post-plan safety check in Atlantis PR workflows.

## Prerequisites

- Ubuntu 24
- Atlantis server running (https://www.runatlantis.io/)
- Terraform project
- An extractor that writes obs.v0.1 observations from a plan
- stave binary available on the Atlantis server

## Install

Install stave on the Atlantis server:

```bash
git clone https://github.com/sufield/stave.git /tmp/stave
cd /tmp/stave && make build
sudo cp /tmp/stave/stave /usr/local/bin/
```

Install the post-plan hook and your extractor. Stave does not convert
Terraform plans; the extractor (yours) must write obs.v0.1 observations:

```bash
sudo cp /tmp/stave/contrib/atlantis/stave-post-plan.sh /usr/local/bin/stave-post-plan
sudo cp my-plan-extractor /usr/local/bin/    # $1 = plan file, $2 = observations dir
```

Add the stave check to your `atlantis.yaml`:

```yaml
version: 3
projects:
  - dir: .
    workflow: stave-check
workflows:
  stave-check:
    plan:
      steps:
        - init
        - plan
    post_plan:
      steps:
        - env:
            name: STAVE_EXTRACTOR
            value: /usr/local/bin/my-plan-extractor
        - run: stave-post-plan
```

The hook blocks the apply unless Stave exits 0: violations (3), data
gaps (5), errors (2/4), or a missing or failing extractor all block.

## Run

1. Open a pull request that modifies Terraform S3 resources
2. Atlantis runs `terraform plan` then the stave policy check
3. Unless Stave exits 0, Atlantis comments on the PR with the
   result and blocks the apply

## What you see

Atlantis posts a comment on the PR:

```
Policy Check — stave-check

Violations
----------
1. CTL.S3.PUBLIC.001
   No Public S3 Buckets
   Asset: my-public-bucket
   ...

Exit code 3 — violations found. Apply blocked.
```

Fix the Terraform config, push, and Atlantis re-runs the check.

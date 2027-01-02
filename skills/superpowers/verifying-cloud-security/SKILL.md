---
name: verifying-cloud-security
description: Check AWS, Microsoft 365 and Kubernetes configuration with Stave, with an exit code to check after every step
triggers:
  - cloud security
  - AWS security
  - IAM role
  - S3 bucket security
  - infrastructure verification
  - compliance check
  - HIPAA
  - CIS benchmark
  - security posture
  - misconfiguration
  - compound risk
  - attack path
  - configuration drift
requires:
  - stave (go install github.com/sufield/stave/cmd/stave@latest)
---

# Verifying Cloud Security

Announce: *"I'm using the verifying-cloud-security skill to verify this
infrastructure."*

## When to use this skill

- The task is about the configuration of cloud resources: *"is this safe?"*, *"what is
  misconfigured?"*, *"did the fix work?"*
- The task names a framework such as HIPAA, CIS, NIST 800-53, PCI DSS or SOC 2
- There is a configuration snapshot to review

To write a new control, use `stave:writing-stave-controls`. To read a new kind of data
from Steampipe, use `stave:writing-steampipe-mappings`.

## Prerequisites

```bash
go install github.com/sufield/stave/cmd/stave@latest
git clone https://github.com/sufield/stave && cd stave   # for the examples
stave --version
```

Stave reads files. It makes no network calls and needs no AWS credentials. Only the
tool that collects the snapshot needs them.

## Workflow

After each phase, check the exit code. Stop at the first one that is wrong.

### Phase 1: Find out what Stave checks

```bash
stave plan --services s3
stave plan --packs
```

The first lists each control for a service with the fields it reads. The second lists
the packs: compliance frameworks such as `hipaa`, and concerns such as `entropy`.

**Checkpoint 1:** exit 0, and the list has controls for your service.

### Phase 2: Get a snapshot

If you have one, skip to the lint step. Otherwise collect it:

- From AWS: follow `docs/transform/capture.md`. It uses the AWS CLI and the public
  [transform](https://github.com/sufield/transform) program.
- From Steampipe rows: use `stave:writing-steampipe-mappings`.

To try the rest without an account, use the one in `examples/public-bucket`:

```bash
OBS=examples/public-bucket/observations
```

Then check its format:

```bash
stave lint --observations "$OBS"
```

`observation-format.md` describes the format. An error names the file, the field and
the fix.

**Checkpoint 2:** exit 0, and the line `Checked:` counts your snapshots and assets.

### Phase 3: Evaluate

```bash
stave apply --observations "$OBS" --eval-time 2026-01-15T00:00:00Z \
    --include-atomic --format json > evaluation.json
echo "exit $?"
```

- **Always pass `--eval-time`.** Without it, Stave uses the clock, and the same snapshot
  can give another result tomorrow.
- **`--include-atomic`** lists every single finding. Without it, a report with attack
  chains can leave out the findings that the chains cover.

| Exit code | Meaning |
|---|---|
| 0 | No violations |
| 3 | Violations. This is a result, not an error |
| 5 | No violations, but not proven safe: data is missing, or an asset wasn't evaluated |
| 2 | Wrong input or flag |
| 4 | Internal error |

**Never report exit 5 as safe.** Say what is missing:

```bash
jq '{violations: (.findings | length), chains: (.chain_findings // [] | length),
     undecided: (.indeterminate // [] | length),
     not_evaluated: (.unevaluated_assets // [] | length)}' evaluation.json
jq '[.indeterminate[]? | {control: .control_id, asset: .asset_id, missing: .missing_fields}] | .[0:5]' evaluation.json
```

Read the chains first. A chain is several problems that make an attack path together,
so it matters more than one finding.

**Checkpoint 3:** exit 0, 3 or 5. For 5, your answer names the missing data.

### Phase 4: Prove that the fix worked

Collect again after the fix, into a second folder, and compare the two with the same
controls. Here the fix is made by hand in a copy of the example:

```bash
mkdir -p fixed
sed -e 's/"public_read": true/"public_read": false/' -e 's/"public_access_fully_blocked": false/"public_access_fully_blocked": true/' \
    -e 's/2026-01-02T/2026-01-10T/' "$OBS/2026-01-02T000000Z.json" > fixed/2026-01-10T000000Z.json
stave diff "$OBS" fixed --eval-time 2026-01-15T00:00:00Z > comparison.json
echo "exit $?"
jq '.summary' comparison.json
```

Exit 0 means that everything was seen and is fixed. 3 means that violations remain or are
new. 5 means that safety isn't proven, for example because an asset or a field is missing
from the new snapshot. Stave never counts a missing asset as fixed.

**Checkpoint 4:** exit 0, or your answer lists what remains.

### Phase 5: Block new problems in CI (optional)

```bash
stave ci baseline save --in evaluation.json --out baseline.json
stave ci gate --policy fail_on_new_violation --in evaluation.json --baseline baseline.json
```

Save the baseline once. In CI, make a new `evaluation.json` and run the gate: 0 is a
pass, 3 is a new violation, 5 is not proven. The example ends with 5, because its snapshot
lacks many fields.

## Key principles

- **Every step has an exit code.** If you can't state a check as an exit code or a count,
  it isn't a check yet.
- **Missing data is never a pass.** Report it as undecided.
- **Stave believes the snapshot.** It checks types, not whether a value is true. If a
  finding looks wrong, look at the value in the snapshot first.

## Supporting files

- `commands-reference.md`: the commands of this skill, with their exit codes
- `observation-format.md`: what a snapshot looks like, with a minimal example

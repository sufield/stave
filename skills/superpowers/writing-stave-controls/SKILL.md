---
name: writing-stave-controls
description: Write a new Stave control, tests first, and check it with lint and on sample snapshots
triggers:
  - write a control
  - new control
  - author a security control
  - CEL predicate
  - Stave control
  - control catalog
  - detect misconfiguration
  - add a check
requires:
  - stave (go install github.com/sufield/stave/cmd/stave@latest)
---

# Writing Stave Controls

Announce: *"I'm using the writing-stave-controls skill to author a new
control."*

## When to use this skill

- The task asks for a check that no built-in control has
- A known misconfiguration should be found in every snapshot from now on

To run existing controls, use `stave:verifying-cloud-security`.

## Prerequisites

```bash
go install github.com/sufield/stave/cmd/stave@latest
git clone https://github.com/sufield/stave && cd stave
```

## Workflow

### Phase 1: Say what is wrong, in one sentence

Name the exact state. Don't write "bad", "insecure" or "wrong". For example:

- *"An S3 bucket has the tag `data-classification=phi` and anyone can read it."*
- *"The trust policy of an IAM role allows `Principal: "*"` without a condition."*

If you can't write the sentence, you don't know yet what the control must find. Ask.

### Phase 2: Look for a control that does it already

```bash
grep -rliE 'public.*read' internal/controls/s3 --include='*.yaml'
stave plan --services s3
```

`internal/controls/` has one folder per service. If a control covers your sentence, stop
here. Otherwise read the closest one: it shows which fields to use.

The fields of an asset type are in its schema:

```bash
jq '.properties.storage.properties | keys' internal/schemas/observation/v1/asset-types/aws_s3_bucket.schema.json
```

**Checkpoint 1:** every field that your sentence needs is in the schema.

### Phase 3: Write the tests

Copy `control-template.yaml`, which is next to this file, into a new folder:

```bash
mkdir -p my-controls
cp skills/superpowers/writing-stave-controls/control-template.yaml my-controls/public-read.yaml
```

Fill in `tests:` first. Write at least these three:

| Case | Verdict |
|---|---|
| The unsafe state | `VIOLATION` |
| The same asset in the safe state | `PASS` |
| The same asset without the field | `INCONCLUSIVE` |

The third matters most. Missing data must never be a pass.

### Phase 4: Write the rule

Fill in `unsafe_predicate`. `all` means "and", `any` means "or", and both can be nested.

| Operators | |
|---|---|
| Compare | `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `contains` |
| Is it there? | `present`, `missing` |
| Lists | `list_empty`, `any_match` |
| Compare with another field | `neq_field`, `not_in_field`, `any_in_field`, `not_subset_of_field` |

`docs/stave-the-hard-way/04-predicates.md` explains them.

- **Use your own prefix in the ID**, such as `CTL.ACME.S3.PUBLICREAD.001`. Two controls with
  the same ID are an error.
- **One control, one problem.** Don't join unrelated problems with `any`: the finding
  wouldn't say which one it is.
- **`dsl_version: ctrl.v1.1.0`** makes `stave lint` strict. `internal/controls/MIGRATION.md`
  explains the versions.

### Phase 5: Lint

```bash
stave lint --in my-controls --kind control --strict
```

This checks the format, runs the tests and finds rules that can never match.
`CONTROL_TEST_VERDICT_MISMATCH` means that a test got another verdict than you wrote.

**Checkpoint 2:** exit 0, and the output counts your controls.

### Phase 6: Run it on a snapshot

```bash
stave apply --controls my-controls --observations examples/public-bucket/observations \
    --max-unsafe 1h --eval-time 2026-01-15T00:00:00Z
echo "exit $?"
```

Then run it on the same snapshot with the problem fixed:

```bash
mkdir -p safe
sed 's/"public_read": true/"public_read": false/' \
    examples/public-bucket/observations/2026-01-02T000000Z.json > safe/2026-01-02T000000Z.json
stave apply --controls my-controls --observations safe \
    --max-unsafe 1h --eval-time 2026-01-15T00:00:00Z
echo "exit $?"
```

**Checkpoint 3:** exit 3 for the first and 0 for the second. Both must hold.

`--controls my-controls` runs only your controls. Add `--controls builtin` to run the built-in
ones too.

### Phase 7: Contribute it (optional)

A control for everybody belongs in `internal/controls/<service>/`. Read "Adding Controls" in
`docs/CONTRIBUTING.md` first. Then:

```bash
make docs-controls   # write the reference page
make test
```

## Key principles

- **Tests first.** Without them you can't tell whether the rule does what you meant.
- **Severity is about the damage**, not about how hard the problem is to find.
- **The description is read by the person who has to fix it.** Say what the state is and what
  can happen. No marketing.

## Supporting files

- `control-template.yaml`: a control to fill in. It works as it is

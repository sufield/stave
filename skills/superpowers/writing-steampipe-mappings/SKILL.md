---
name: writing-steampipe-mappings
description: Turn the rows of a Steampipe table into a snapshot that Stave can evaluate, by writing a mapping file
triggers:
  - Steampipe mapping
  - collector mapping
  - connect a data source
  - observation transform
  - field map
requires:
  - stave (go install github.com/sufield/stave/cmd/stave@latest)
  - steampipe (brew install turbot/tap/steampipe)
  - python3 with PyYAML
---

# Writing Steampipe Mappings

Announce: *"I'm using the writing-steampipe-mappings skill to connect
this data source to Stave."*

## When to use this skill

- You have Steampipe, and the asset type has no file in `internal/contracts/steampipe/`
- A mapping exists, but it lacks a field that controls read

To evaluate a snapshot that you already have, use `stave:verifying-cloud-security`.

## Prerequisites

```bash
go install github.com/sufield/stave/cmd/stave@latest
git clone https://github.com/sufield/stave && cd stave
python3 -m pip install pyyaml
steampipe plugin install aws
```

## Workflow

### Phase 1: Is there a mapping already?

```bash
python3 examples/agents/stave_transform.py --list-transforms
```

An asset type that Stave has no controls for needs new controls first. This skill can't help
there.

### Phase 2: List the fields that controls read

```bash
stave plan --services s3 --format json |
    jq -r '.controls[] | select(.asset_type == "aws_s3_bucket") | .field' | sort | uniq -c | sort -rn
```

The fields at the top are read by the most controls. Map those first.

### Phase 3: List the columns that Steampipe has

```bash
steampipe query "select * from aws_s3_bucket limit 5" --output json > rows.json
jq 'if type == "object" then .rows else . end' rows.json > raw.json
jq '.[0]' raw.json
```

Some versions of Steampipe put the rows in an object under `rows`. The second line handles
both.

**Checkpoint 1:** `raw.json` is a list with at least one row.

### Phase 4: Write the mapping

Copy `mapping-template.yaml`, which is next to this file, to
`internal/contracts/steampipe/<asset_type>.yaml`. It is a list of operations, run from top to
bottom:

| Kind | What it does | Needs |
|---|---|---|
| `static` | Writes a fixed value | `value` |
| `field` | Copies a column | `column` |
| `extract` | Takes a value out of a JSON column | `column`, `json_path` |
| `computed` | `all` or `any` of values written before | `op`, `inputs` |

`internal/contracts/steampipe/README.md` explains each one.

- **Start with the `kind`** of the asset. Most controls read it.
- **Don't write a `default` for a security setting.** If the column is missing, Stave must see
  that the value is missing. `default: false` would be a claim that nobody checked. The same
  holds for `coerce: bool`, which turns an empty column into `false`.
- **Don't copy a column with the opposite meaning.** A column `enabled` is not
  `is_disabled`. Leave the field out.

### Phase 5: Make a snapshot and check it

```bash
python3 examples/agents/stave_transform.py --input raw.json \
    --asset-type aws_s3_bucket --output observations --validate
```

`--validate` runs `stave lint --strict`. It finds a wrong type. It doesn't find a wrong path:
a path that no schema has is allowed, and no control reads it. So compare your paths with the
list from phase 2.

**Checkpoint 2:** exit 0 and `validation passed`.

### Phase 6: Evaluate

```bash
stave plan --observations observations --format json |
    jq '[.missing_fields[] | select(.asset_type == "aws_s3_bucket") | .field] | unique'
stave apply --observations observations --services s3 --max-unsafe 0
echo "exit $?"
```

The first command lists what controls read and your mapping doesn't write yet. Those controls
are undecided.

**Checkpoint 3:** for an asset that you know is unsafe, the finding is there. For one that you
know is safe, it isn't. Compare a few values with the AWS console: Stave can't see a wrong
value.

## Supporting files

- `mapping-template.yaml`: a mapping to fill in, with all four kinds

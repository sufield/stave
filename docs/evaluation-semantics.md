---
title: "Evaluation Semantics"
sidebar_label: "Evaluation Semantics"
sidebar_position: 3
description: "Deterministic evaluation behavior, predicate matching rules, and output semantics."
---

# Evaluation Semantics

This covers how Stave evaluates controls over observations and how results
are produced.

## Determinism Model

Given the same:

- control files
- observation files
- CLI flags (including `--max-unsafe`)
- `--eval-time` value

Stave produces identical output.

`--eval-time` controls evaluation time for duration-based logic. For reproducible
CI runs, always set `--eval-time` explicitly.

## Snapshot Ordering

Observation snapshots are evaluated in ascending `captured_at` order. File
names never decide a result. When an asset is in several snapshots, the newest
one counts. When two snapshots of the same time describe an asset or identity
differently, Stave stops with exit 2.

- Duration checks use elapsed time across ordered snapshots.
- Recurrence checks count unsafe exposure windows in the configured window.

### Determinism details

- Without `--eval-time`, the CLI and the Go library measure durations up to the
  current time, so two runs of the same snapshots can differ. Always pass
  `--eval-time` in CI.
- Findings are sorted by control ID then asset ID.
- Output contains no floating-point fields (durations are emitted as integer
  hours), avoiding cross-platform float formatting differences.

## Timeline Semantics

Stave builds a per-asset timeline from the ordered snapshots. Two rules govern
how the timeline interprets state changes:

- **Absence is not evidence of safety.** When an asset is missing from a
  snapshot, no state transition occurs. An asset that was unsafe stays unsafe.
  This prevents false negatives when an asset temporarily disappears from
  observations.

  ```
  t0: bucket public=true  → unsafe
  t1: bucket absent       → unsafe (unchanged)
  t2: bucket public=true  → unsafe (exposure window continues)
  ```

- **Open exposure windows stay open.** An exposure window closes only on
  explicit evidence of safety (an observed unsafe→safe transition). A window
  still unsafe at the final snapshot remains open and is not treated as a
  completed, closed window.

### Assets missing from the newest snapshot

Stave can't tell a deleted asset from one that the newest snapshot doesn't
cover. So "not seen" means only that: nobody has seen a fix.

- `stave apply` keeps the finding and says when the asset was last seen
  (`asset_last_seen_at` on a finding, `unseen_assets` on a chain).
- `stave diff` and `stave ci baseline check` list it under `not_seen`, never
  under `remediated` or `resolved`. They end with exit 5, unless something is
  new (exit 3). For evaluation files, `--fail-on-new=false` only reports and
  ends with 0.
- `stave ci gate --policy fail_on_new_violation` doesn't pass either. It says how
  many baseline findings weren't seen and ends with exit 5. A chain of the baseline
  that is undecided, for any reason, also gives exit 5.

A chain can also stop firing because its resources no longer have the field that
links them, such as `account_id`. While its controls still fail, that isn't a
fix: it is listed as undecided, with the field in `missing_fields` (exit 5). If
the controls pass, the chain is fixed.

An asset is seen if it is in the newest file of its collector. Teams can share
a folder and collect at different times:

- The collector is `source_type`, `tool`, `provider` and `collected_by` in
  `generated_by`, as for `--assert-recent`. Files without `generated_by` count
  as one collector. Teams that use the same tool need a different
  `collected_by`.
- If several files of one collector have the newest time, they all count.
- If two collectors list an asset and only one has dropped it, it is seen.
- If a collector has stopped, its last file still counts, so its assets are
  seen as they were then. `--assert-recent` finds such a collector.

**If the asset is really gone:** check that in your cloud account, then collect
a complete snapshot into a new folder and run `stave apply` on that folder.
Keep the old folder as evidence. `stave diff` between the two keeps listing the
asset under `not_seen` (exit 5), because no snapshot can prove a deletion.

### Duration of the current exposure window

Unsafe duration is measured from the start of the **current** exposure
window, not the first-ever unsafe observation. A bucket that went unsafe, was
remediated, then went unsafe again reports the duration of the latest window.
The "why now" narrative reads "unsafe since &lt;current window start&gt;". Recurrence findings
do not carry a duration, because the first-to-last span would include
intervening safe periods.

## Decision Model

Each evaluated `(control, asset)` pair yields one decision row when
explain-all output is enabled.

Decision values:

- `VIOLATION`
- `PASS`
- `WITHIN_LIMIT`: the asset is unsafe now, but still inside the control's time limit
- `INCONCLUSIVE`
- `NOT_APPLICABLE`
- `SKIPPED`

The output summary aggregates violations and asset-level totals.

### Coverage, INCONCLUSIVE, and confidence

Stave tracks data-quality metrics per asset timeline — observation count, the
covered time span (first-seen to last-seen), and the largest gap between
consecutive observations. These gate certainty, never violations:

- **Duration controls:** when no violation is detected but the covered span is
  shorter than the `--max-unsafe` window (or a large observation gap leaves the
  window unverified), the decision is `INCONCLUSIVE` rather than `PASS`.
- **Recurrence controls:** when the covered span is shorter than the
  configured recurrence window, the decision is `INCONCLUSIVE`.

When a decision is not inconclusive, a separate **confidence** level is derived
from the largest observation gap relative to the required window:

- `high` — largest gap is at most 25% of the window
- `medium` — largest gap is at most 50% of the window
- `low` — largest gap exceeds 50% of the window

Confidence is independent of the decision: a `PASS` or `VIOLATION` can carry
`low` confidence when the supporting observations are sparse.

### Decision precedence

```
1. VIOLATION  (unsafe state with threshold exceeded)
2. INCONCLUSIVE  (insufficient coverage / large gaps)
3. PASS
```

`VIOLATION` always takes precedence over `INCONCLUSIVE`, so insufficient data
can never hide a confirmed security issue. The governing principle: never claim
safety when you only lack evidence of danger.

## Predicate Evaluation

Control predicates defined in `unsafe_predicate` are compiled to
[Common Expression Language](https://github.com/google/cel-spec)
expressions and evaluated by the `cel-go` runtime. This provides:

- Type-safe expression evaluation
- Thread-safe compiled program caching
- Deterministic results across platforms

The compilation pipeline:

1. YAML `unsafe_predicate` rules are parsed into `policy.UnsafePredicate`
2. The CEL compiler translates each predicate into a CEL expression
3. Compiled programs are cached by expression string for reuse
4. At evaluation time, asset properties are bound as CEL variables

### Logical Combinators

- `all`: logical AND — every rule must match for the predicate to be true
- `any`: logical OR — at least one rule must match

Nested combinators are supported (e.g., `any` containing `all` blocks).

### Field Lookup

Field references use dot-separated paths into asset properties:

```
properties.storage.access.public_read
```

The CEL environment resolves these paths against the flattened asset
property map at evaluation time.

### Parameterized Controls

Controls can reference dynamic values via `value_from_param`:

```yaml
unsafe_predicate:
  any:
    - field: properties.storage.tags.data-classification
      op: in
      value_from_param: sensitive_classifications
params:
  sensitive_classifications:
    - phi
    - pii
```

Parameters are resolved from the control's `params` map before CEL
compilation.

### Semantic Aliases

Common predicate patterns are available as named aliases (e.g.,
`s3.is_public_readable`, `s3.has_full_control_public`). Aliases expand to
full `unsafe_predicate` blocks at load time. The available aliases are defined in
`internal/adapters/predicate/semantic_aliases.go`.

## Predicate Operator Reference

Supported operators in `ctrl.v1`:

| Operator | Description |
|----------|-------------|
| `eq` | Equal (exact match) |
| `ne` | Not equal |
| `gt` | Greater than |
| `lt` | Less than |
| `gte` | Greater than or equal |
| `lte` | Less than or equal |
| `in` | Value is in a list |
| `missing` | Field does not exist |
| `present` | Field exists |
| `contains` | String/list contains value |
| `any_match` | Any element in list matches |
| `neq_field` | Not equal to another field's value |
| `not_in_field` | Value not in another field's list |
| `list_empty` | List field is empty |
| `not_subset_of_field` | Not a subset of another field's list |
| `any_in_field` | List field has at least one element also in another field's list (complement of `not_subset_of_field`) |

## Missing-Field Semantics

**Missing data is normally undecided, not a pass.** When a control needs a field that the snapshot
doesn't have, Stave can't say the asset is safe or unsafe. It reports
`INDETERMINATE` and names the missing field. The exceptions are listed below.

`stave apply` puts these results in `indeterminate` and exits 5 when there are
no findings. A field with the value `null` counts as "collected, but empty", so
some operators can decide on it.

### What each operator does

The rule is the only one in the control, and the control names the asset type
in `applicable_asset_types`:

| Operator | Field is absent | Field is null |
|----------|-----------------|---------------|
| `eq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`, `any_match`, `not_subset_of_field`, `any_in_field` | INDETERMINATE | INDETERMINATE |
| `ne`, `list_empty`, `neq_field`, `not_in_field` | INDETERMINATE | VIOLATION |
| `missing: true`, `present: false` | VIOLATION | VIOLATION |
| `missing: false`, `present: true` | PASS | PASS |

`missing` and `present` ask whether the field is there, so absence is their
answer, not a gap.

The `*_field` operators compare with a second field. It counts too:

| Operator | Other field is absent | Other field is null |
|----------|-----------------------|---------------------|
| `neq_field` | INDETERMINATE | VIOLATION |
| `not_in_field`, `not_subset_of_field`, `any_in_field` | INDETERMINATE | INDETERMINATE |

An empty list settles `not_subset_of_field` and `any_in_field`: it has nothing to
compare, so they pass.

`any_match` checks each item in the same way. One item that matches is a
`VIOLATION`. When none matches, but an item lacks a field that could make it match,
the result is `INDETERMINATE`, and the report names the field as `rules[].cidr`.

`any_match` on `identities` works the same way. `identities` is a list of the
snapshot, not of the asset. Without the list, or when an identity lacks a field that
could make it match, the result is `INDETERMINATE`. An empty list means that there
are none, so the rule doesn't match.

### How `all` and `any` combine

An undecided rule matters only when it could change the result:

| Block | The other rule matches | The other rule doesn't match |
|-------|------------------------|------------------------------|
| `all` | INDETERMINATE | PASS |
| `any` | VIOLATION | INDETERMINATE |

In an `all` block, one rule that doesn't match settles it: the asset can't be
unsafe, whatever the missing field holds. In an `any` block, one rule that
matches settles it: the asset is unsafe. Otherwise the block stays undecided,
and nested blocks follow the same rules.

### When absence itself is unsafe

Say so with `missing`, in an `any` block:

```yaml
any:
  - field: properties.storage.encryption.algorithm
    op: missing
    value: true
  - field: properties.storage.encryption.algorithm
    op: ne
    value: aws:kms
```

An absent field is now a `VIOLATION`. Do this only when the collector always
writes the field, because Stave can't tell "not configured" from "not
collected".

The opposite doesn't work. Adding `present: true` next to a comparison of the
same field does not turn a missing field into a pass: the result is still
`INDETERMINATE`.

### Exceptions: where missing data still passes

Check these when you write a control:

- **A control without `applicable_asset_types` reports fewer gaps**, because it
  doesn't claim that every asset has its fields. When the asset doesn't have
  even the first part of the path (`storage` in `properties.storage.x`),
  comparisons other than `ne` and `list_empty` pass. When it does:

  | Operator, no asset type named | Field is absent | Field is null |
  |-------------------------------|-----------------|---------------|
  | `gt`, `gte`, `lt`, `lte`, `any_match` | INDETERMINATE | INDETERMINATE |
  | `eq`, `in`, `contains` | INDETERMINATE | PASS |
  | `ne`, `list_empty`, `neq_field`, `not_in_field` | INDETERMINATE | VIOLATION |
  | `not_subset_of_field`, `any_in_field` | INDETERMINATE | INDETERMINATE |
  | `missing: true`, `present: false` | VIOLATION | VIOLATION |
  | `missing: false`, `present: true` | PASS | PASS |

  Name the asset types in every control you write.

These built-in controls can pass because of an exception:

| Exception | Built-in controls it can affect | Why |
|-----------|---------------------------------|-----|
| `*_field` | None | `CTL.IAM.POLICY.SERVICEWILDCARD.001` and `CTL.S3.ACCESS.001` use these operators, but compare with a list in their own `params`, not with a second field. |
| no asset type | `CTL.EXPOSURE.ANON.001`, `CTL.EXPOSURE.ANON.002`, `CTL.EXPOSURE.ANON.003`, `CTL.EXPOSURE.ANON.004`, `CTL.EXPOSURE.ANON.PARTIAL.001`, `CTL.EXPOSURE.EXFIL.001`, `CTL.EXPOSURE.EXFIL.002`, `CTL.EXPOSURE.SOVEREIGNTY.001` | They pass on an asset without `properties.reachability`. |

Marker controls (`type: marker`) only feed chains and never report gaps.

`TestMissingFieldDoc` in `pkg/stave` checks every row of these tables, so they
describe what Stave does. `TestMissingFieldDocControls` checks the list of
built-in controls against the catalog.

## Output Contract Version

Evaluation output uses schema version `out.v0.1` in the `schema_version`
field.

See:

- [Output Schema](https://www.systeminvariant.dev/docs/reference/schema-out)
- [Observation Contract](contract/README.md)
- [Control Schema](https://www.systeminvariant.dev/docs/reference/schema-ctrl)

---
title: "Output Contract"
sidebar_label: "Output Contract"
description: "What the out.v0.1 assessment document means, and what counts as a breaking change."
---

# Output Contract (`out.v0.1`)

`stave apply --format json` writes one assessment document. Its schema is
[`internal/schemas/output/v1/output.schema.json`](../../internal/schemas/output/v1/output.schema.json);
each entry of `findings` and `marker_findings` follows
[`finding/v1/finding.schema.json`](../../internal/schemas/finding/v1/finding.schema.json)
(`$ref: urn:stave:schema:finding:v1`). Every field Stave writes is declared
there with its type; a test fails when Stave emits a field the schema does
not declare. Build downstream tools (reports, tickets, trends) on these two
files, not on Stave's Go types.

## Findings: single-control and compound

- `findings` lists single-control findings: one control failing on one asset.
- `chain_findings` lists compound findings: several failing controls that
  together form an attack path. Each has a `finding_id` that stays the same
  across runs and with or without `--include-atomic`.
- **Without `--include-atomic`**, when any chain fires, `findings` lists only
  the single-control findings that are not part of a chain, and is often
  empty. With no chains, every single-control finding is listed.
- **With `--include-atomic`** and no filter flag, the lists below are there even when they
  are empty, so that a program can tell "none" from "not saved": `risk_signals`,
  `indeterminate`, `unevaluated_assets`, `unlisted_kinds`, `unread_policies`,
  `marker_findings`, `chain_findings`, `unchecked_chains`, `issues` and
  `exempted_assets`. Otherwise an empty list is left out.
- **With `--include-atomic`**, `findings` lists every single-control finding,
  and each compound finding carries `member_evidence`.

Anything that compares runs (`stave ci baseline`, `stave ci gate --policy
fail_on_new_violation`, `stave diff`) needs every finding listed: produce its
input with `--include-atomic`. A compound-only file is refused with exit 2.

## Assets missing from the newest snapshot

- `asset_last_seen_at` (on a finding) and `unseen_assets` (on a chain) are
  present only when an asset is missing from the newest snapshot. See
  [what "not seen" means](../evaluation-semantics.md#assets-missing-from-the-newest-snapshot).
- `assets` lists every asset with `last_seen_at`, and `not_seen: true` when its
  collector's newest snapshot lacks it. It is present with `--include-atomic`.
  `stave diff` on two files and `stave ci baseline check` need it to tell a
  fixed asset from a missing one.

## Saved chain rules

`chain_rules` lists when each chain fires: its controls, how many must fail, which are
required, and how it joins its resources. It has the chains that fired, and those that
would have if their failing resources belonged together. It is present with
`--include-atomic`, and `stave ci baseline save` keeps it for the chains of the baseline.

`stave diff` on two files and `stave ci baseline check` use it for a chain that is gone:

- By its saved rule, the chain no longer holds, or its resources no longer belong
  together: it is `resolved`.
- Its controls still fail, but the rule changed or no longer exists: it is `undecided`,
  with a `reason`.
- The file is from an older version, without the rule: the chain is `undecided` while
  two or more of its saved controls still fail, or the only one. Some chains that were
  really fixed look like this too. Run `stave apply` again and save the result, and the
  next comparison is exact.

A chain with a new ID is the same chain, neither resolved nor new.

## `status`

| Status | Meaning | Exit |
|--------|---------|------|
| `NON_COMPLIANT` | An active finding (single-control or compound) | 3 |
| `INCONCLUSIVE` | No violation, but safety is not proven: some checks are in `indeterminate` or some assets are in `unevaluated_assets` | 5 |
| `AT_RISK` | Everything decided and passing, but an unsafe duration is close to its limit | 0 |
| `COMPLIANT` | Every check of every asset was decided and none failed | 0 |

The first that applies wins. Every finding names an asset that is in the
input; Stave refuses to write output that breaks this (exit 4).

## `atomic_findings_omitted`

`true` when `findings` leaves out the single-control findings behind the
listed compound findings (`stave apply` without `--include-atomic`). Such a
file can show `findings: []` while chains fired: read `chain_findings` too,
not only `findings`, to decide whether anything failed. `violations_omitted` is
the number of findings left out.

The output carries no counts. Count the lists yourself, for example with
`jq '(.findings | length) + (.chain_findings // [] | length)'` or DuckDB's
`len(findings)`.

## `violations_omitted`, `indeterminate_omitted`, `unchecked_chains_omitted`

How many results the report leaves out. Each is there only when it isn't zero.

| Field | Counts | Left out by |
|-------|--------|-------------|
| `violations_omitted` | active single-control findings | `--indeterminate-only`; a run with chains but without `--include-atomic` |
| `indeterminate_omitted` | entries of `indeterminate` | `--findings-only` |
| `unchecked_chains_omitted` | entries of `unchecked_chains` | `--findings-only` |

What reads a saved report uses them:

- `stave ci gate`, `stave ci baseline`, `stave diff` and `LoadAssessment` in the Go
  library refuse a file made with `--indeterminate-only` or `--findings-only` (exit 2).
- A file without `--include-atomic` that lists chains is no filtered file:
  `stave ci gate --policy fail_on_any_violation` fails on the chains. What compares
  findings refuses it (exit 2), because the findings behind the chains would look fixed.

SARIF has the same numbers in `runs[0].properties`, and the text says `Left out of
this report`.

Reports from before these fields don't say what they leave out. Such a file is refused
when its `status` shows it: `NON_COMPLIANT` without any violation in the file, or
`INCONCLUSIVE` without anything undecided. **One case can't be recognized:** a report
made with `--findings-only` that also has violations. The gate fails on those, but
`fail_on_new_violation` can pass although undecided results were left out. Make such
reports again with this version.

## `scope`

Which controls didn't run, and the flags that left them out: `--pack`, `--services`,
`--exclude-controls` and `--exclude-lifecycle`. When every control of
`--controls` ran, `controls_not_run` is 0 with `--include-atomic`, and otherwise `scope` is
absent. SARIF has it in `runs[0].properties`.

| Field | Meaning |
|-------|---------|
| `controls_not_run` | How many controls didn't run |
| `not_run` | Their IDs, only with `--include-atomic` |
| `packs`, `services`, `excluded_controls`, `excluded_lifecycles` | The values of the flags |

Such a report can pass the gate, but the gate says what wasn't checked: in the text
under `Not checked`, in its JSON under `not_checked`. It also says so when the run had
only your own `--controls` and not the built-in ones. `stave diff` and
`stave ci baseline check` list a finding whose control didn't run under `undecided`, not
under `resolved` (exit 5). They can't do that for a run with other `--controls` folders:
use the same folders for both. Reports from before this field don't say what didn't run.

## `indeterminate`

Checks that could not be completed because the snapshot lacks fields the
control reads (`missing_fields`). An indeterminate result is not a pass: if
there are no violations but some results are indeterminate (or some assets
were not evaluated), the verdict is "safety not proven".

A check is indeterminate when its answer depends on data the snapshot does
not have. A field that is absent or `null` counts as unknown; if the
control's predicate could still be true depending on that field, the check
is listed here instead of passing. A pass that holds whatever the field
contains (another condition of an `all` block is already false) is a pass.
`op: missing` and a `present` check on its own decide on absence by design;
a `present` check that only guards a comparison of the same field does not.
Only controls that name the asset's type in `applicable_asset_types` report
these gaps.

A check is also indeterminate when it ran but could not decide. Such an
entry has `gap_cause: inconclusive`, an empty `missing_fields` and a
`reason`. The common case is time coverage for duration and recurrence
controls: the snapshots must span the control's window, and no gap between
snapshots may be longer than that window, because a longer gap could hide an
exposure that outlasts it. A control with a zero window (any exposure
violates at once) has no coverage requirement.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No violations, nothing indeterminate |
| 2 | Invalid input |
| 3 | Violations (single-control or compound) |
| 4 | Internal error |
| 5 | No violations, but results are indeterminate or assets were not evaluated |

See [Output Formats](../reference/output-formats.md#exit-codes) for the full list.

## Compatibility

Readers must accept fields they do not know: the schema allows them, so a
document from a newer Stave still validates against an older schema.

These are **not** breaking changes:

- adding a field;
- adding a value to a field documented as open-ended (for example a new
  attack stage or `gap_cause`).

These **are** breaking changes, and need a new `schema_version`:

- removing or renaming a field;
- changing a field's type or meaning;
- making an optional field required;
- changing what `findings`, `chain_findings` or `indeterminate` list, or
  what an exit code means.

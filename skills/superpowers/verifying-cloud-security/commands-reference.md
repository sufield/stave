# Commands Reference

The commands that the `verifying-cloud-security` skill uses. `stave <command> --help` has
every flag.

Any command can also end with 2 (wrong input) or 4 (internal error).

| Command | What it does | Exit codes |
|---|---|---|
| `stave plan --services s3` | The controls for a service, and the fields they read | 0 |
| `stave plan --packs` | The packs: frameworks and concerns | 0 |
| `stave plan --observations <dir>` | Which controls and chains can run on this snapshot, and the missing fields | 0 |
| `stave lint --observations <dir>` | Check the format of a folder of snapshots | 0 valid |
| `stave lint --in <file> --kind observation` | Check one file. It doesn't count assets, so an empty snapshot passes too | 0 valid |
| `stave apply --observations <dir>` | Evaluate the controls and chains | 0 none, 3 violations, 5 not proven |
| `stave diff <before> <after>` | Compare two snapshot folders, or two reports | 0 clean, 3 violations, 5 not proven |
| `stave diff --drift <old.json> <new.json>` | What changed between two snapshots, without evaluating them | 0 |
| `stave ci baseline save --in <report>` | Save the findings of a report as accepted | 0 |
| `stave ci baseline check --in <report> --baseline <file>` | Compare a report with the baseline, and list the differences | 0 none, 3 new, 5 not proven |
| `stave ci gate --policy fail_on_new_violation --in <report> --baseline <file>` | The same answer as a pass or fail | 0 pass, 3 new, 5 not proven |

## Flags of `stave apply`

- `--eval-time <RFC3339>`: the time to evaluate at. Always pass it.
- `--max-unsafe <duration>`: how long an asset may stay unsafe before it is a violation.
  The default is 168h, so a new problem is at first only a risk signal. `0` allows no time.
- `--include-atomic`: list every finding, also those that a chain covers. Reports for
  `stave diff` and `stave ci` need it.
- `--services s3,iam` or `--pack hipaa`: run fewer controls. The report says what didn't run.
- `--sanitize`: replace ARNs and names, to share the report.

## Lists in the JSON report

| Field | Content |
|---|---|
| `findings` | Violations |
| `chain_findings` | Problems that make an attack path together |
| `risk_signals` | Assets near or past their time limit |
| `indeterminate` | Controls that couldn't decide, with the missing fields |
| `unevaluated_assets` | Assets that no control evaluated |
| `marker_findings` | Facts that only chains use. They aren't violations |

## Facts for a solver

The command line doesn't write facts. A Go program can get them with `ExtractFacts` of
`github.com/sufield/stave/pkg/stave`. Programs that write queries for Z3 are in
`examples/*/smtprove`, for example:

```bash
go run ./examples/s3-public-read-policy/smtprove | z3 -in
```

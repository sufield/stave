# CLI persona map

Every command and subcommand the `stave` binary registers, assigned to one
persona. `cmd/persona_map_test.go` (`TestCoreCommandSet`) reads this table:
every registered command must have a row, and the core rows must match the
core list in the test. A new command has to declare its persona here.

| Persona | Who |
|---|---|
| core | Cloud-security engineer: evaluate a snapshot, understand a finding, gate CI |
| grc | Compliance auditor, CISO: frameworks, evidence, posture reports: `projects/stave-grc`, not this binary |
| author | Writes and maintains controls, the catalog and templates: `projects/stave-author`, not this binary |
| collect | Builds or runs the snapshot collector: `projects/stave-collect`, not this binary |
| reason | Feeds external reasoning engines and graph tools: `projects/stave-reason`, not this binary |

Rows marked "(decision)" were settled by the project owner when the map was
reviewed.

Built from `stave __complete`: 34 commands, all core. Core top-level commands: 16. The other personas' commands moved to their own tools: `stave-collect`, `stave-reason`, `stave-author` and `stave-grc` under `projects/`.

| Command | Help text | Persona | Reason |
|---|---|---|---|
| `apply` | Run control evaluation after plan checks pass | core | Evaluate: runs the catalog against a snapshot |
| `bisect` | Find when a control was first violated | core | Understand: when a control was first violated across snapshots |
| `capabilities` | Print supported input types and version constraints | core | Utility: supported input types and versions for apply |
| `ci` | CI/CD policy and baseline commands | core | Gate: fails the build on findings |
| `ci baseline` | Manage baseline findings for fail-on-new CI workflows | core | Gate: fail only on new findings |
| `ci baseline check` | Compare evaluation findings against baseline and detect new findings | core | Gate: fail only on new findings |
| `ci baseline save` | Save evaluation findings as baseline | core | Gate: fail only on new findings |
| `ci gate` | Enforce CI failure policy modes from config or flags | core | Gate: fails the build on findings |
| `diagnose` | Diagnose evaluation inputs and results | core | Understand: why one finding fired on one asset |
| `diagnose explain` | Generate guided remediation playbook for a finding | core | Understand: remediation steps for one finding |
| `diagnose finding` | Deep-dive analysis of a single finding | core | Understand: why one finding fired on one asset |
| `diagnose report` | Generate a plain-text report from evaluation output | core | Understand: plain-text summary of what apply found (decision) |
| `diagnose trace` | Trace predicate evaluation for a single control against a single asset | core | Understand: why one finding fired on one asset |
| `diff` | Compare a before and an after: resolved, remaining and new findings | core | Gate: resolved and new findings between a before and an after |
| `exempt` | Manage risk acceptances (acknowledgments, exceptions, exemptions) | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt acknowledge` | Add a formal risk acceptance | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt asset` | Add a scope exclusion (exemption) | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt except` | Add an operational suppression | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt lint` | Lint the acceptance file | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt list` | List all active risk acceptances | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt remove` | Mark an acknowledgment as revoked | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `explain` | Explain how a control evaluates and which fields it needs | core | Understand: how a control evaluates and which fields it reads |
| `fingerprint` | Policy fingerprint diagnostics | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `fingerprint explain` | Show the policy fingerprint preimage and diagnosis | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `lint` | Lint inputs without evaluation | core | Evaluate: schema-checks inputs before apply |
| `pack` | Concern packs — named control groupings and their data requirements | core | Evaluate: packs select what apply --pack runs (decision) |
| `pack list` | List available concern packs and their control counts | core | Evaluate: choosing a pack for apply --pack (decision) |
| `plan` | Preview which controls will evaluate, by service and severity | core | Evaluate: previews which controls will run before apply |
| `readiness` | Report what Stave can/can't evaluate given the supplied observations | core | Understand: what the supplied observations can and cannot evaluate (data gaps, exit 5) |
| `search` | Find catalog entries matching a free-form intent | core | Understand: find the control for a concern before or after apply (decision) |
| `snapshot` | Snapshot inspection commands | core | Understand: which asset properties changed between two snapshots (decision) |
| `snapshot compare` | Compare two explicit snapshot files | core | Understand: which asset properties changed between two snapshots (decision) |
| `snapshot diff` | Compare the latest two observation snapshots | core | Understand: which asset properties changed between two snapshots (decision) |
| `version` | Print version and environment state | core | Utility every binary keeps |

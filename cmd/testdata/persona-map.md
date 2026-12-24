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

Built from `stave __complete`: 23 commands, all core. Core top-level commands: 9. The other personas' commands moved to their own tools: `stave-collect`, `stave-reason`, `stave-author` and `stave-grc` under `projects/`.

| Command | Help text | Persona | Reason |
|---|---|---|---|
| `apply` | Run control evaluation after plan checks pass | core | Evaluate: runs the catalog against a snapshot |
| `ci` | CI/CD policy and baseline commands | core | Gate: fails the build on findings |
| `ci baseline` | Manage baseline findings for fail-on-new CI workflows | core | Gate: fail only on new findings |
| `ci baseline check` | Compare evaluation findings against baseline and detect new findings | core | Gate: fail only on new findings |
| `ci baseline save` | Save evaluation findings as baseline | core | Gate: fail only on new findings |
| `ci gate` | Enforce CI failure policy modes from config or flags | core | Gate: fails the build on findings |
| `diagnose` | Diagnose evaluation inputs and results | core | Understand: why one finding fired on one asset |
| `diagnose finding` | Deep-dive analysis of a single finding | core | Understand: why one finding fired on one asset |
| `diagnose trace` | Trace predicate evaluation for a single control against a single asset | core | Understand: why one finding fired on one asset |
| `diagnose control` | Explain how a control evaluates and which fields it needs | core | Understand: how a control evaluates and which fields it reads |
| `diagnose bisect` | Find when a control was first violated | core | Understand: when a control was first violated across snapshots |
| `diagnose fingerprint` | Show the policy fingerprint preimage and diagnosis | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `diff` | Compare a before and an after: resolved, remaining and new findings | core | Gate: resolved and new findings between a before and an after; --drift: which asset properties changed between two snapshots (decision) |
| `exempt` | Manage risk acceptances (acknowledgments, exceptions, exemptions) | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt acknowledge` | Add a formal risk acceptance | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt asset` | Add a scope exclusion (exemption) | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt except` | Add an operational suppression | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt list` | List all active risk acceptances | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt remove` | Mark an acknowledgment as revoked | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `lint` | Lint inputs without evaluation | core | Evaluate: schema-checks inputs before apply; --exempt-file checks the acceptance file apply reads |
| `plan` | Preview coverage: which controls can evaluate, before or after collection | core | Evaluate: previews which controls will run before apply; with --observations, what the collected data can and cannot evaluate; --packs lists the packs apply --pack takes (decision) |
| `version` | Print version and environment state | core | Utility every binary keeps; --capabilities prints the supported input types and versions for apply |

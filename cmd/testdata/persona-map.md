# CLI persona map

Every command and subcommand the `stave` binary registers, assigned to one
persona. `cmd/persona_map_test.go` (`TestCoreCommandSet`) reads this table:
every registered command must have a row, and the core rows must match the
core list in the test. A new command has to declare its persona here.

| Persona | Who |
|---|---|
| core | Cloud-security engineer: evaluate a snapshot, understand a finding, gate CI |
| grc | Compliance auditor, CISO: frameworks, evidence, posture reports |
| author | Writes and maintains controls, the catalog and templates: `projects/stave-author`, not this binary |
| collect | Builds or runs the snapshot collector: `projects/stave-collect`, not this binary |
| reason | Feeds external reasoning engines and graph tools: `projects/stave-reason`, not this binary |

Rows marked "(decision)" were settled by the project owner when the map was
reviewed.

Built from `stave __complete`: 67 commands (core 34, grc 33). Core top-level commands: 16. The collect commands moved to `stave-collect`, the reason commands to `stave-reason` and the author commands to `stave-author` (the `inspect` group keeps its grc subcommand).

| Command | Help text | Persona | Reason |
|---|---|---|---|
| `apply` | Run control evaluation after plan checks pass | core | Evaluate: runs the catalog against a snapshot |
| `attest` | Snapshot tamper detection via Ed25519 signatures | grc | Chain of custody for evidence snapshots |
| `attest keygen` | Generate a new Ed25519 key pair for snapshot attestation | grc | Chain of custody for evidence snapshots |
| `attest sign` | Sign a snapshot with an Ed25519 private key | grc | Chain of custody for evidence snapshots |
| `attest verify` | Verify an attested snapshot against a public key | grc | Chain of custody for evidence snapshots |
| `bisect` | Find when a control was first violated | core | Understand: when a control was first violated across snapshots |
| `bundle` | Generate a sealed evidence bundle for air-gap GRC integration | grc | Sealed evidence package for GRC integration |
| `bundle audit` | Assemble a compliance-period evidence package | grc | Sealed evidence package for GRC integration |
| `bundle verify` | Verify the integrity of a sealed evidence bundle | grc | Sealed evidence package for GRC integration |
| `capabilities` | Print supported input types and version constraints | core | Utility: supported input types and versions for apply |
| `ci` | CI/CD policy and baseline commands | core | Gate: fails the build on findings |
| `ci baseline` | Manage baseline findings for fail-on-new CI workflows | core | Gate: fail only on new findings |
| `ci baseline check` | Compare evaluation findings against baseline and detect new findings | core | Gate: fail only on new findings |
| `ci baseline save` | Save evaluation findings as baseline | core | Gate: fail only on new findings |
| `ci gate` | Enforce CI failure policy modes from config or flags | core | Gate: fails the build on findings |
| `compare` | Compare compliance posture between two frameworks | grc | Compliance posture between two frameworks |
| `compliance` | Evaluate a snapshot against a compliance framework and report coverage | grc | Framework coverage report |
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
| `exempt export` | Export risk register as OSCAL POA&M | grc | OSCAL POA&M risk register for auditors |
| `exempt history` | Show full audit trail including expired entries | grc | Audit trail and expiry tracking of risk acceptances |
| `exempt lint` | Lint the acceptance file | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt list` | List all active risk acceptances | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt remove` | Mark an acknowledgment as revoked | core | Gate: suppress an accepted finding; apply reads the acceptance file (decision) |
| `exempt suggest` | Suggest exemptions for chronic/oscillating findings | grc | Audit trail and expiry tracking of risk acceptances |
| `exempt upcoming` | Show acceptances approaching expiry | grc | Audit trail and expiry tracking of risk acceptances |
| `explain` | Explain how a control evaluates and which fields it needs | core | Understand: how a control evaluates and which fields it reads |
| `export` | Export controls and compliance evidence | grc | Compliance evidence and OSCAL assessment results |
| `export asff` | Export findings as AWS Security Finding Format (ASFF) for Security Hub | grc | Posture feeds for Security Hub and SIEMs; core exports are JSON, SARIF and text (decision) |
| `export compliance` | Export compliance evidence package | grc | Compliance evidence and OSCAL assessment results |
| `export ocsf` | Export findings as OCSF 1.1 Compliance Finding events | grc | Posture feeds for Security Hub and SIEMs; core exports are JSON, SARIF and text (decision) |
| `export oscal` | Export findings as OSCAL 1.1.2 Assessment Results JSON | grc | Compliance evidence and OSCAL assessment results |
| `fingerprint` | Policy fingerprint diagnostics | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `fingerprint explain` | Show the policy fingerprint preimage and diagnosis | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `inspect` | Low-level security analysis primitives | grc | Holds compliance (grc); the document primitives moved to stave-reason and aliases to stave-author |
| `inspect compliance` | Resolve compliance framework crosswalk | grc | Resolves a compliance framework crosswalk |
| `lint` | Lint inputs without evaluation | core | Evaluate: schema-checks inputs before apply |
| `metrics` | Write Prometheus scrape file for node_exporter | grc | Posture monitoring feeds: Prometheus, NDJSON (decision) |
| `pack` | Concern packs — named control groupings and their data requirements | core | Evaluate: packs select what apply --pack runs (decision) |
| `pack list` | List available concern packs and their control counts | core | Evaluate: choosing a pack for apply --pack (decision) |
| `plan` | Preview which controls will evaluate, by service and severity | core | Evaluate: previews which controls will run before apply |
| `profile` | Manage compliance profiles | grc | Compliance profiles |
| `profile create` | Generate a starter profile YAML | grc | Compliance profiles |
| `profile lint` | Lint a profile file | grc | Compliance profiles |
| `profile list` | List available compliance profiles | grc | Compliance profiles |
| `readiness` | Report what Stave can/can't evaluate given the supplied observations | core | Understand: what the supplied observations can and cannot evaluate (data gaps, exit 5) |
| `report` | Generate executive security posture report | grc | Executive security posture report |
| `score` | Compute security posture score (0-100) | grc | Posture score 0-100 |
| `scorecard` | Multi-framework compliance scorecard | grc | Multi-framework compliance scorecard |
| `search` | Find catalog entries matching a free-form intent | core | Understand: find the control for a concern before or after apply (decision) |
| `snapshot` | Snapshot inspection commands | core | Understand: which asset properties changed between two snapshots (decision) |
| `snapshot compare` | Compare two explicit snapshot files | core | Understand: which asset properties changed between two snapshots (decision) |
| `snapshot diff` | Compare the latest two observation snapshots | core | Understand: which asset properties changed between two snapshots (decision) |
| `telemetry` | Emit structured NDJSON telemetry from assessment output | grc | Posture monitoring feeds: Prometheus, NDJSON (decision) |
| `trend` | Analyze compliance posture trends across assessment runs | grc | Posture trends, SLA breach and readiness dates |
| `trend forecast` | Project posture score trajectory with SLA breach warnings | grc | Posture trends, SLA breach and readiness dates |
| `trend oscillation` | Classify violation oscillation patterns across assessment history | grc | Posture trends, SLA breach and readiness dates |
| `trend predict` | Project compliance readiness achievement date | grc | Posture trends, SLA breach and readiness dates |
| `version` | Print version and environment state | core | Utility every binary keeps |

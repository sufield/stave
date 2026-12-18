# CLI persona map

Every command and subcommand the `stave` binary registers, assigned to one
persona. `cmd/persona_map_test.go` (`TestCoreCommandSet`) reads this table:
every registered command must have a row, and the core rows must match the
core list in the test. A new command has to declare its persona here.

| Persona | Who |
|---|---|
| core | Cloud-security engineer: evaluate a snapshot, understand a finding, gate CI |
| grc | Compliance auditor, CISO: frameworks, evidence, posture reports |
| author | Writes and maintains controls, the catalog and templates |
| collect | Builds or runs the snapshot collector |
| reason | Feeds external reasoning engines and graph tools |

Rows marked "(decision)" were settled by the project owner when the map was
reviewed.

Built from `stave __complete`: 123 commands (author 30, collect 9, core 34, grc 32, reason 18). Core top-level commands: 16.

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
| `catalog` | Print the user-facing capability catalog | author | Catalog maintenance and coverage analysis |
| `catalog coverage` | Show per-service control coverage | author | Catalog maintenance and coverage analysis |
| `catalog gaps` | Compare catalog against an external checklist | author | Catalog maintenance and coverage analysis |
| `catalog inspect` | Show full metadata for a single control | author | Catalog maintenance and coverage analysis |
| `catalog lint` | Lint the entire control and chain catalog | author | Catalog maintenance and coverage analysis |
| `catalog matrix` | Show taxonomy × service cross-product with gap cells | author | Catalog maintenance and coverage analysis |
| `catalog stats` | Print aggregate catalog statistics | author | Catalog maintenance and coverage analysis |
| `catalog taxonomy` | List taxonomy categories with control counts | author | Catalog maintenance and coverage analysis |
| `cel` | CEL expression tools | author | Tries a CEL expression while writing a predicate |
| `cel eval` | Evaluate a CEL expression against observation assets | author | Tries a CEL expression while writing a predicate |
| `ci` | CI/CD policy and baseline commands | core | Gate: fails the build on findings |
| `ci baseline` | Manage baseline findings for fail-on-new CI workflows | core | Gate: fail only on new findings |
| `ci baseline check` | Compare evaluation findings against baseline and detect new findings | core | Gate: fail only on new findings |
| `ci baseline save` | Save evaluation findings as baseline | core | Gate: fail only on new findings |
| `ci gate` | Enforce CI failure policy modes from config or flags | core | Gate: fails the build on findings |
| `compare` | Compare compliance posture between two frameworks | grc | Compliance posture between two frameworks |
| `compliance` | Evaluate a snapshot against a compliance framework and report coverage | grc | Framework coverage report |
| `contract` | Inspect Stave's per-asset-type input contracts | collect | Input contracts for extractors and collection agents |
| `contract schemas` | List all contract schemas | collect | Input contracts for extractors and collection agents |
| `contract show` | Show the agent-facing contract for an asset type | collect | Input contracts for extractors and collection agents |
| `controls` | Work with control definitions | author | Work with control definitions |
| `controls alias-explain` | Show expanded predicate for an alias | author | Predicate aliases for control authors |
| `controls aliases` | List built-in semantic predicate aliases | author | Predicate aliases for control authors |
| `controls diff` | Compare two control catalog versions | author | Compares two catalog versions |
| `controls fmt` | Format control and observation files deterministically | author | Formats control files |
| `controls list` | List control IDs and names | author | Browsing the catalog goes with the rest of controls (decision) |
| `controls quality` | Analyze control catalog metadata completeness and coverage gaps | author | Catalog metadata completeness |
| `controls search` | Search the built-in control catalog | author | Catalog search for authors; stave search serves core (decision) |
| `coverage` | Analyze observation field coverage against control predicates | collect | Which observation fields the controls need |
| `diagnose` | Diagnose evaluation inputs and results | core | Understand: why one finding fired on one asset |
| `diagnose explain` | Generate guided remediation playbook for a finding | core | Understand: remediation steps for one finding |
| `diagnose finding` | Deep-dive analysis of a single finding | core | Understand: why one finding fired on one asset |
| `diagnose report` | Generate a plain-text report from evaluation output | core | Understand: plain-text summary of what apply found (decision) |
| `diagnose trace` | Trace predicate evaluation for a single control against a single asset | core | Understand: why one finding fired on one asset |
| `diff` | Compare a before and an after: resolved, remaining and new findings | core | Gate: resolved and new findings between a before and an after |
| `discover` | Resolve AWS services to the data Stave needs (the collection manifest) | collect | The collection manifest: what to collect per AWS service |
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
| `expand` | Show every control sharing a structural defect archetype | author | Controls sharing a structural defect archetype |
| `explain` | Explain how a control evaluates and which fields it needs | core | Understand: how a control evaluates and which fields it reads |
| `export` | Export controls and compliance evidence | grc | Compliance evidence and OSCAL assessment results |
| `export asff` | Export findings as AWS Security Finding Format (ASFF) for Security Hub | grc | Posture feeds for Security Hub and SIEMs; core exports are JSON, SARIF and text (decision) |
| `export compliance` | Export compliance evidence package | grc | Compliance evidence and OSCAL assessment results |
| `export controls` | Export the control catalog for external solver consumption | reason | Facts and queries for external solvers, piped by the user |
| `export ocsf` | Export findings as OCSF 1.1 Compliance Finding events | grc | Posture feeds for Security Hub and SIEMs; core exports are JSON, SARIF and text (decision) |
| `export oscal` | Export findings as OSCAL 1.1.2 Assessment Results JSON | grc | Compliance evidence and OSCAL assessment results |
| `export sir` | Export the Stave Intermediate Representation as JSON | reason | Facts and queries for external solvers, piped by the user |
| `export smt` | Export an SMT-LIB query to pipe into a solver | reason | Facts and queries for external solvers, piped by the user |
| `fingerprint` | Policy fingerprint diagnostics | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `fingerprint explain` | Show the policy fingerprint preimage and diagnosis | core | Understand: why two runs of apply differ in policy fingerprint (decision) |
| `gaps` | Report which observation properties are absent + what they unlock | collect | Which absent observation properties would unlock more controls |
| `graph` | Visualize control and asset relationships | reason | Attack-path and STIX/GraphML graph exports |
| `graph coverage` | Show which controls cover which assets | author | Catalog structure: services without chains, controls per asset |
| `graph export` | Export assessment as JSON, STIX 2.1, JSON-LD, or GraphML | reason | Attack-path and STIX/GraphML graph exports |
| `graph path` | Export attack path graph data from active chain findings | reason | Attack-path and STIX/GraphML graph exports |
| `graph silos` | Find services with controls but zero compound chains | author | Catalog structure: services without chains, controls per asset |
| `inspect` | Low-level security analysis primitives | reason | Low-level analysis primitives for one policy or ACL document (decision) |
| `inspect acl` | Analyze S3 ACL grants | reason | Low-level analysis primitives for one policy or ACL document (decision) |
| `inspect aliases` | List predicate aliases with metadata | author | Predicate alias metadata |
| `inspect compliance` | Resolve compliance framework crosswalk | grc | Resolves a compliance framework crosswalk |
| `inspect exposure` | Classify resource exposure vectors | reason | Low-level analysis primitives for one policy or ACL document (decision) |
| `inspect policy` | Analyze an S3 bucket policy document | reason | Low-level analysis primitives for one policy or ACL document (decision) |
| `inspect risk` | Score risk from policy statement context | reason | Low-level analysis primitives for one policy or ACL document (decision) |
| `lint` | Lint inputs without evaluation | core | Evaluate: schema-checks inputs before apply |
| `map` | ATT&CK tactic coverage and gap analysis | author | ATT&CK coverage gaps in the catalog |
| `map attack` | Map offensive tools to configuration prerequisites and find coverage gaps | author | ATT&CK coverage gaps in the catalog |
| `metrics` | Write Prometheus scrape file for node_exporter | grc | Posture monitoring feeds: Prometheus, NDJSON (decision) |
| `network` | Network reachability analysis and safety proofs | reason | Reachability analysis and safety proofs |
| `network enumerate` | Enumerate SSH entry points to production hosts | reason | Reachability analysis and safety proofs |
| `network prove` | Verify a network safety property | reason | Reachability analysis and safety proofs |
| `pack` | Concern packs — named control groupings and their data requirements | core | Evaluate: packs select what apply --pack runs (decision) |
| `pack list` | List available concern packs and their control counts | core | Evaluate: choosing a pack for apply --pack (decision) |
| `pack show` | Show a pack's requirements manifest (AWS calls, signals, collector permissions) | collect | Data requirements manifest: AWS calls, signals, collector permissions |
| `permissions` | Query net effective permissions from a snapshot | reason | Net effective permissions computed from a snapshot |
| `permissions principal` | Resolve permissions for a specific principal ARN | reason | Net effective permissions computed from a snapshot |
| `permissions resource` | Show who has effective access to a resource | reason | Net effective permissions computed from a snapshot |
| `permissions summary` | Aggregate NEP metrics across all principals | reason | Net effective permissions computed from a snapshot |
| `plan` | Preview which controls will evaluate, by service and severity | core | Evaluate: previews which controls will run before apply |
| `profile` | Manage compliance profiles | grc | Compliance profiles |
| `profile create` | Generate a starter profile YAML | grc | Compliance profiles |
| `profile lint` | Lint a profile file | grc | Compliance profiles |
| `profile list` | List available compliance profiles | grc | Compliance profiles |
| `readiness` | Report what Stave can/can't evaluate given the supplied observations | core | Understand: what the supplied observations can and cannot evaluate (data gaps, exit 5) |
| `recommend` | Recommend templates for a snapshot | author | Recommends templates |
| `report` | Generate executive security posture report | grc | Executive security posture report |
| `sanitize` | Sanitize a snapshot for cross-boundary sharing | collect | Prepares a collected snapshot for sharing across a boundary (decision) |
| `score` | Compute security posture score (0-100) | grc | Posture score 0-100 |
| `scorecard` | Multi-framework compliance scorecard | grc | Multi-framework compliance scorecard |
| `search` | Find catalog entries matching a free-form intent | core | Understand: find the control for a concern before or after apply (decision) |
| `snapshot` | Snapshot inspection commands | core | Understand: which asset properties changed between two snapshots (decision) |
| `snapshot compare` | Compare two explicit snapshot files | core | Understand: which asset properties changed between two snapshots (decision) |
| `snapshot diff` | Compare the latest two observation snapshots | core | Understand: which asset properties changed between two snapshots (decision) |
| `telemetry` | Emit structured NDJSON telemetry from assessment output | grc | Posture monitoring feeds: Prometheus, NDJSON (decision) |
| `template` | Manage assessment templates | author | Assessment templates are authored and customized content |
| `template eject` | Fork a template for local customization | author | Assessment templates are authored and customized content |
| `template new` | Scaffold a new custom template | author | Assessment templates are authored and customized content |
| `template verify` | Verify a template's fixture produces expected findings | author | Assessment templates are authored and customized content |
| `test` | Run embedded control test cases | author | Runs embedded control test cases |
| `trend` | Analyze compliance posture trends across assessment runs | grc | Posture trends, SLA breach and readiness dates |
| `trend forecast` | Project posture score trajectory with SLA breach warnings | grc | Posture trends, SLA breach and readiness dates |
| `trend oscillation` | Classify violation oscillation patterns across assessment history | grc | Posture trends, SLA breach and readiness dates |
| `trend predict` | Project compliance readiness achievement date | grc | Posture trends, SLA breach and readiness dates |
| `version` | Print version and environment state | core | Utility every binary keeps |
| `vet` | Vet a Steampipe→Stave mapping file before use | collect | Checks a Steampipe-to-Stave mapping file |

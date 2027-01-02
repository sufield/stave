# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **`stave ci gate` no longer passes a report that hides violations.** A report made
  with `--indeterminate-only` left the violations out without saying so, and the gate
  answered PASS. The JSON now has `violations_omitted`, `indeterminate_omitted` and
  `unchecked_chains_omitted`, SARIF has them too, and the text says what is left out.
  `stave ci gate`, `stave ci baseline`, `stave diff` and `LoadAssessment` in the Go
  library refuse a report made with `--indeterminate-only` or `--findings-only` (exit
  2). Older filtered reports are refused when their `status` shows it;
  `docs/contract/output.md` names the case that can't be recognized. **Check saved
  baselines:** one made from a filtered report has no findings in it.
- **A report says which controls didn't run.** With `--pack`, `--services`,
  `--exclude-controls` or `--exclude-lifecycle`, the JSON has a `scope`, and `stave ci
  gate` and the stave-verify action say what wasn't checked. `stave diff` and `stave ci
  baseline check` called a finding resolved when its control was only left out of the
  run. Now it is undecided (exit 5).
- **`stave ci gate --policy fail_on_new_violation` no longer passes when an asset of the
  baseline is missing from the newest snapshot, or when a chain of the baseline is
  undecided.** It called both "no new findings". Now it says how many there are and ends
  with exit 5, as `stave ci baseline check` does, which also says why. **If you really
  deleted the asset,** the gate keeps ending with 5 until you save a new baseline: run
  `stave apply --include-atomic --format json` on the new snapshot, then
  `stave ci baseline save --force`. Look at the new findings first, because the new
  baseline accepts them too.
- **The CIDR coverage checks no longer pass on a subnet they can't read.** When a
  subnet's `cidr_block` or a rule was missing or malformed,
  `CTL.VPC.SG.CIDR.SUBNET.COVERAGE.001` and `CTL.VPC.NACL.CIDR.COVERAGE.001` skipped it
  and passed. Now they are undecided (exit 5), and `missing_fields` says what couldn't
  be read, such as `network.cidr_block of subnet-b`. The same holds for an associated
  subnet that isn't in the snapshot, and for rules that weren't collected. A subnet counts
  as uncovered only if every rule that could cover it was read. A prefix list can cover
  one too, but a snapshot doesn't say what is in it.
- **`ExtractFacts` refuses a snapshot with an IAM policy it can't read.** It left the
  role chains and permissions of that policy out of the facts and didn't say so. Now it
  returns a `FixableError` that names the principal and the field. `stave apply` still
  gives its report: it names the policy under "Can't be read" (`unread_policies` in the
  JSON, `Assessment.UnreadPolicies` in the library), and the findings keep the
  `contributing_fact_ids` that don't depend on it.
- **The report cache is off by default.** `stave apply` and `stave ci gate --policy
  fail_on_overdue_upcoming` saved every full report, with ARNs, in your cache folder,
  and never deleted one. Now they store nothing unless you set
  `STAVE_ASSESSMENT_CACHE=1` and give `--eval-time`. Above 500 MB, the oldest reports
  are deleted, also in a `CacheDir` of the Go library. `STAVE_DISABLE_ASSESSMENT_CACHE`
  is gone. **Delete the old reports:** `rm -r ~/Library/Caches/stave/assessments` on
  macOS, `rm -r "${XDG_CACHE_HOME:-$HOME/.cache}/stave/assessments"` on Linux, and
  `%LocalAppData%\stave\assessments` on Windows.

### Known limits

Missing data is normally undecided (exit 5). In these cases a control can still pass.
`docs/evaluation-semantics.md` has the details.

- **A control that names no asset type** passes on an asset that lacks the whole object
  that it reads, such as `storage` in `properties.storage.x`. Eight built-in controls do:
  `CTL.EXPOSURE.ANON.*`, `CTL.EXPOSURE.EXFIL.*` and `CTL.EXPOSURE.SOVEREIGNTY.001` pass
  when an asset has no `reachability`. What to do: name `applicable_asset_types` in your
  own controls, and don't read a pass of these eight as proof unless your collector
  writes `reachability`.
- **A `null` in such a control:** `eq`, `in` and `contains` pass on it. What to do: name
  the asset types, or leave the field out when it wasn't collected.
- **`missing: false` or `present: true` alone** pass when the field is absent, because
  that is what they ask. What to do: compare the value of the field in the same control.
- **A list that isn't complete.** Stave can't see that a collector left items out of a
  list, such as an `app_signer` in `identities`. What to do: leave the whole field out
  when a call failed or a page is missing. Never write an empty list for it.
- **A wrong value from a collector.** Versions of the iam-lean `transform` before
  January 2027 write `is_admin_equivalent: false` for a role whose inline policy allows
  `*`. What to do: build `transform` again and convert your raw files again.

### Removed

- **`docs/remediation` and its three scripts are gone.** The report already has fix advice
  for each finding: in the text, and in `findings[].remediation` of the JSON.
- **The operator `any_identity_match` is removed.** The control schema already refused
  it, so no control file could use it. Write `field: identities` with `op: any_match`.
  `OpAnyIdentityMatch` in the Go library is gone too.
- **`docs/ontology`, `docs/examples/dora-profile.yaml` and
  `docs/examples/python/query_triggers.py` are gone.** They described commands and
  fields that Stave doesn't have.
- **`stave apply --integrity-manifest` and `--integrity-public-key` are gone**,
  also `IntegrityManifest` and `IntegrityPublicKey` in the Go library's
  `Config`, and `extensions.integrity` in the report. Verify the files with your
  own tool before running Stave, or compare them with `run.input_hashes` in the
  JSON report: they are SHA-256 hashes. `docs/snapshots.md` has an example.
- **`stave version --sbom` is removed.** Stave no longer creates SBOMs itself. To
  make one with Syft, see "Make an SBOM for your own build" in
  `docs/trust/02-release-security.md`.
- **Snapshot attestation is removed.** The `stave apply` flags `--verify-key`
  and `--require-signed` and exit code 6 are gone. A snapshot with an
  `attestation` field is rejected with exit 2, so remove the field. To prove
  that a snapshot wasn't changed, sign and verify the file with your own tool
  before running Stave.
- **The Azure and GCP controls are removed**: 220 controls (`CTL.AZURE.*`,
  `CTL.GCP.*`, `CTL.GCS.*`), the 46 chains that used only them, and the `gcs`
  pack. Stave no longer checks Azure or GCP. `azure` and `gcp` remain valid
  vendor names, so your own controls for them still work.
- **One name for a resource:** `aws_network_load_balancer` is now `aws_elb`.
- **`CTL.NLB.LISTENER.NOCONDITION.001` is removed.** The conditions of an NLB
  listener rule match only IPv4 or IPv6, so its fix isn't possible.
- **One name for a resource:** `aws_inspector2_account` is now
  `aws_inspector2_config`, and its kind `inspector_config`.
- **One name for a resource:** `aws_ecs_container` is now
  `aws_ecs_task_definition`. Every ECS control about a task definition matches the
  kind `task_definition`, no longer `ecs_container`, `ecs_task` or
  `ecs_task_definition`.
- **One name for a resource:** `aws_macie2_classification_configuration` is
  now `aws_macie_config`.
- **`CTL.VPC.TGW.PEERING.CROSSREGION.NOENCRYPT.001` is removed.** It fired on
  every transit gateway peering between regions, but AWS always encrypts that
  traffic.
- **The chain `s3_namespace_bypass_path` is removed.** It said that a resource
  control policy (RCP) protects S3 but not S3 Express or S3 Tables. None of its
  controls can show that, and it fired as critical when there was no such RCP at
  all. Its three controls stay.
- **`CTL.IAM.ANALYZER.001` is removed.** `CTL.ACCESSANALYZER.ENABLED.001` checks
  the same thing. It now has the severity high, no longer low, and the CIS, PCI
  DSS, FedRAMP and CCM mappings of the removed control. The removed control
  applied to IAM users and roles. Snapshots need an
  `aws_accessanalyzer_analyzer` asset with `detection.kind: access_analyzer` and
  `detection.enabled`; `access_analyzer.enabled` is no longer read.

### Fixed

- **A bad `Config.Snapshot` no longer ends the program that calls `stave.Apply`.** A
  reader that holds a nil pointer, or that panics, is now an error.
- **A report from the cache is now the report of a fresh run.** With
  `Config.CacheDir` or `STAVE_ASSESSMENT_CACHE=1`, an undecided finding had general advice
  instead of its control's, and a whole number from a control came back as a `float64`.
- **A report from the cache lists the assets that are unsafe but still inside their time
  limit.** With `STAVE_ASSESSMENT_CACHE=1`, the second run left them out of the text and
  said "No violations found".
- **Commands that don't exist are gone from hints, docs and examples.** An unknown pack
  now points to `stave plan --packs`, a missing control to the page on writing one. The
  Docker demo works again: it used `--now` and `stave evaluate`.
- **The skills in `skills/superpowers` work again.** They named commands that Stave doesn't
  have, such as `stave search` and `stave validate`. `writing-reasoning-specs` is gone: it
  needed a program that isn't public.
- **`examples/agents/stave_transform.py` finds its mappings again.** It looked in a folder
  that had moved, so it refused every asset type.
- **The collector policy lets the collector read a bucket's Public Access Block and its
  encryption.** It lacked `s3:GetBucketPublicAccessBlock` and
  `s3:GetEncryptionConfiguration`, so with that role `aws-snapshot.sh` couldn't collect
  them. It also allows `iam:GetRole` and `iam:GetUser`, which the manual capture guide
  names. Five actions are gone: `iam:ListAccountAliases`,
  `organizations:DescribeOrganization` and `organizations:ListAccounts`, which nothing
  used, and `s3:GetBucketEncryption` and `s3:GetPublicAccessBlock`, which aren't IAM
  actions. **Deploy `collector-role.yaml` again.**
- **`aws-snapshot.sh` collects the root user's MFA and access keys.** It now calls
  `aws iam get-account-summary`, which the collector policy allows. The controls for the
  root user were undecided without it.
- **The chain `service_role_lateral_movement` can fire.** It needs an admin role that an
  AWS service may assume without an `aws:SourceArn` or `aws:SourceAccount` condition, but
  it used `CTL.IAM.POLICY.ADMIN.001`, which checks only users. It now uses
  `CTL.IAM.POLICY.ADMIN.003`. **Expect new critical chain findings.**
- **Fix advice no longer suggests changing what kind of thing an asset is.** This is about
  every field that ends in `.kind`, such as `identity.kind`, `compute.kind` or
  `storage.kind`. Changing it would only hide the finding. This affects `remediation_context.changes` in the JSON report.
- **`any_match` on `identities` is undecided when the data is missing.** Without the
  `identities` list, or when an identity lacks a field that could make it match, the
  rule passed. This affects the built-in `CTL.S3.TENANT.ISOLATION.001`: a shared bucket
  is undecided when the snapshot has no `identities`, or an `app_signer` has no
  `purpose`. An empty list still means that there are none.
- **The pre-commit hook in `contrib/hooks` no longer lets a commit through when Stave
  can't evaluate.** With `STAVE_PRECOMMIT_PROFILE` set it used `--profile`, a flag that is
  gone, and called the error "non-blocking". It now uses `--pack`, and blocks the commit
  on undecided results (exit 5) and on every error, also when `stave` isn't installed.
  `STAVE_PRECOMMIT_STRICT` is gone. The hook is a copy in your repository: **copy it
  again.**
- **`contrib/atlantis/stave-post-plan.sh` works with `STAVE_PROFILE` again.** It used the
  same flag, so every plan failed. It no longer needs `jq`.
- **`stave --help` no longer suggests `--dry-run`**, which was removed: `stave lint`
  checks the inputs. It also lists exit code 5, undecided.
- **The stave-verify comment always fits.** With about 500 findings it was longer than
  GitHub allows and the step failed. It now shows the most severe findings and says how
  many aren't shown; the outputs still count them all. Asset names and other text from
  the report can no longer add links, mentions, images or formatting to the comment.
- **stave-verify says when the SARIF report fails.** The action ignored that error, and
  could upload half a report or none, which looks like no findings in the Security tab.
  The step now fails and shows the error.
- **`aws-snapshot.sh`: a failed call is no longer an empty list.** When AWS denied or
  throttled one of 15 list calls, such as `list-roles`, the script wrote that there
  are none. It now leaves the file out, so the controls are undecided, and lists the
  failed calls with their reason. It also no longer keeps files of an earlier run for
  calls that fail now, no longer takes a deleted bucket for one without a policy, and
  stops with exit 1 when it has no access to AWS or nothing could be collected.
- **`stave exempt acknowledge` checks what it saves.** A space after a comma in
  `--compensating` made a file that no command could read. `--review-cadence 90d`, and
  any typing mistake there, set no review date. A control ID that doesn't exist was
  saved and never applied. Spaces are now removed, days work, and the other two are
  refused with exit 2, as in `stave exempt except`. For a control of your own, give
  its folder with the new flag `--controls`.
- **Custom controls: three more cases of missing data are undecided, no longer a
  pass.** `any_match` when an item lacks the field that the nested rule reads,
  `neq_field`, `not_in_field`, `not_subset_of_field` and `any_in_field` when the other
  field is absent, and the same four in a control without `applicable_asset_types`
  when their own field is absent. `any_match` with a nested `ne` or `list_empty` no
  longer reports a violation for an item that lacks the field. No built-in control
  changes its result.
- **`any_match` on a list that wasn't collected is undecided, no longer a pass.** This
  affects your own controls; the only built-in one reads the snapshot's `identities`,
  and hasn't changed. Write an empty list when there are no items.
- **A user who can read every IAM policy no longer passes the controls for that.**
  `CTL.IAM.RECON.VICTIM.SELECTION.001` and `CTL.IAM.RECON.SIMULATE.001` passed for a
  full administrator, for wildcards such as `iam:*`, and when the snapshot had no SCP.
  Stave now checks each action against the policies, the SCP, the boundary and the
  Denies. Without an SCP it reports what the policies allow. Without the policies, or
  with a layer that it can't read, the controls are undecided. **Expect new
  findings.**
- **Stave no longer replaces a value that your collector wrote** in
  `identity.reconnaissance`, `identity.escalation.confused_lambda_invoke`,
  `identity.escalation.confused_cfn_update` and `identity.chain.ghost_deletion`. It
  writes a role chain only when it finds one, and no longer writes `present: false`,
  because a role or a policy may not have been collected.
- **A boundary or SCP that allows only a part of a policy's permissions no longer
  removes all of them.** With `*` in the policy and `iam:*` in the boundary, Stave
  worked out that a role has no permissions, so its role chains and its privilege
  level were missing from the exported facts. `NotAction` in a policy, an SCP or a
  Deny is handled too, and so are wildcards inside an action name.
- **`stave exempt` no longer loses entries.** When several commands changed the same
  acceptance file at once, each said that its entry was saved, but some were gone.
  They now wait for each other with `<file>.lock` and replace the file in one step. If
  the lock can't be had within 10 seconds, the command exits 2 and says what to do.
  **Check your acceptance files** if you ran such commands in parallel.
- **`stave ci baseline save --force` replaces the baseline in one step.** Before, two
  commands at once could mix their output, and a failed write deleted the old baseline.
- **`cryptographic_boundary_collapse` can fire when development and production
  are in different accounts.** It now uses `CTL.IAM.CROSS.ENV.PATH.001`, about
  the production role, no longer `CTL.IAM.CROSS.ENV.001`. Its postcondition is now
  `lateral_movement`, no longer S3 and RDS data access: its controls don't show
  that anyone can read data.
- **`ftx_governance_failure_path` no longer uses
  `CTL.ORG.IDENTITYCENTER.ENABLED.001`.** An account outside an organization has
  no organization to check. Its severity is now high, no longer critical, as
  that of its two controls. Its postcondition is now
  `ungoverned_operation`, no longer `org_admin_access`: without an organization
  there is no management account to take over.
- **The `stave-verify` action refuses Stave v0.0.4 and older.** They report
  missing data as `COMPLIANT`, with exit 0, and the action called that a pass.
  It now needs v0.0.5, also when `latest` or `stave-binary` points to an older
  version.
- **`By domain` in `stave apply -v` no longer counts undecided checks and
  markers as violations.** It counts the violations and gives the undecided
  checks separately: `aws_s3: 6 (127 undecided)`.
- **The attack stage summary no longer says `PASS` for stages that weren't
  checked.** A stage is now `UNDECIDED` when data is missing, and `NOT CHECKED`
  when no check covers it. The number of undecided checks is next to it:
  `UNDECIDED (3)`, or `CRITICAL (29 undecided)` for a stage with a violation.
- **The attack stage summary shows all 12 stages.** `privilege_escalation`,
  `lateral_movement`, `discovery` and `impact` were missing, even with a violation.
- **The text report of `stave apply` no longer hides an unsafe asset that is
  still inside its time limit.** It says "No violations yet" and lists the asset
  under `Within limit`, with its due date; its attack stage is `WITHIN LIMIT`, no
  longer `PASS`. `--all` lists it too, and no longer says "All evaluated controls
  passed". The exit code and the JSON are the same as before.
- **A near miss no longer shows an unsafe asset as a safeguard that holds.** A
  control whose time limit isn't over yet counted as passed. Its
  `missing_control_state` is now `within_limit`, a new value in JSON and SARIF, and
  the text report says so.
- **A near miss no longer shows a control without data as a safeguard that
  holds.** A control that names no asset type and lacks the fields to decide
  counted as passed. Its state in `missing_control_state` is now
  `not_evaluated`, as in the trace.
- **`stave apply --trace` fails when it can't save the trace** (exit 2). It logged a
  hidden warning and ended as usual.
- **`stave apply --trace` no longer calls an unsafe asset a pass.** While the
  asset is still inside the control's time limit, the verdict is `WITHIN_LIMIT`,
  and the summary counts it under `within_limit`. The compliance-evidence example
  doesn't count such a control as compliant.
- **`stave apply --trace` no longer contradicts the report.** The trace called a
  check that lacks data `VIOLATION` or `PASS`. It now has the report's verdict,
  `INCONCLUSIVE`, and names the `missing_fields`. Every entry ends with a
  `verdict_decision` step that gives the verdict and the reason. A marker that
  found its fact is `MARKER`, no longer `VIOLATION`, and the summary counts it
  under `markers`. A control that names no asset type and lacks the fields to
  decide is `NOT_APPLICABLE`, no longer `PASS`. In the steps, `currently_unsafe` is gone: the predicate can
  match only because a field is missing.
- **The `stave-verify` action can download Stave again.** It asked for files that
  no release has. It now downloads the archive and `SHA256SUMS`, checks the
  checksum and unpacks `stave`. On Windows, set `stave-binary`.
- **The `stave-verify` action uploads its SARIF file.** The upload was skipped in
  every run, because its condition looked for the file only in the workspace.
- **The `stave-verify` action leaves nothing on the runner.** It turns Stave's
  cache off and removes its temporary files at the end, also when the check fails.
- **The diagnose commands no longer take a missing field for an answer.**
  - `stave diagnose` said `[OK] No diagnostic issues detected` when checks were
    undecided, and exited 0. It now says how many are undecided and why, and exits
    3. It no longer counts a missing field as a match, also not with
    `--previous-output`.
  - `stave diagnose trace` says `undecided` and names the missing fields. In JSON,
    `result` is then `null`, no longer `true` or `false`.
  - `stave diagnose finding` says that a check is undecided and what is missing,
    not `finding not found`, and exits 2, no longer 4.
- **Two traces with the same `--eval-time` are now equal byte for byte.**
  `generated_at` was the current time; it is now the evaluation time. With
  `--sanitize` they still differ, because each run makes new tokens.
- **Nine escalation controls gave advice that left the attack open.** They said
  to remove one permission where others are enough, checked now against the AWS
  API documentation. What they find is unchanged.
  - `CTL.IAM.ESCALATE.PASSROLE.*` for `RUNTASK`, `CREATEFUNCTION`,
    `CREATEPIPELINE`, `SUBMITJOB` and `CREATEJOB`, and
    `CTL.IAM.ESCALATE.CREATEINSTANCEPROFILE.001`: first limit `iam:PassRole` to
    roles that give no more access than the principal has.
  - `batch:SubmitJob` and `glue:StartJobRun` don't need `iam:PassRole`: each can
    run other code under the role of a job that already exists. Limit them too.
  - `CTL.IAM.ESCALATE.STARTBUILD.001`: `codebuild:StartBuild` is enough alone.
    Write access to the source isn't needed.
  - `CTL.IAM.ESCALATE.CREATEINSTANCEPROFILE.001` said that
    `iam:AddRoleToInstanceProfile` doesn't need `iam:PassRole`. It does.
  - `CTL.BATCH.ESCALATION.CHAIN.001` and `CTL.ECS.ESCALATION.CHAIN.001`: first
    reduce the instance role or use Fargate. Hop limit 1, limiting
    `iam:PassRole` or removing the register action doesn't close the path to the
    instance role.
- **`CTL.EC2.PUBLIC.001` no longer says that a public IP makes an instance
  reachable from the internet.** That also depends on security groups, network
  ACLs and routes, which it doesn't check. What it finds is unchanged. The
  screen of `examples/apps/ec2` made the same claim. So did
  `CTL.EMR.PUBLIC.IP.001`, `CTL.ECS.NETWORK.PUBLIC.001` (which checks only the
  subnet, not the IP), `CTL.EMR.PRIVATE.SUBNET.001` (the same) and the chains
  `public_ec2_unpatched`, `capital_one_principal_path` and
  `staging_endpoint_exposed`.
- **`pkg/stave` no longer writes to disk on its own.** `Apply`, `ApplyJSON` and
  `Gate` saved the full report, with ARNs, in the user's cache folder, though
  the comment on `Config.Snapshot` said that nothing is written. Now the library
  has no cache unless you set the new `Config.CacheDir` or
  `GateConfig.CacheDir`. The CLI keeps its cache. `stave apply --help` and
  `docs/SECURITY.md` say where it is, that it contains ARNs and how to turn it
  off; `docs/SECURITY.md` said that there was none.
- **`CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001` gave advice that left the attack
  open.** It said to remove one of two permissions. Each is enough alone:
  `iam:CreatePolicyVersion` can make its new version the default
  (`--set-as-default`), and `iam:SetDefaultPolicyVersion` can switch to an older
  version that allows more. Remove both, or limit both to policies that aren't
  attached to the principal or its groups. What the control finds is unchanged.
- **Framework packs are the mappings.** `hipaa`, `soc2`, `pci_dss_v4.0`,
  `cis_aws_v3.0`, `fedramp_moderate`, `gdpr`, `nist_csf_2.0`,
  `iso_27001_2022` and `ffiec` are now every control with a mapping to that
  framework. They were lists kept by hand and held far fewer.
- **`stave apply --pack hipaa` works.** `--pack` now takes the framework packs
  too, in `stave apply` and `stave plan`, and `stave plan --packs` lists them.
  The docs showed it, but it ended with `unknown pack`.
- **`docs/hipaa.md` matches the program:** counts per paragraph and service, the
  asset types, and exit code 0, which doesn't mean compliant. The pages for
  NIST 800-53, NIST CSF, ISO 27001 and FFIEC no longer claim full coverage.
- **`stave lint --check collector-contract` no longer exits 2 for a field that
  wasn't collected.** The exit code changed: 2 now means that a field has the
  wrong type. Fields that weren't collected are still counted, and
  `--fix-hints` and JSON list them.
- **`stave lint` no longer warns about two files with the same `captured_at`**
  (`DUPLICATE_TIMESTAMP`). It is a supported way to combine several collectors.
  Files that describe one asset differently are still an error, as in
  `stave apply`.
- **`deciding_layer` names the policy that decides.** A finding got
  `identity_policy` as soon as its first field was a general one, such as
  `identity.kind`. Now a field that names a specific layer wins, e.g.
  `CTL.IAM.SCP.ASSUMEROOT.001` gives `scp_ceiling`. The layer is where the fix
  is made: a role that lacks a condition on SAML groups gives `trust_policy`,
  not `federation`. A fix outside these layers, e.g. in a CloudFormation
  template or a setting of the role, has no layer.
- **The sample snapshot of `stave diagnose control` fits the control.** It
  always had the type `aws_s3_bucket`. It now has an asset type and vendor that
  the control applies to, and one value of a list instead of the whole list.
- **`examples/compliance-evidence` no longer reports a failing account as
  compliant.** It read `stave apply` output that leaves findings out, and
  counted undecided controls, and controls that apply to nothing, as clean. A
  requirement is now compliant only if a mapped control passed and none failed
  or is undecided. The example no longer needs `stave-reason`. Its lists now
  have every paragraph of 45 CFR 164.312 and every SOC 2 criterion that a
  control maps to.
- **Every PCI DSS v4.0 mapping has the key `pci_dss_v4.0`.** 52 controls used
  `pci_dss_v4`, so a PCI DSS v4.0 report left them out.
- **HIPAA mappings name only controls that fit the paragraph of 164.312.** A
  setup that meets a paragraph can no longer fail it: a missing customer-managed
  key, for example, doesn't count against (a)(2)(iv), because the data is
  encrypted anyway. 147 controls changed: 114 have no HIPAA mapping any more, and
  others moved, such as public access from (e)(1) to (a)(1). No control maps to
  (c)(2) now.
- **`CTL.SAGEMAKER.NOTEBOOK.IDLE.001` no longer maps to HIPAA.** It named the
  emergency access procedure, which an idle notebook isn't.
- **Four controls named a requirement that doesn't exist.**
  `CTL.S3.REPLICATION.DEST.PUBLIC.001` now maps to 164.312(a)(1), and
  `CTL.EVENTBRIDGE.ARCHIVE.RETENTION.LONG.001` to SOC 2 P4.2. Two other
  EventBridge controls lose the SOC 2 value P4.0.
- **411 controls now list the asset types that they really check.** They listed
  the wrong resource or a second name for the right one, so they never fired on
  a real snapshot. Example: `CTL.RDS.PROXY.IAM.001` applies to `aws_rds_proxy`,
  not to `aws_rds_instance`. Your snapshots need the names in the collector
  contract, e.g. `aws_vpc_subnet` instead of `aws_subnet`.
- **25 chains that combine different resources now look at the whole account**
  (`scope: account`), e.g. an RDS snapshot and a subnet group. Their resources
  need `account_id`; without it, the chain is reported as unchecked.
- **Security groups and network ACLs are compared with the subnets of their VPC**
  when the subnets have the type `aws_vpc_subnet`.

### Added

- **`LoadAssessment` in the Go library keeps what Apply reported:** also `Indeterminate`,
  `MarkerFindings`, `UnevaluatedAssets`, `WithinLimit`, `UnlistedKinds` and `Scope`. It
  dropped them, so a saved report looked more certain than it was. `NotSaved` names the
  fields that the file doesn't hold: an empty one of these is unknown, not "none".
- **JSON with `--include-atomic` writes empty lists and `scope`,** such as
  `"indeterminate": []`, so that a program can tell "none" from "not saved". Reports
  without the flag don't change. **Save a report again** if `NotSaved` names more than
  `Coverage`, `SilentRiskControls` and `UndecidedMarkers`.
- **`Assessment` in the Go library says what isn't settled:** `WithinLimit` (unsafe now, but
  not yet for long enough to be a finding), `UndecidedMarkers`, `UnlistedKinds` and `Scope`
  (the controls that didn't run). The comment of `Apply` lists the fields to check before
  you call a result clean.
- **`Assessment.ExemptedAssets` in the Go library** names the assets that an exemption rule
  left out, each with the reason. `LoadAssessment` reads it too.
- **Stave reports IAM roles with full admin rights: `CTL.IAM.POLICY.ADMIN.003`**, severity
  high. `CTL.IAM.POLICY.ADMIN.001` checks only users and `CTL.IAM.POLICY.ADMIN.002` only
  groups, although the notes of `ADMIN.001` said that it covers roles too. The new control
  reads `identity.policies.has_admin_access`, and a role without that field is undecided.
  Service-linked roles are left out: Stave knows them by the path `aws-service-role/` in
  the ARN and sets `identity.role.is_service_linked`. **Expect new findings.** If an admin
  role is intended, accept it once with `stave exempt acknowledge`.
- **`stave apply --trace` says why a check passed.** The last step of every entry
  lists the fields that the control read, each with its value and the value that
  would be unsafe, or `"missing": true`. `--sanitize` masks the values.
- **A Go program can run its own chains beside the built-in ones.** The new
  field `ChainSources` of `stave.Config` takes `stave.Builtin` and chain folders,
  e.g. `[]string{stave.Builtin, "./my-chains"}`. `ChainsDir` still replaces the
  built-in chains; setting both, or `SkipChains` too, is an error.
- **A Go program can run its own controls beside the built-in ones.** The new
  field `ControlSources` of `stave.Config`, `GateConfig`, `ReadinessOptions` and
  `ValidateConfig` takes what `--controls` takes, e.g.
  `[]string{stave.Builtin, "./my-controls"}`. `ControlsDir` still replaces the
  built-in controls; setting both is an error.
- **The Go library reads accepted findings.** `stave.LoadAcceptance` loads the
  file that `stave exempt` writes, for `Config.AcknowledgmentRules`,
  `ExceptionRules` and `ExemptionRules`. `Finding.IsSuppressed()` says that a
  finding is accepted, and `Finding.Suppression` by whom, why and until when.
- **Text output says which assets were not evaluated.** The new section "Not
  evaluated" lists each asset type with the number of assets and the reason,
  also when there are violations. For a type that no control applies to, it
  suggests the closest known type of the same service, e.g. `aws_rds_instance`
  for `aws_rds_db_instance`, or of any service if the one in the name isn't
  known, e.g. `aws_elb` for `aws_alb`. `--verbose` adds the asset IDs. The JSON and the exit
  codes don't change.
- **For an asset type that no control applies to, Stave names the types that
  controls for the asset's kind apply to**, in the text output and in `stave
  lint` (`UNKNOWN_ASSET_TYPE`). Example: "Controls for kind rds_cluster apply to
  aws_rds_instance." With more than three types, it gives the number. This hint
  replaces the suggestion by spelling when both exist.
- **`stave lint` warns about asset types that no control applies to:
  `UNKNOWN_ASSET_TYPE`**, once per type, with the same suggestion. With
  `--controls`, it checks against those controls. Like every warning, it exits 2
  with `--strict`.
- **The Go library says when an asset was last seen.** `Finding.AssetLastSeenAt`
  and `ChainFinding.UnseenAssets` are set when the newest snapshot of the
  asset's collector lacks it, and empty when the asset was seen.
- **The `stave-verify` action can fail on undecided controls.** Set the new input
  `fail-on-undecided: "true"`. The check then fails when Stave could not decide
  everything because data is missing, even if there are no findings. It is off
  by default, and it works with or without `strict`.
- **Chains can name controls that must fail: `required_controls`.** Such a chain
  fires only when these controls fail and the threshold is reached. If one of
  them is undecided, the chain is listed in `unchecked_chains`. A chain that
  requires a control that isn't in its `controls` list doesn't load. Chains
  without the field work as before.
- **New marker `CTL.S3.MARKER.CLASSIFIED.001`** records that a bucket's
  `data-classification` tag is `confidential`, `restricted`, `pii`, `phi` or
  `pci`. It is a fact for chains, not a finding.
- **`scripts/snapshot-s3-bucket.sh BUCKET`** writes a snapshot of one S3
  bucket with read-only AWS CLI calls, without Lean or a transform. A setting
  it couldn't read is left out, so Stave reports it as undecided. Guide:
  `docs/getting-started/first-s3-snapshot.md`.
- **Chains that couldn't be fully checked are now reported.** A chain is listed
  when it didn't fire, at least one of its controls fails, and the undecided
  controls could complete it. The JSON has a new list, `unchecked_chains`, the
  text output shows the most severe one, and the Go library has
  `Assessment.UncheckedChains`. Exit codes don't change.
- **`stave apply` stops controls whose defects can hide a violation.** Each
  user control is checked for `CONTROL_CONTRADICTION`, `CONTROL_TAUTOLOGY`,
  `CONTROL_TYPE_MISMATCH` and `CONTROL_VALUE_AND_PARAM` when it loads. A
  control that declares `ctrl.v1.1.0` or later is refused (exit 2, with the
  rule, file:line and fix). A `ctrl.v1` control is evaluated as before, with
  one warning per control and rule on stderr; stdout and the exit code do
  not change. The built-in catalog is checked by the catalog gate instead.
- **`stave lint --in DIR --kind control`** lints every control in a folder
  without observations and reports every file; two files with one ID are an
  error (`CONTROL_DUPLICATE_ID`). The text output ends with
  `Observations: not checked`. `--format sarif` writes lint findings as a
  SARIF 2.1.0 log (rule ID, level, message, fix, file, line).
- **One run with built-in and custom controls.** `--controls` is repeatable
  and comma-separated, and the word `builtin` names the built-in catalog:
  `stave apply --controls builtin --controls ./org` (or
  `--controls builtin,./org`). A folder alone still replaces the catalog;
  no flag means the catalog. A control ID found in two sources is exit 2.
  `--exclude-controls ID,...` drops controls from the loaded set; an ID
  that is not loaded is exit 2. Both flags work the same on apply, plan,
  lint, diff, ci gate, diagnose and its subcommands; `--exclude-controls`
  is not on lint.
- **`stave-lint-controls` pre-commit hook** (`pass_filenames: false`; pass
  `--in DIR --kind control` in `args`).
- **Write a control guide** (`docs/how-to/write-a-control.md`) rewritten
  around `stave lint` and `stave apply`: copy a similar control, write
  tests, lint, apply to a sample snapshot. It drops the `stave-forge`
  commands, which are not part of Stave.

- **Control spec versions: `dsl_version: ctrl.v1.MINOR.PATCH`.** `ctrl.v1`
  stays valid and means 1.0.0. Controls may declare `ctrl.v1.1.0`, and
  for them `stave lint` makes the six 1.1.0 rules errors
  (`CONTROL_TEST_NOT_APPLICABLE`, `CONTROL_TEST_VERDICT_MISMATCH`,
  `CONTROL_TYPE_MISMATCH`, `CONTROL_CONTRADICTION`, `CONTROL_TAUTOLOGY`,
  `CONTROL_VALUE_AND_PARAM`); for `ctrl.v1` they are warnings. A newer
  minor (`ctrl.v1.2.0`) is rejected with a fix to upgrade Stave. Older
  Stave releases reject `ctrl.v1.1.0`. Policy:
  `internal/controls/MIGRATION.md`.

- **`stave.ExtractFacts`: the facts of an evaluation, for reasoning tools.**
  It evaluates a `Config` as `Apply` does and returns typed facts
  (`Value` with kind string, bool, number or null), sorted, with fact IDs
  and provenance. It knows no output format: `stave-reason export sir`
  writes them as JSONL or SMT-LIB. A JSON null in a snapshot is now one
  null fact, never dropped and never `false`. Contract: reasoning-spec.md.

### Changed

- **A mistake in something you typed, or in a file you named, now ends with exit 2.** Many
  ended with exit 4, which is only for Stave's own faults. **Change scripts that expect
  4.** The message names the flag or the file once and says how to fix it. New with exit 2:
  - Files that are missing, malformed, or a folder: `--in`, `--baseline`,
    `--acknowledgment-file`, `--previous-output`, `--file` of `stave exempt`,
    `--observation`, the files for `stave diff`, and files that Stave can't write, such as
    `--log-file` and `--out`. The same for a snapshot, control or chain file inside a
    folder that Stave isn't allowed to read.
  - A badly written time, date or duration, a bad `--template`, and a control ID that is
    badly written or unknown.
  - An unknown finding in `stave diagnose finding`, and an unknown `stave exempt remove --id`.
- **Some mistakes that Stave accepted are now errors (exit 2).**
  - Another kind of YAML file, such as a control, as the acceptance file: it counted as
    a file without entries. Another kind of JSON as `--previous-output`.
  - `stave exempt list --file` with a file that doesn't exist. Without `--file`, a missing
    default file still shows 0 entries.
  - An asset or type that no snapshot has, in `stave diff --drift` and
    `stave diagnose bisect --resource`.
  - An unknown service in `--services`, also next to a known one.
  - An unknown `--log-level` or `--log-format`, `--schema-version` without `--kind`, and a
    `--mem-profile` that can't be written.
  - A folder without snapshots in `stave diagnose`.
- **Go library: a wrong `Config` is an error before any control is loaded.** `Apply`,
  `ApplyJSON` and `ExtractFacts` return a `FixableError`, which wraps `ErrInvalidInput`,
  for a missing or empty `SnapshotsDir`, a negative `MaxUnsafe`, `SkipChains` set with
  `ChainsDir`, and a `ControlIDPrefix` that no control has. The last three were accepted
  before, and an unknown prefix gave a clean result. `Gate` and `Validate` check their
  folder in the same way; `Validate` called an empty one valid. Errors start with the
  function's name, such as `stave.Apply: `.
- **Go library: changed values in the result of `Apply`.** `Run.EvalTime` is in UTC. In
  `Finding.ReasoningTrace`, an observed asset type is a plain `string`, as it already was
  in a report from the cache. `Issues` is an empty list instead of nil when there are none.
  An error while loading the coverage data is returned; `Coverage` was just empty.
- **The before/after report of `stave diff` has `"kind": "COMPARISON"`**, no
  longer `"ATTESTATION"`. It compares two folders of snapshots and signs
  nothing. Its other fields are the same. Change scripts that read `kind`.
- **A `ChainsDir` that is missing or has no chains is an error in `stave.Apply`.**
  It ran the built-in chains instead, so a typing mistake in the path went
  unnoticed. `Readiness` and `stave plan --chains` refuse such a folder too.
- **A control folder that gives no controls is an error**, also next to
  `builtin`, on the command line (exit code 2) and in the Go library
  (`stave.ErrNoControls`). An empty folder beside `builtin` was ignored without
  a word, and an empty folder alone crashed `stave apply`.
- **Chains now fire only when they show what they say. After the update, some chains
  are gone from your results, some have a new ID, and some are less severe.** Nothing
  in your account changed, and the findings of the single controls stay.
  `sagemaker_notebook_exposure`, for example, fired on root access and missing
  encryption alone, without any internet access.

  **Save old results again.** Run `stave apply` and `stave ci baseline save` once with
  this version. Older files don't say when a chain fires, so `stave diff` on two files
  and `stave ci baseline check` can call a chain `undecided` (exit 5) that you really
  fixed. They no longer call a chain resolved only because its rule, its ID or the
  field that links its resources changed; the new field `reason` says why.

  **Seven chains have a new ID.** Change it where you use it, such as in filters. Stave
  itself knows that old and new are the same chain, also in a saved baseline.

  | Old | New |
  |---|---|
  | `cloudflare_production_misconfiguration` | `cloudflare_devmode_weak_tls` |
  | `efs_phi_exposure_path` | `efs_root_access_not_denied` |
  | `eol_database_phi_exposure` | `eol_database_unencrypted_or_public` |
  | `lambda_shadow_admin` | `lambda_code_change_passes_any_role` |
  | `sagemaker_notebook_to_production` | `sagemaker_notebook_passes_any_role` |
  | `shadow_admin_by_accumulation` | `role_outgrew_its_purpose` |
  | `unsigned_production_image` | `unsigned_image_overprivileged_role` |

  **Eleven chains are less severe.**
  - High, not critical: `agent_credential_exfiltration`, `agent_sandbox_escape_path`,
    `agentic_soc_exposed_pivot`, `bastion_bypass_unmonitored`,
    `data_exfiltration_staging`, `ecs_ssrf_credential_theft`,
    `eventbridge_injection_surface`, `sagemaker_notebook_passes_any_role`,
    `shadow_api_exposure` and `vpc_lateral_movement`.
  - Medium, not high: `ecr_pullthrough_poisoned_image`.

  **79 chains have a new rule, and most need more to fire.** The control that shows the
  main fact must fail. Where the others are a choice, the text says "at least one of".
  Some that you may notice:
  - A Lambda function counts as open to everyone only when its URL has AuthType NONE
    and its own policy lets everyone in. With a strict policy, callers get a 403 error.
    This is about `lambda_public_exposure`, `lambda_resource_exhaustion`,
    `lambda_total_compromise`, `lambda_blind_execution` and
    `lambda_url_role_sensitive_path`. `CTL.LAMBDA.URL.AUTH.001` finds the same
    functions as before, but its text no longer says that such a policy has no effect.
  - `lambda_public_ddos` is only about API Gateway routes without a login, and
    `shadow_api_exposure` only about REST APIs. Function URLs are in the chains above.
  - `public_phi_exposure` needs one bucket that is public and tagged PHI.
  - `enclave_egress_violation` needs a VPC that its owner marked as egress-restricted.
    One open security group no longer fires it.
  - `staging_endpoint_exposed` needs one unused non-production resource that is
    exposed. If anyone can read such a bucket, the new, critical chain
    `stale_staging_open_to_anyone` fires.

  **More chains are in `unchecked_chains`.** Stave lists a chain there when it may
  apply, but your snapshot lacks a field, and names it in `missing_fields`:
  - `account_id`, or another field that links resources, such as `network.vpc_id`.
    Before, such chains were left out silently.
  - `compute.policy.public_invoke` and
    `compute.policy.public_invoke_has_source_condition` for the Lambda chains above.
  - `scp_organization_id` for `kms_ransomware_enablement_path`. For a key in the
    management account it stays there, because service control policies don't apply
    to that account.

  **If you write your own chains:** `former_ids` names the old IDs of a renamed chain,
  and `linked_by_id` names the controls whose resource is found by its own ID.
  `stave apply --include-atomic` and baselines save the rules in `chain_rules`.
  EvalVersion is stave-cel/1.18.
- **`CTL.BEDROCK.KB.MARKER.INDEXES.001` is undecided, not passed, when
  `target_bucket_arn` is missing.**

- **Flags that Stave removed, moved or refuses now. A script that passes one of
  them stops with exit 2, and the message says what to do.** Before, Stave
  accepted these flags and ignored them.

  Removed, because they did nothing. Delete them:
  - `--yes`, `-y` and `--log-timings`, in every command.
  - `apply --baseline`. To fail only on new findings, use `stave ci gate
    --policy fail_on_new_violation`.
  - `apply --freshness-threshold` and `--skip-freshness`. No report showed their
    result. To stop on old snapshots, use `--assert-recent`.

  Moved from every command to the ones that use them. Put them after the command:
  - `--strict`: `stave apply --strict` and `stave lint --strict`.
  - `--force`: `stave ci baseline save --force`. It now works: it overwrites
    the file that `--out` names. Before, the save failed.

  Refused where they have no effect:
  - `--path-mode`, except in `apply`, `diff` and `ci baseline check`. The check
    now follows it: it prints file names, and whole paths with `full`.
  - `--quiet` in `version` and `completion`.
  - `--allow-symlink-output` in a run that writes no file. It now also works for
    `ci baseline save` (with `--force`, if the file exists) and for `exempt`.
  - `ci gate`: flags that the policy doesn't use. `--baseline` needs
    `--policy fail_on_new_violation`; with the default policy it never compared
    anything.
  - `apply --all` with `--format`, `--pack`, `--services`, `--include-atomic`,
    `--findings-only` or `--indeterminate-only`. `--all --indeterminate-only`
    printed "All evaluated controls passed" when they had not.
  - `apply --observations -` with `--assert-recent`.
  - `lint --in` with flags for a whole folder, such as `--assert-recent`;
    `lint --exempt-file` with any other input or output flag;
    `lint --schema-version` without `--in`.
  - `--template` with `--format`, in `lint`, `diagnose` and `diagnose finding`.
  - `plan --chains` and `--no-pager` without `--observations`.

  `STAVE_QUIET` and `STAVE_PATH_MODE` can stay set: a command that can't use one
  doesn't read it.
- **`--quiet` hides the result in every command and every format, and nothing
  else.** Before, `diagnose control`, `exempt list`, `ci baseline` and others
  ignored it, and JSON was still printed. **`stave apply --quiet --format json >
  file` now writes an empty file: remove `--quiet`.** Warnings, such as "assets
  were not evaluated", now stay.
- **`stave ci baseline check`, and `stave diff` on two evaluation files, end with
  exit 5 when nothing is new, but something is not seen or undecided.** Before,
  they could end with 0. Exit 3 still wins when something is new. With
  `--fail-on-new=false` both only report, and end with 0.
- **`exempt list` hides what is past its expiry date, and marks it `EXPIRED` with
  `--expired`.** Before, such an entry was still listed as `ACTIVE`.
- **A value that Stave doesn't know is an error (exit 2) in every command.**
  Before, `lint --check`, `apply --exclude-lifecycle`, `diagnose --case`
  and `exempt list --format` and `--type` accepted any word and gave a result
  that looked right.
- **An extra word is an error (exit 2) in every command.** `exempt list extra`
  ignored it, and `stave ci gaet` printed the help and ended with 0.
- **`exempt list --format json` follows `--type` and `--expired`, like the
  table.** Before, it listed every entry. To get revoked and expired entries
  too, add `--expired`.
- **`apply --verbose` also shows the warnings,** as the message "Run with
  --verbose to view" says. Before, it only added evidence to the report.
- `diagnose finding --template` works. Before, it was ignored.
- **Every command reads the same environment variables.** Each variable stands
  for one flag, and every command that has the flag reads it. The flag wins.
  Before, `apply` read `STAVE_OBSERVATIONS`, `STAVE_FORMAT` and
  `STAVE_EVAL_TIME`, and `lint`, `diagnose`, `plan`, `diff` and `ci gate`
  ignored them.
  **If you have one of these set, results can change:**
  - A command that ignored the variable now uses it.
  - A bad value stops the run (exit 2) and names the variable. Before,
    `STAVE_QUIET=maybe` was ignored and `STAVE_FORMAT=bogus` ended with 4. Each
    command accepts its own formats, so `STAVE_FORMAT=sarif` works with `apply`
    and `lint` and stops the others.
  - A name that looks misspelled, such as `STAVE_SANITISE`, gives a warning.

  The help names the variable of each flag, such as `(env: STAVE_FORMAT)`.
- **A missing observations folder is an input error (exit 2) in every command.**
  `ci gate` ended with 4.
- **`stave lint` and `stave apply` start faster.** `lint` no longer loads all
  built-in controls just to see if one of your IDs is also a built-in one: on a
  small folder it takes 0.2 s instead of 0.7 s. The built-in controls are
  checked against the schema when Stave is tested, not again on every run.
  Your own controls are still checked every time. Output and exit codes don't
  change.
- **`stave diff` calls something a fix only when it saw the fix. Scripts that
  use it may now get exit 3 or 5 instead of 0.** This is about two observation
  folders:
  - A finding is in `remediated` only when the newest snapshot of the asset's
    collector shows the asset and the control passes. Before, a finding was also
    "remediated" when its asset or a field was missing.
  - New list `not_seen`: the asset isn't in the newest snapshot, with the time
    it was last seen. New list `undecided`: the asset is there, but data is
    missing. Chains get `open_chains`, `not_seen_chains` and
    `undecided_chains`.
  - Exit 3: findings or chains remain, or new ones appeared. Findings that
    remained used to give exit 0, although the help said 3. Exit 5: none
    remain, but some are not seen or undecided. Exit 0: everything was seen and
    is fixed.
  - Old files in the "after" folder no longer change the result.
  - "Newest" is per collector, grouped as for `--assert-recent`. Teams that
    share a folder can collect at different times.
- **`stave diff` on two evaluation files** has the same new lists, `not_seen`
  and `undecided`. Make both files with
  `stave apply --include-atomic`. A file that doesn't list its assets, such as
  an older one, gets a note, because a missing asset can't be told from a fix.
- **`stave ci baseline check` calls a finding `resolved` only when it saw the
  fix.** Before, a finding was also "resolved" when its asset or a field was
  missing. It has the same new lists as `stave diff`, `not_seen` and
  `undecided`. Make the evaluation with
  `stave apply --include-atomic`, and save the baseline again: an older one
  doesn't say which controls and assets a chain was made of, and you get a
  note. `--warn-on-resolved` also warns about findings that are not seen.
- **`stave apply` says when an asset is missing from the newest snapshot.** It
  still keeps the finding. Text, JSON (`asset_last_seen_at`, `unseen_assets`)
  and SARIF now show when the asset was last seen. With `--include-atomic`, the
  JSON also lists all `assets`, with the time each was last seen. An undecided check has `passes_now` when only
  its history is too short.
- **`--assert-recent` checks every collector. A run that passed before can
  fail.** It used to look only at the newest file in the folder, so one team's
  fresh file hid that another team's collector had stopped. `stave apply` and
  `stave lint` now group the files by who made them (`source_type`, `tool`,
  `provider` and `collected_by` in `generated_by`) and check the newest file of
  each group. The error (exit 2) names every group that is too old, with its
  age. To fix it, collect again, allow more time, or remove the files of a
  collector you no longer use. Teams that use the same tool need a different
  `collected_by`.
- **Two files that contradict each other now stop the run. A run that passed
  before can fail.** When two observation files have the same `captured_at` and
  describe the same asset or identity differently, `stave apply`, `stave lint`
  and the other commands that read the folder stop with exit 2. The error names
  the asset, both files and the fields that differ. Before, the file name
  decided which one counted. To fix it, delete the wrong file or collect again.
  Identical copies are fine, and with different times the newest still wins.
- **File names no longer change a result.** Stave now orders snapshots by
  capture time, not by file name. Before, when names and times didn't sort the
  same way, attack chains could use an older snapshot. Assets that no control
  evaluated are now listed from every file of the newest time, not only the
  first. `stave lint` no longer warns with `SNAPSHOTS_UNSORTED` about a folder.
- **`docs/extractor-prompt.md` is now a prompt.** Paste it into a local
  language model with your AWS JSON to get an `obs.v0.1` snapshot, then check
  the result with the commands on the page. The overview of the Lean
  extractors moved to `docs/extractor-overview.md`.
- **`stave diff BEFORE AFTER` (two observation folders) uses the built-in
  catalog** when `--controls` is not given. It used to read `./controls`;
  pass `--controls ./controls` for the old behavior.
- **`stave apply` warns only about collector-contract fields with the wrong
  type.** Fields that were not collected no longer count; they already make
  the controls that read them inconclusive. `stave lint --check
  collector-contract` still reports everything.
- **`scripts/quickstart.sh` removed.** It only wrapped `stave plan` and
  `stave apply`; the README and `docs/WORKFLOW.md` show those commands.

- **An absent list compared with `any_in_field` is unknown, not safe.** A
  control such as `CTL.IAM.POLICY.SERVICEWILDCARD.001` passed (exit 0) when
  the principal's list was missing; it is now listed in `indeterminate`
  with the missing field (exit 5), like its complement
  `not_subset_of_field`. EvalVersion is stave-cel/1.8 so cached assessments
  are recomputed.
- **Each `stave apply` run is about 8x faster (1.4s to 0.18s on a
  one-control case).** The on-disk CEL compile cache is removed: loading
  its file cost more than compiling the expressions a run uses, so
  `STAVE_DISABLE_CEL_CACHE` is gone and `~/Library/Caches/stave/cel`
  (or `$XDG_CACHE_HOME/stave/cel`) can be deleted. The control-pack index
  is now built only by commands that read packs, and the observation
  schema is compiled once per process instead of once per load.
- **The e2e suite runs in about 2 minutes instead of about 60.** Cases
  run in parallel and each run turns off the assessment cache, so a case
  tests evaluation instead of a result cached by an earlier run. CI runs
  it as one job, no longer split across four runners.
- **`make e2e`, `make test-e2e` and the CI e2e job run the e2e cases
  again.** Since 2026-09-21 the suite needed `-tags e2e`, which none of them
  passed, so they reported `ok` with no tests run. They pass the tag now.
  `docs/TESTING.md` explains how to run the suite or one area of it.
- **`scripts/aws-snapshot.sh` prints the commands that finish the job.**
  After capturing, it prints the iam-lean `transform` command with your
  account ID and `--now` set an hour before the capture, then the
  `stave apply` command. The README Quick Start shows the same path,
  tested end to end on the AWS emulator.
- **`scripts/aws-snapshot.sh` captures inline policy documents.** It saved
  only the policy names, so a user with an `Action: *` inline policy got no
  IAM finding. It now fetches each document with `get-user-policy`,
  `get-group-policy` and `get-role-policy`.
- **`scripts/aws-snapshot.sh` captures S3 bucket policies.** A bucket made
  public by its policy, the most common S3 exposure, was invisible to the
  capture path. The script now also captures ACL, versioning, logging,
  ownership, lifecycle, object lock, website and CORS. A denied S3 read was
  recorded as "not configured"; it is now recorded as denied, so the bucket
  is reported as not provable instead of looking unset.
- **Transform conformance pairs.** `testdata/transform-conformance/` holds
  capture files and expected obs.v0.1 output for IAM, S3, EC2, EBS, KMS and
  CloudTrail; `go run ./internal/tools/transformconformance -- <command>`
  checks a transform against them. It fails on a missing or extra file and
  on invalid JSON, and when there is nothing to check.
- **Reasoning examples call `stave-reason export sir`.** The 36 example
  scripts that export facts find `stave-reason` on `PATH` or in
  `STAVE_REASON_BIN`. Solver calls use the solvers' own time limits instead
  of `timeout`, which macOS lacks. `perturbation-analysis` and
  `z3-forbidden-state` are removed: they need the removed
  `export controls`.

- **Every example runs.** 13 example scripts stopped at once under macOS's
  bash 3.2 (empty argument array with `set -u`); they run again. The demo
  expected outputs record that controls whose field is missing now report
  INDETERMINATE instead of a finding. `make verify-encoding-*` export facts
  with `stave-reason` (`STAVE_REASON`) and fail when an export fails; they
  used to call the removed `stave export sir` and skip every case.

### Removed

- **Examples that cannot run from a public checkout:** `ci-gate` (its
  script and CI templates pass raw AWS Config logs to `stave apply`, which
  reads only obs.v0.1 snapshots) and `reasoning-trace` (it reads results
  from a demo outside this repo).
- **The network proof code** (`internal/core/network`,
  `stave.NetworkEnumerateConfig`, `stave.NetworkProveConfig`,
  `stave.DefaultSSHPort`): nothing called it since its commands left.
- **The fact encoders and `smtlib` package** moved out of Stave into
  `stave-reason`, with the reference page for graph export and its
  integrations (GraphML, Cytoscape, Neptune), whose command no longer
  exists.

- **No message points at a removed tool.** `stave plan`'s closing line, the
  capabilities catalog (gaps and contract now use `stave plan`) and the
  unknown-archetype error (now lists the valid IDs) no longer name
  `stave-collect` or `stave-author`. `stave doctor` drops its graphviz check:
  nothing in Stave writes DOT any more.
- **`stave diff BEFORE_DIR AFTER_DIR` reports compound chains.** Both
  states now run chain detection as `stave apply` does; chains that opened
  are listed in `new_chains` and count as a regression (exit 3), chains that
  closed in `closed_chains`. The evaluation-file diff already matched chain
  findings by `finding_id`.
- **A check that could not decide is reported, never dropped.** Duration,
  recurrence and prefix-exposure checks that came back inconclusive (for
  example, snapshots too far apart to prove a duration bound) used to be left
  out of the output, so such a run could report COMPLIANT or AT_RISK with
  exit 0. They are now listed in `indeterminate` with `gap_cause:
  inconclusive` and a `reason` (in SARIF, the message and `stave/reason`),
  and the run is INCONCLUSIVE, exit 5.
- **The allowed gap between snapshots is the control's own window**, not a
  fixed 12 hours: a gap shorter than the window cannot hide an exposure that
  outlasts it. Daily snapshots with a 7-day max-unsafe are decided; a 10-day
  gap is not. A zero-window duration control has no coverage requirement.

- **`stave ci gate --in -` reads the evaluation from stdin**, so
  `stave apply --format json ... | stave ci gate --in -` needs no file.
  Stdin gets the same strict schema check as a file: a forged evaluation
  is rejected with exit 2. The library has the same option:
  `stave.GateConfig.Evaluation`, an `io.Reader` read instead of
  `EvaluationPath`.

- **Every asset type a control names now has a schema.** 204 of the 313
  asset types the catalog names had no asset-type schema, so their assets
  were not type-checked. Their generated schemas are added and dispatched
  from `observation.schema.json`, and `TestControlFieldsAreDeclared` now
  fails when a control names an asset type without one.

- **Every field a control reads is declared in its asset-type schema.**
  51 of the 109 asset-type schemas were stale against the catalog; they
  are regenerated (`stave-utils/genassetschemas`), which declares the
  1,213 (asset type, field, control) gaps that were held in a shrink-only
  baseline. The baseline file is gone: any undeclared field now fails
  `TestControlFieldsAreDeclared`. Snapshots of these types are now
  type-checked on those fields too.

- **`pkg/stave` is the library API only.** CLI-only logic moved to
  `internal/cli/ops/{apply,ci,diff,diagnose,exempt}`: acceptance-file
  editing, baseline save/check, gate rendering, bundle and drift diffs,
  remediation verification, diagnose, fingerprint explain, bisect, the
  standard/profile apply pipelines and project validation.
  `pkg/stave/internal` became `internal/facade`, shared by both. `cmd/`
  may import `internal/cli/**`; `internal/cli` must never import `cmd/`.
  The public surface is now Apply, BuildAssessment, Gate, Validate,
  ExplainControl, SuggestControlIDs, AssetTypeExamples, BuiltinControls,
  Gaps, Readiness, DiffSnapshots, DiffAssessments, LoadAssessment,
  LoadSnapshots and GetCapabilities. No CLI behavior changes.
- **`out.v0.1` is a complete, tested contract.** The output schema now
  declares and types every field `stave apply --format json` writes
  (previously 349 of 418 field paths were undeclared): compound findings
  (`chain_findings`, which now require `finding_id`, `chain`,
  `controls_failing`, `compound_score`, `severity` and `narrative`),
  `indeterminate`, `near_miss_chains`, `marker_findings` and the rest.
  `findings` and `marker_findings` reuse `finding.v1` by `$ref`. Both
  schemas accept unknown fields, so a newer document does not break an
  older reader; `finding.v1` no longer rejects them. A test fails when
  Stave emits a field the schema does not declare. See
  `docs/contract/output.md` for what the fields mean and what counts as a
  breaking change.
  - `stave apply` checks the document it writes against the schema; it
    used to check the internal form, which marshals differently.
  - `stave.RunFixLoop` writes `evaluation.before.json` and
    `evaluation.after.json` in the `out.v0.1` form `stave apply` writes,
    instead of the internal form.

### Fixed

- **The Python wrapper for agents no longer says PASS when an attack chain
  fires.** It left out the findings that belong to a chain, although Stave
  exited 3. It also passed `--now`, which Stave no longer has, and now says so
  when Stave could not decide every control.
- **Seven EventBridge and Route 53 controls now check the resource they
  describe, so new findings may appear.** They listed the type of another
  resource, and the problem they describe was never reported:
  `CTL.EVENTBRIDGE.BUS.PUBLIC.001` and `CTL.EVENTBRIDGE.BUS.CROSSACCOUNT.001`
  now apply to `aws_eventbridge_bus`, `CTL.EVENTBRIDGE.SCHEMA.PUBLIC.001` to
  `aws_eventbridge_schema_registry`, `CTL.EVENTBRIDGE.REPLICATION.001` to
  `aws_eventbridge_global_endpoint`, and `CTL.ROUTE53.TRANSFER.001`,
  `CTL.ROUTE53.DOMAIN.AUTORENEW.001` and `CTL.ROUTE53.PRIVACY.001` to
  `aws_route53_domain`. They no longer apply to `aws_eventbridge_rule` and
  `aws_route53_hosted_zone`.
- **The chain `route53_dns_compromise` can fire.** It needed an unlocked domain
  and a dangling DNS record on one asset, which never happens. It now links the
  record to its domain: the record's `network.dns.zone_name` must be the asset ID
  of the domain, such as `example.com`. New critical chain findings may appear.
  A record without `zone_name` puts the chain in `unchecked_chains`.
- **DNS records typed `aws_route53_record` are now checked, so new findings may
  appear.** The 24 controls for records, such as `CTL.ROUTE53.DANGLING.001`,
  listed only `aws_route53_hosted_zone`, so a dangling record with its own type
  was never reported. They now list both types. The chain
  `route53_dns_compromise` can fire for such a record too.
- **EFS, FSx, Elastic Beanstalk and Verified Permissions assets reach all their
  controls under both spellings** of their type, such as `aws_efs_file_system`
  and `aws_efs_filesystem`. Before, each spelling reached only some of the
  controls, so more findings and undecided controls may appear.
- **Three controls no longer fire when the setting is `false`.**
  `CTL.LIFECYCLE.STAGING.STALE.001` fired on resources that are in use,
  `CTL.RDS.ALARM.REPLICATION.001` on instances without a read replica, and
  `CTL.AZURE.LOGANALYTICS.ACCESS.001` on workspaces without internet access.
  They fire on `true`, pass on `false`, and are undecided when the value is
  missing. `CTL.LIFECYCLE.STAGING.STALE.001` also asks only for the fields that
  the resource type has.

- **`stave lint --strict` no longer says "Validation passed" when warnings make
  it fail.** It now says "Validation failed: --strict treats warnings as
  errors", and `valid` in the JSON is `false`. The exit code is still 2.
- **`stave apply --trace` writes its entries in a fixed order,** by control and
  then by asset, so two traces can be compared.
- **`stave apply --trace` no longer writes an empty trace** when the same run was
  made before. Stave took that answer from its cache, which has no trace.
- **Names leaked although you asked to hide them.**
  - `STAVE_SANITIZE=1` did nothing: the help promised it, but the variable
    didn't exist, so every real name was printed without a warning. It now
    works like `--sanitize`, for every command. `--sanitize=false` still wins.
    A value that isn't clearly yes or no stops the run (exit 2).
  - `stave diagnose trace --sanitize` and `stave diagnose bisect --sanitize`
    printed real names. They now mask them, in text, JSON and errors.
  - The first folder of a relative path stayed in errors and logs, such as
    `canary-corp/<redacted>`, and so did parts of a path with spaces or a
    Windows path. Now every folder is masked.
  - An error about the command line itself ignored `--sanitize`, such as
    `stave apply my-bucket --sanitize`. Now an error never repeats a word that
    you typed, unless it is a command, a flag or a control ID.
  - The "Help" link of an error could quote a name.

  If you shared output made with the variable or with those two commands,
  check it for real names. `ci baseline check`, `ci gate` and `plan` accept
  `--sanitize` now. `ci baseline save` and `exempt` still refuse it, because
  their files need the real names; they refuse the variable too.
- **`STAVE_PATH_MODE` works,** as the help said. It stands for `--path-mode`.
- **`stave diff` on two evaluation files follows `--path-mode`.** It printed the
  whole path of both files. It now prints only the file names, like `apply`;
  use `--path-mode full` for the whole paths.
- **`stave lint` no longer asks for `true` or `false` where an ARN belongs.** The
  collector contract said "boolean" for 23 fields that controls only test for
  being present or missing, such as `ai.knowledge_base.target_bucket_arn`.
  Following that advice stopped the chain that joins resources by this field.
  22 of these fields now have no type, so lint accepts any value.
  `ai.knowledge_base.target_bucket_arn` is a string.
- **`classified_data_unprotected_storage` fires only on classified buckets.
  Results may change.** Any two of its storage controls used to complete it, so
  it fired on buckets with no sign of classified data. It now needs the bucket's
  `data-classification` tag, plus one of: public, not encrypted, not logged. With
  no tag, or when the tags weren't collected, it is listed in `unchecked_chains`.
  With another tag, such as `internal`, it doesn't apply. The marker replaces
  `CTL.DATACLASS.TAG.INVERTED.001`, which also needed public access and a field
  that the S3 snapshot script doesn't collect.
- **A fact that couldn't be read no longer completes an attack chain. Results may
  change.** Some chains use marker controls, which record a fact such as "this
  bucket is tagged phi". A marker whose tag or field was missing counted as true,
  so an untagged bucket was treated as PHI. Five chains no longer fire when the
  tag or field is missing:
  - `cognito_unauth_phi_s3`
  - `bedrock_rag_phi_exposure`
  - `bedrock_agent_tool_phi_exposure`
  - `sagemaker_notebook_production_escape`
  - `intent_expiry_unclassified_ai_datasource`

  They are listed in `unchecked_chains` instead, with the missing field, and the
  marker is no longer in `marker_findings`. With the right tag they fire as
  before.
- **Attack chains are named in every output that lists findings.**
  - `stave diff --format text` printed a chain as `on arn:... ()`. It now prints
    its name, the resource and what the chain is, before single findings. This
    covers new and resolved chains.
  - A few chains are made only of facts, such as "this bucket holds PHI", so
    they fire without a finding of their own. For these, `stave apply` printed
    "No violations found" and `--all` printed "All evaluated controls passed",
    although the exit code was 3. Both now show the chain.
  - `stave apply --all` and the pull request comment of the `stave-verify`
    action left chains out. Both now list them first.
  - In SARIF, once a chain fired, undecided results pointed at the wrong rule.
- **`stave ci gate --policy fail_on_overdue_upcoming` now respects
  `--max-unsafe`. Results in your CI may change.** The gate ignored the value, a
  wrong one included, and gave a control without its own limit no time at all. It
  now fails (exit 3) only when
  an asset has been unsafe for longer than the control's own limit, or than
  `--max-unsafe` when the control has none. The default is 7 days. A value that
  isn't a duration is exit 2.
- **Missing data is undecided in that policy, not overdue. Results in your CI may
  change.** A control that Stave couldn't decide was counted as overdue. It no
  longer is, but the gate doesn't pass either: with nothing overdue it exits 5,
  as the other policies do. A folder without snapshots used to pass; it is exit 2
  now. The gate evaluates the way `stave apply` does.
- **Accepted risks no longer fail that policy.** Pass the file written by
  `stave exempt` with the new flag `--acknowledgment-file`, as for `stave apply`.
- **`risk_signals` in `stave apply` leaves out controls that missing data left
  undecided.** They were listed as overdue, due or upcoming. A control that is
  undecided only because the snapshots cover too little time keeps its "upcoming"
  or "due now" signal: the asset is known to be unsafe now.
- **`stave apply --max-unsafe 0` now allows no unsafe time. You may see new
  findings.** It silently used 7 days, and so did `STAVE_MAX_UNSAFE=0`. Without
  the flag the limit is still 7 days. `ci gate`, `diff`, `diagnose` and `lint`
  already read 0 this way. In the Go library, `Config.MaxUnsafe` of 0 still means
  "not set".
- **`stave ci gate` says how many assets no control evaluates**, in the text and
  as `unevaluated_assets` in the JSON, for all three policies. The number doesn't
  change pass or fail.

- **False warnings about chains.** A chain that names a control left out by
  `ControlIDPrefix`, `--pack`, `--exclude-lifecycle` or `--exclude-controls`,
  or a built-in chain used with `--controls ./dir` alone, no longer logs
  "chain references non-existent control". If your own chain names a built-in
  control that wasn't loaded, the warning now says so and how to load it.
  Which chains fire doesn't change.

- **`--sanitize` showed names that it should have hidden. Check any output that
  you already shared.** Look for your bucket and role names, ARNs and 12-digit
  account IDs. Before this fix:
  - `stave apply` could show them in chains and near misses, in fix text, in map
    keys, in account IDs stored as numbers, in the reasons of your acceptance
    file, in the `--trace` file, and in logs.
  - `stave diagnose finding` and `stave diff` of two files didn't hide them at
    all. `stave diff --drift` showed the old and new values, and `stave lint`
    showed asset IDs.
  - Error messages could show asset names, GovCloud and China ARNs, and whole
    paths.

  These are hidden now, and tests check every command and format that takes the
  flag, with ARNs of three AWS partitions. `docs/SECURITY.md` lists what is
  masked and what stays visible.
- **The `stave-verify` GitHub Action now fails when all findings are part of
  attack chains.** It used to report them as `pass`, so a workflow that passed
  before may fail now, without any change to your snapshot. The findings are not
  new: they were missed.
- **The `stave-verify` GitHub Action: `now` and undecided controls.** The `now`
  input failed, because it passed the removed `--now` flag. A snapshot with only
  undecided controls failed the step; its status is now `undecided`, and the pull
  request comment gives the number.
- **`examples/demo-ai-security` runs without `stave-reason`.** It skips Act 3
  and says so. `examples/README.md` now marks what each example needs and
  lists the ones that run with Stave alone first.
- **Two examples use `--eval-time`.** `compliance-evidence/generate_evidence.py`
  took `--now`, so its own `run.sh` failed. `compare-engines` passed `--now`
  to `stave apply` and hid the error; it now stops on one.
- **The missing-field docs match what Stave does.** A missing field
  is normally undecided, not a pass; `docs/evaluation-semantics.md` said
  otherwise. It lists the exceptions and the built-in controls they can
  affect, and tests compare both with Stave.
- **A control with no data is no longer shown as a safeguard that holds.**
  Each entry in `near_miss_chains` now has `missing_control_state`:
  `holding`, `undecided` or `not_evaluated`, and the default text output says so
  too. EvalVersion is stave-cel/1.12.
- **A chain counts only for findings on its own assets.** A chain that fired
  on one asset marked the same finding on every other asset `exploitable`
  and repeated near misses for each asset. This can lower a finding from
  `exploitable` to `one_away` or `reachable`.
- **`stave.Apply` uses the current time when `Config.EvalTime` is zero**, as
  documented. It used the latest snapshot's time, so unsafe durations get
  longer for library users who leave `EvalTime` unset. Set it for fixed
  output.
- **`stave diagnose finding` suggests `stave diagnose trace`**, with the flags
  it needs, instead of `stave trace`, which does not exist.
- **The verbose chain view lists the failing controls as the ones to fix.**
  "Fix any of" listed the chain's controls that were not failing. It now also
  says how many to fix when one is not enough. `missing_safeguards` in JSON
  is unchanged.
- **`CTL.S3.REPLICATION.002` finds PHI copied within one region.** It only
  fired on an empty `destination_region`, so a bucket copying to its own
  region passed. It now reads `storage.replication.destination_cross_region`
  (boolean). Snapshots without that field are undecided for this control, so
  collectors must add it; `destination_region` is no longer read.
- **A changed acceptance file is no longer ignored by the assessment cache.**
  With a fixed `--eval-time`, changing the acknowledgments or exceptions in
  `--acknowledgment-file` returned the previous run's result. Every rule
  field is now in the cache key, and older cache entries are ignored. If the
  key cannot be built, the run skips the cache.
- **Text output marks accepted findings**: `ACCEPTED by NAME (expires:
  DATE)`. Exceptions record no name, so their line says so.

- **Non-Goals and a library ratchet.** `docs/ARCHITECTURE.md` lists what
  Stave does not do; `pkg/stave/api_ratchet_test.go` fails on any new
  `pkg/stave` export until it is added to `testdata/exported_api.txt` by
  hand (186 exports today), so the library surface can only shrink.
  DOCTRINE no longer cites the missing `features/scope.yaml` or the
  `--in -` pipe, which `ci gate` does not support.
- **`stave plan --observations` lists missing fields.** A new
  `missing_fields` list has one row per control, observed asset type and
  field the control reads that no snapshot carries: what the transform must
  add. The field-coverage analysis behind it no longer computes summary
  counts, framework coverage percentages or a grouped shopping list.
- **`stave plan --services/--pack` lists the fields to emit.** One row per
  control, asset type and observation field it reads (`asset_type`, `field`
  in JSON), instead of one row per control: the contract a transform must
  meet for those controls to decide. `--services` now selects every catalog
  control of those services directly, not only the controls some pack lists
  (`--services iam` went from 39 to 350 controls, including the escalation
  controls).
- **New status INCONCLUSIVE.** A run with no violation but with indeterminate
  checks or unevaluated assets used to say `COMPLIANT` while exiting 5. It now
  says `INCONCLUSIVE` (`stave.StatusInconclusive`). `COMPLIANT` means every
  check of every asset was decided and none failed. Order: `NON_COMPLIANT` >
  `INCONCLUSIVE` > `AT_RISK` > `COMPLIANT`. Exit codes are unchanged.
- **Findings must name an input asset.** Stave refuses to write an assessment
  with a finding whose `asset_id` is not in the input (exit 4,
  `stave.ErrOutputContract`).
- **`stave.ApplyJSON` returns validated out.v0.1 bytes.** The same
  evaluation as `stave.Apply`, as the JSON `stave apply --format json
  --include-atomic` writes, checked against the output schema and every
  finding against finding.v1 before it is returned. A failure there wraps
  the new `stave.ErrOutputContract` (Stave's fault, exit 4); bad input still
  fails with `stave.ErrSchemaValidation`.
- **A check that passes only because data is missing is now INDETERMINATE
  (exit 5), not a pass.** An absent or `null` field is treated as unknown;
  when the control could still fire depending on it, the check is listed in
  `indeterminate` with its `missing_fields`. For example,
  `{"create_policy_version": {"present": null}}` used to report `COMPLIANT`
  with exit 0. A pass that holds regardless of the missing field stays a
  pass, and only controls with `applicable_asset_types` report gaps.
  `EvalVersion` is now `stave-cel/1.5`, so cached assessments are recomputed.
- **IAM user and role schemas declare every escalation field controls
  read** (108 fields, all booleans except `put_group_policy.resource_scope`).
  A wrong type, such as `can_escalate_to_admin: {"present": true}`, is now
  rejected instead of leaving the control silent. A new test fails when a
  control reads a field its asset-type schema does not declare.
- **All 109 asset-type schemas now apply.** Only 40 were wired into the
  observation schema, so assets of the other 69 types (EKS, Transit Gateway,
  VPC, KMS alias and grant, IAM policy and others) skipped type checks. A
  test now fails when a schema file is not wired in.
- **Input with no assets is rejected (exit 2), not reported `COMPLIANT`.**
  An empty export used to pass. One empty snapshot in a series is still
  accepted.
- **Observations with a repeated JSON key are rejected (exit 2).**
  `{"present": true, "present": false}` used to load with the last value,
  so a control could stay silent. The error gives the JSON Pointer of the
  repeated key. Applies to files, stdin, bundles and `stave.Apply`.
- **Saved assessments load their `indeterminate` list.** The loader read
  `indeterminate_findings`, a key `stave apply` never writes, so `ci
  gate` and `ci baseline check` saw no indeterminate results in a saved
  file and relied on the summary count instead.
- **`stave apply --acknowledgment-file` now applies everything
  `stave exempt` writes.** Exceptions (`stave exempt except`) and asset
  exemptions (`stave exempt asset`) in the acceptance file were silently
  ignored; only acknowledgments took effect. A revoked acknowledgment
  (`status: revoked`) also still suppressed its finding. All three kinds
  now change the output, and revoked entries are skipped.

- **`stave ci gate` failed runs whose only findings were acknowledged.**
  An acknowledged finding stays in `findings` but is left out of
  `summary.violations`, so `apply` reported `COMPLIANT` while the gate,
  which counts listed findings, exited 3. The output now marks it
  `"status": "SUPPRESSED"` with its `suppression` record (rationale,
  approver, dates, validity), and the gate, baseline and diff skip
  suppressed findings. Acknowledgment suppressions now carry their
  expiry in `suppression.expires` (it read `never`), and a saved
  `"expires": "never"` now loads instead of failing with exit 4.
  `finding.v1` declares both fields.
- **`stave ci gate`, `ci baseline` and `diff` could pass when there were
  compound findings.** By default `stave apply --format json` lists only
  compound (chain) findings when chains fire, leaving `findings` empty.
  Earlier versions counted only that list, so `ci gate --policy
  fail_on_any_violation` passed (exit 0) an evaluation that `apply` failed
  (exit 3), and baseline checks, `fail_on_new_violation` and `diff
  --fail-on-new` missed a new compound finding.
  - `fail_on_any_violation` now fails on listed findings,
    `summary.violations` or compound findings, and reports violations and
    compound findings as separate numbers.
  - Baselines, baseline checks, `fail_on_new_violation` and `diff` compare
    compound findings by `finding_id`. New baselines carry
    `records_compound_findings: true`; against an older baseline,
    compound findings count as new and the output says why.
  - A comparison (`ci baseline save`/`check`, `fail_on_new_violation`,
    `diff`) refuses a compound-only evaluation, whose single-control
    findings it cannot see, with exit 2 and `Fix: re-run stave apply with
    --include-atomic`.
- **`stave apply --all` and `--new-only` exited 0 when some assets could
  not be checked.** They now exit 5, like plain `stave apply`.
- **`stave-grc attest keygen --force` kept an existing key file's wider
  permissions.** An overwritten file is now narrowed to the requested mode
  (0600 for the private key).
- **`EvaluateStandard` ignored `RequireSigned` when no `VerifyKey` was
  given**, so unsigned snapshots were evaluated. It now returns
  `ErrInvalidInput`.
- **Observation bundles skipped schema checks.** Each snapshot in a bundle
  is now validated like a single snapshot file, so a misspelled key such as
  `propertes` is an input error instead of an asset with no properties.

### Changed

- **Fewer top-level commands: `plan`, `lint`, `apply`, `diff`,
  `diagnose`, `exempt`, `ci`, `search`, `version`.** The old names are
  removed, with no aliases:
  - `stave readiness --observations DIR` is `stave plan --observations DIR`;
    `stave pack list` is `stave plan --packs`.
  - `stave snapshot diff` is `stave diff --drift` (latest two snapshots in
    `--observations`); `stave snapshot compare --snapshot-before A
    --snapshot-after B` is `stave diff --drift A B`. `--format text` now
    works for two files.
  - `stave explain` is `stave diagnose control`; `stave bisect` is
    `stave diagnose bisect`; `stave fingerprint explain` is
    `stave diagnose fingerprint`.
  - `stave exempt lint --file F` is `stave lint --exempt-file F`. A broken
    or missing file now exits 2, not 4 or 0.
  - `stave capabilities` is `stave version --capabilities`.
- **The `--now` flag is removed** from `apply`, `lint`, `diagnose` and
  `diagnose finding`; use `--eval-time`. The `diag` alias for `diagnose` is
  removed.

- **`stave diff <before> <after>` replaces `stave check` and
  `stave ci diff`.** Both reported resolved and new findings between a
  before and an after. Two observation directories run the old `check`
  comparison (`--controls`, `--max-unsafe`, `--eval-time`); two
  evaluation JSON files run the old `ci diff` comparison (`--format`,
  `--fail-on-new`). Output and exit codes are unchanged. The
  `--before`/`--after` and `--baseline`/`--current` flags are now the
  two arguments. A directory paired with a file, or a flag that only
  the other comparison uses, is an input error (exit 2) that names
  the fix.
- **`stave explain <control-id>` reads the built-in catalog when
  `--controls` is not given**, as `stave controls explain` did.

### Removed

- **Counts in the assessment.** `stave apply` output no longer has a
  `summary` block (`total_assets`, `exposed_resources`, `violations`,
  `indeterminate`, `unevaluated`), `run.snapshots`, `finding_count` on
  remediation groups, or `covered`/`total` in `coverage_posture` (each
  tool and domain now lists `covered_checks` next to
  `not_covered_checks`). The text report drops its Summary block, the
  snapshot count and the per-group finding counts; `stave diagnose`
  drops its snapshot, asset, control, violation and attack-surface
  counts. `pkg/stave` drops `Assessment.Summary`, `RunInfo.Snapshots`,
  `FrameworkReadiness` and `CountBySeverity`, and the never-populated
  framework readiness, "Compliance ROI", high-impact remediation and
  nearby-frameworks computations are deleted. Exit codes and `stave ci
  gate` decide from the lists. A compound-only file now says so with
  `atomic_findings_omitted: true` instead of being inferred from the
  summary. Count the lists downstream, for example
  `jq '(.findings | length) + (.chain_findings // [] | length)'` or
  DuckDB's `len(findings)`.


- **Counts in `stave plan`.** `--services` / `--pack` list one row per
  control (`control_id`, `service`, `severity`) instead of a service ×
  severity count table with totals; `--packs` lists each pack's resolved
  `controls` instead of `control_count`. Group and count downstream.
- **Readiness totals and ranking.** `stave plan --observations` no
  longer reports counts, percentages, `readiness_score` or the ranked
  "action plan", and `--top` is gone. It now lists the observed asset
  types and one row per control and per chain: status (`can_fire`,
  `blocked`, `indeterminate`) plus the applicable asset types or the
  blocking members. Count and rank the rows downstream (DuckDB/SQLite).
- **Scores and ranking.** Findings no longer carry `exposure_score` or
  `score_breakdown`; issues no longer carry `consolidated_score` or
  `consolidated_blast_radius`; chain findings no longer carry
  `compound_score`; reachability no longer carries `blast_radius_score`;
  and the `top_exposures` list and the text report's "Critical-Path
  Exposures" section are gone. `stave plan` no longer prints a
  severity-weighted collection order. Findings are ordered by control,
  asset and finding ID, issues by asset and issue ID, and an issue's
  headline is its most severe member. Stave reports the data (severity,
  evidence, chains, reachability counts); rank and score it downstream,
  for example in DuckDB.
- **Project context.** `contexts.yaml`, `.stave/session.json`, the
  search up parent folders for `controls/` and `observations/`, the
  "next step" hint that depended on it, and the project-root and
  `stave.lock` lines of `stave version --details`. `--controls` and
  `--observations` now come only from the flag, its `STAVE_*` env var or
  the default folder name in the current directory. `STAVE_CONTEXT`,
  `STAVE_CONTEXTS_FILE`, `STAVE_PROJECT_ROOT` and `STAVE_USER_CONFIG`
  are gone.
- **`stave.yaml`, the user config file and their settings.** Defaults
  come only from flags, `STAVE_*` environment variables and built-ins.
  Gone with them: `exceptions` and `exclude_controls` (use
  `stave exempt` and `--acknowledgment-file`), `enabled_control_packs`
  (use `--pack`), `max_unsafe` and `ci_failure_policy` (use
  `STAVE_MAX_UNSAFE` / `STAVE_CI_FAILURE_POLICY`), `cli_defaults`, the
  input-size, confidence-multiplier and validation-error limits, and
  the `project_config` field of `contexts.yaml`. The output's
  `extensions.context_name` and `extensions.enabled_control_packs`
  fields are gone.
- **`stave apply` modes and flags with no core use:** `--profile`,
  `--input`, `--profile-file`, `--bucket-allowlist`, `--include-all`
  (profile mode; use `--pack` or `--services` over an observations
  directory), `--dry-run` (use `stave lint`), `--auto`, `--history`,
  `--new-only`, `--new-since`, `--graph-findings`,
  `--exemption-file` (asset exemptions now live in the acceptance file
  as `exemptions:` entries), and `--overlay`, `--show-suppressed` and
  `--assets`, which had done nothing since their code was deleted.
  Stave reports data; severity re-weighting and prioritization belong
  downstream (e.g. DuckDB over the JSON output). `pkg/stave.Config` loses
  `GraphFindingsDir`, `ProjectConfig` and `ContextName`, and gains
  `ExceptionRules`.

- **Every `pkg/stave` export that Stave itself does not use.** 78
  functions went, with the code only they reached: the catalog
  renderers (catalog, coverage, gaps, inspect, matrix, stats, taxonomy,
  search, services), expand, controls listing and test running, CEL and
  SMT helpers, ACL/policy/risk/exposure inspection, the attack map and
  attack path, network enumerate/prove, attestation key and signing
  helpers, crosswalk, framework evaluation, the risk register (POA&M),
  exemption suggestions and acknowledgment views, contract list/show,
  field coverage, mapping vet, the doctor, `SanitizeSnapshot` (the
  `--sanitize` output scrubbing is unchanged) and `pkg/stave/cliapi`.
  `parseAssessment`, `fromReportAssessment` and five attestation and
  readiness helpers stay, unexported, because kept entry points use them.
  The siblings that called these (stave-author, stave-collect,
  stave-grc, stave-reason) and the stave-utils tools that called
  `RunDoctor`, `EvaluateCEL`, `SMTQuote`, `ReadFileLimited` and
  `BuiltinControlsFS` no longer build.
- **Sibling-only authoring and reasoning APIs in `pkg/stave`.** Removed
  the forge (control scaffolding, preview, lint, test), net effective
  permissions (`ResolvePrincipal`, `ResolveResourceAccess`, `NepSummary`),
  the SMT exports (`ExportSMT`, `ExportUniversalSMT`, `ExportInvariants`,
  `ExportPolicies`), the graph exports and silos (`CoverageGraph`,
  `ExportAssessmentGraph`, `GraphSilos`, `GraphExport`), the tool-chain
  map (`AnalyzeToolCoverage`), `CatalogValidate`, assessment templates
  (`pkg/stave/template`, `pkg/stave/snapshot`, `VerifyTemplate`) and the
  code behind them (about 11,000 lines). The stave-forge, stave-reason
  and stave-author commands that called them no longer build; they come
  back if a customer needs them. Also removed: `make gencontrol`,
  `make prove-universals` and `examples/lib/graph-export`.
- **The `stave-dev` binary and the edition label.** `stave-dev` had the
  same commands as `stave`; it only reported `dev` as its edition. Gone
  with it: the `make build-dev` target and the `stavedev` build tag.
  `stave version` (and `--version`) now print the version without
  `(production)`, and the version JSON has no `edition` field.
- **Six `stave.yaml` keys that did nothing:** `budget_period`,
  `budget_fail_on_burn_rate`, `budget_fail_severity` (left from the
  removed `stave budget`), `max_gap_threshold`, `capture_cadence` and
  `snapshot_filename_template` (the last two were validated but never
  read). A `stave.yaml` that still sets them loads; the keys are ignored.
- **`stave search`, `stave services` and the MCP `stave.search` tool.**
  The search and service-registry commands are catalog tooling for
  control authors; they are now `stave-author search` and
  `stave-author services` (unchanged flags and output). The MCP server
  no longer offers `stave.search`; `stave.catalog_explain` still
  explains one control. `pkg/stave` drops `SearchCatalog`.
- **Remediation command generators.** Stave no longer fills a control's
  `remediation.action` placeholders (`<id>`, `<name>`, `<arn>`,
  `<region>`, `<account>`) per asset. The output fields
  `fix_plan.action` and `remediation_context.action` are gone; read the
  control's static guidance from `remediation.action` and the
  declarative plan from `fix_plan` (`target`, `actions`,
  `expected_effect`). SARIF fixes and text output show the guidance as
  written. Gap reports no longer print `aws ... tag-resource` commands;
  the guidance names the tag key. `pkg/stave` drops `FixFinding` and
  `RunFixLoop`; check a fix with `stave diff BEFORE AFTER`.
- **SLA remediation deadlines.** `--sla-profile`, `--sla-profile-file`
  and `--sla-policy`, the per-control `sla_deadline` param, and the
  finding fields `sla_deadline_hours`, `sla_breached`,
  `sla_overdue_hours`, `sla_escalated_severity` and `sla_policy_source`
  are gone, with `stave.Config.SLAConfig`, `stave.SLAConfig`, the SLA
  fields on `stave.Finding`, `Assessment.SLABreaches` and the
  "SLA breaches" line in MCP's verify summary. Nothing set an SLA policy
  any more, so the fields were never filled; no verdict or exit code
  changes. A deadline needs only `control_severity` and
  `evidence.unsafe_duration_hours`, both in `out.v0.1`, so compute it
  downstream (`jq`, DuckDB). `--max-unsafe`, `max_unsafe_duration` and
  `run.sla_threshold` are unchanged. Files that still contain the
  fields load. stave-grc POA&M items lose `scheduled-completion-date`,
  which was never set. The capabilities catalog no longer lists
  `stave budget` or `stave forensics`, which do not exist.
- **Team routing.** `stave apply --team-manifest` and `--owner-filter`,
  `stave ci gate --team` and `--team-manifest`, the automatic pickup of
  `stave-teams.yaml`, and the `team_manifest` and `owner_tag_key` config
  keys are gone. Owner fields never reached the output, `--owner-filter`
  left the verdict unchanged, and `--team` could only make the gate
  stricter. A removed flag is an unknown-flag error (exit 2); a
  `stave.yaml` that still sets the keys loads, and the keys are ignored.
  `stave.Finding.OwnerTeamName` and the team line in
  `stave exempt suggest` output went with them. To gate one team's
  assets, see "Gate one team's resources" in
  `docs/getting-started/ci-integration.md`.
- **`stave controls explain`**: it ran the same code as
  `stave explain`.
- **`stave controls lint`**: design-rule linting is for authors of new
  controls, not for evaluating a snapshot, so it moved to internal
  development tooling. `stave lint` (schema validation) is unchanged.
- **`stave ci fix`, `stave ci fix-loop`, `stave export changes` and
  `stave export tickets`**: remediation automation is out of scope for
  the MVP, so they moved to internal development tooling. To confirm a
  remediation, use `stave diff <before-dir> <after-dir>`.
- **`stave.ProveUniversal`** (and `UniversalSolver`, `UniversalSummary`,
  `UniversalResult`): nothing called it. To check the universal
  statements, pipe `stave export smt --query universal` into a solver.
  `ProveUniversalConfig` is now `UniversalSMTConfig`, without the
  `Solver` field.

- **Six commands outside the evaluate, understand and gate path.**
  `stave alias`, `stave config` (and its subcommands `show`, `get`,
  `set`, `delete`, `explain`, `env`, `context`), `stave render`,
  `stave status`, `stave features` and `stave doctor` are gone.
  Startup alias expansion and the `aliases:` key in the user config
  went with `stave alias`; use shell aliases instead. `stave doctor`
  checked the developer's machine, not a snapshot, so it moved to
  internal development tooling. The "Next workflow start" hint
  now falls back to `stave apply`, and error hints no longer suggest
  commands that do not exist (`stave generate control`,
  `stave status`, `stave config show`); a test checks every
  suggested command against the registered command tree.

### Architecture & Library

- **Chain-engine untangle: data types relocated to
  `internal/core/findings/`.** The chain-engine output types
  (`CompoundFinding`, `ExposureRank`, `ScoreBreakdown`,
  `ThresholdItem` / `ThresholdItems` / `ThresholdStatus` /
  `ThresholdSummary` / `ThresholdFilter` and constants) moved
  out of `internal/core/evaluation/risk/` into a new leaf
  package `internal/core/findings/`. `report/` no longer
  imports `risk/`; the structural cycle that prevented the
  chain engine from being separable is gone. `risk/` retains
  producer logic (`DetectChains`, `RankExposures`, formula
  helpers, threshold pipeline). The 13-commit sequence is
  tracked in `may8.md`; the final-cleanup commit deleted all
  transitional aliases in `risk/`. Nothing in the user-facing
  YAML or output shape changed — code-organization win that
  unblocks future chain-engine substitution.

- **Public sentinel errors for facade-bar commands:
  `stave.ErrInvalidInput` and `stave.ErrFailingTests`.** Commands
  that have migrated to the `pkg/stave` facade cannot import
  `internal/cli/ui` per their architecture tests. The two
  public sentinels in `pkg/stave/errors.go` give them a way
  to communicate "this was a user-input error" (→ exit code 2)
  and "tests completed but some failed" (→ exit code 3) without
  violating the facade rule. Wrap with
  `fmt.Errorf("... : %w", stave.ErrInvalidInput)`. The
  exit-code mapping happens in `internal/cli/ui.ExitCode` via
  `errors.Is`. Reusable by every future facade-bar migration.

- **`pkg/stave` facade migration: 6 commands at the bar.**
  `cmd/stave-mcp/`, `cmd/gaps/`, `cmd/readiness/`,
  `cmd/score/`, `cmd/exportinvariants/`, and `cmd/test/` now
  import only `pkg/stave`, `cmd/cmdutil`, cobra, and the
  standard library. Each has an `architecture_test.go` that
  fails the build if any file in the command's directory
  reintroduces an `internal/*` import. New public helpers
  landed in `pkg/stave/` to enable the migrations:
  `LoadAssessment`, `LoadAssessments`, `SortAssessmentsByTime`,
  `BuiltinChainBudget`, `ParseWeights`, `RunControlTests`,
  plus the type aliases `ScoreMover`, `TrendPoint`,
  `TestResult`, `TestCaseResult`, `TestSummary`. Future
  facade-bar migrations get correct exit codes and shared
  helpers for free. Migration plan + tracker:
  `docs/architecture/pkg-stave-facade.md`.

### Added

- **Phase 7 — CIA-derived intensional detection (G0–G6 +
  closeout candidates B and D).** Soufflé Datalog reasoning
  over the IAM access graph that detects Confidentiality and
  Integrity violations *intensionally* — derived from
  reachability + sensitivity, not from a pattern catalog.
  Catches the **novel violation class** that pattern-based
  scanners miss by construction. Lives at
  `reasoning/souffle/iam/` (schema.dl + rules.dl +
  action_classes.dl + Go extractor / validator / findings
  emitter). G3 added the authorization model
  (`docs/authorization-model.md` + `data/stave-authorization.yaml`
  default with Owner/Team + DataClassification PII/PHI/PCI).
  G4–G5 added `violation_c` and `violation_i` queries that
  emit PostureFindings with `control_id` =
  `CIA.C.UNAUTHORIZED_READ` / `CIA.I.UNAUTHORIZED_WRITE`.
  G6 triaged the first round of novel violations and added
  Shape-B fixtures (Capital One pattern + Cognito-anon
  pattern). Closeout D shipped Powerpipe CIA rendering at
  `projects/powerpipe-mod-stave/benchmarks/cia_findings.pp`. Full
  rationale + structural finding ("~95% of catalog fires on
  Shape-A escalation booleans, not access-graph edges") in
  `docs/coverage/cia-novel-violations.md` +
  `aws-compound-authoring.md` status marker. Phase 7 is the
  structural defensibility tier the substrate framing
  (projects/stave-guide/explanation/reasoning-contract.md) points at —
  the CIA intensional layer is what no framework-coverage
  mod can replicate.

### Changed

- **`docs/comparison/aws-compliance-mod.md` refreshed against
  current catalog (2026-05-26).** Numbers: 95.5% atomic
  (3,784 of 3,962) / 4.5% compound (178 of 3,962) — was 96/4
  in the previous snapshot. Ghost-reference controls: 104
  across 18 AWS services with per-service breakdown — was
  "~100 across 11 services." Footnote now includes total
  catalog size (3,962), compound chain count (597), and
  asset-schema count (109); explicit verification date;
  honest framing on the AWS compound authoring plan target
  (Phase 1 + Phase 7 shipped, ~8.6% headline target wasn't
  met because catalog grew faster than compound — see
  `may8.md`). Pointer added to the substrate-vs-implementation
  framing that reduces the foundational weight on the
  share-percentage argument.

- **Lambda-2 — environment-variable security, KMS deepening,
  and Secrets Manager integration (6 new controls, 3 chains).**
  Second Lambda gap-closure batch. Closes the
  credential-handling surface around Lambda environment
  variables. Spec asked for ~8 controls; one duplicated
  `CTL.LAMBDA.ENV.ENCRYPT.001` (which already covers
  AWS-managed-key vs CMK encryption), so 6 distinct
  additions shipped. KMS (1):
  `ENV.KMS.EXTERNAL` (function uses a KMS key owned by an
  external AWS account; the external owner can disable
  the key, schedule deletion, or revoke decrypt rights and
  break the function with no recourse on this side; same
  pattern as CTL.S3.ENCRYPT.KMS.OWNERSHIP.001 and the RDS
  external-key concept, high). Secrets management (3):
  `SECRETS.NOTMANAGED` (raw credentials in env vars rather
  than Secrets Manager / SSM SecureString references; four
  exposure problems compound — disclosure surface, version
  persistence, audit invisibility, rotation friction;
  distinct from CTL.LAMBDA.ENV.SECRETS.001 which detects
  the pattern, this control checks for the management
  alternative, high), `SECRETS.BROKEN.REF` (env var
  references a Secrets Manager ARN or SSM parameter the
  execution role cannot fetch; runtime AccessDeniedException
  on every cold start; cross-resource reasoning joins env
  references against role policy grants, high),
  `SECRETS.SSM.INSECURE` (env var references an SSM
  String-typed parameter holding a credential; plaintext
  at rest, single-action gating, no kms:Decrypt, no
  per-fetch audit, medium). Env var deepening (2):
  `ENV.VISIBLE.VERSIONS` (older published versions retain
  immutable env-block snapshots that diverge from the
  current version; credentials in past env blocks remain
  readable forever via lambda:GetFunction on the
  version-qualified ARN, medium), `ENV.EXCESSIVE` (env-var
  count exceeds the audit threshold; configuration
  sprawl drives audit, rotation, and disclosure costs
  linearly, low). Chains: `lambda_credential_exposure`
  (existing CTL.LAMBDA.ENV.SECRETS.001 + SECRETS.NOTMANAGED
  + existing CTL.LAMBDA.ENV.ENCRYPT.001 — credentials in
  env vars on multiple defense dimensions failing at
  once), `lambda_secrets_broken` (BROKEN.REF OR
  SSM.INSECURE OR Lambda-1's GHOST.KMS — any single
  break in the secrets-fetch chain at runtime),
  `lambda_credential_history` (VISIBLE.VERSIONS + existing
  CTL.LAMBDA.ENV.SECRETS.001 — credential patterns now
  AND immutable version snapshots that retain past ones).
  18 e2e fixtures including `secrets-notmanaged-multi-fail`
  (4 raw credential keys at once) and
  `secrets-broken-ref-wrongscope-fail` (role grants
  GetSecretValue on an old version of the secret while
  the env var references the new one). 6 triage overrides.
  Lambda secrets coverage: pattern detection only →
  comprehensive (management method + key quality +
  permission alignment + storage type + version
  history + sprawl).
- **Lambda-1 — ghost references, function URL security,
  and resource policy deepening (6 new controls, 4 chains).**
  First Lambda gap-closure batch. Extends the
  ghost-reference family to serverless compute.
  Spec asked for ~10 controls; four duplicated existing
  catalog entries (CTL.LAMBDA.URL.AUTH.001 covered
  URL.NOAUTH; CTL.LAMBDA.URL.CORS.001 covered URL.CORS;
  CTL.LAMBDA.LAYER.GHOST.001 covered GHOST.LAYER;
  CTL.LAMBDA.TRIGGER.GHOST.001 covered GHOST.ESM), so 6
  distinct additions shipped. Ghost references (4):
  `GHOST.ROLE` (function references a deleted execution
  role; cannot assume the role on invocation, every
  trigger fires into total failure while the console
  reads "Active," critical), `GHOST.VPC`
  (VPC-configured function references a deleted subnet
  or SG; ENI creation fails on cold start while warm
  invocations continue, producing the hardest-to-
  diagnose intermittent-failure pattern, high),
  `GHOST.KMS` (deleted or pending-deletion KMS key for
  environment-variable encryption; KMS:Decrypt fails on
  every cold start before the handler runs, high),
  `GHOST.DLQ` (DLQ ARN points at a deleted queue or
  topic; failed asynchronous events vanish silently —
  no error propagation, no notification, the
  reprocessing-from-DLQ workflow has no input, high;
  distinct from CTL.LAMBDA.DLQ.001 which catches the
  "no DLQ at all" case). Resource policy (2):
  `POLICY.CROSSACCOUNT` (cross-account grant without
  aws:PrincipalOrgID, aws:SourceAccount, or
  aws:SourceArn condition; compromise blast radius
  equals the entire named external account, high),
  `POLICY.ACCUMULATED` (resource policy past the
  audit threshold; lambda:AddPermission accretes
  statements that are rarely removed and the function's
  invocation surface becomes unauditable, medium).
  Chains: `lambda_ghost_cascade` (≥2 of role / VPC /
  KMS / DLQ ghosts plus the existing
  CTL.LAMBDA.LAYER.GHOST.001 — systematic
  decommissioning failure, threshold 2, compound
  critical), `lambda_public_exposure` (any of existing
  CTL.LAMBDA.URL.AUTH.001, CTL.LAMBDA.URL.CORS.001, or
  CTL.LAMBDA.INVOKE.PUBLIC.001 — threshold 1, fast-
  firing on any single public path), `lambda_invocation_sprawl`
  (POLICY.ACCUMULATED + (POLICY.CROSSACCOUNT OR existing
  CTL.IAM.ESCALATE.EDITLAMBDA.001) — unauditable plus
  unscoped or further-expandable), `lambda_silent_failure`
  (GHOST.DLQ OR existing CTL.LAMBDA.TRIGGER.GHOST.001 —
  threshold 1, both cause silent data loss). 15 e2e
  fixtures including 3 variants: ghost-role-active-fail
  (function with active triggers receiving 50 events/min
  while every invocation fails), ghost-vpc-sgonly-fail
  (subnet-only-deleted vs SG-only-deleted distinction),
  and ghost-dlq-sns-fail (DLQ pointing at deleted SNS
  topic vs SQS). 6 triage overrides. Ghost reference
  total in catalog: 48 → 54.
- **RDS-6 — Aurora-specific, HA, and lifecycle controls
  (8 new controls, 3 chains).** Sixth and final RDS
  gap-closure batch. Closes the Aurora-specific
  surface (cluster topology, MySQL backtrack, serverless
  v1, Global Database secondary encryption), the HA
  surface beyond Multi-AZ (read-replica AZ placement,
  read-replica config drift), and the instance-lifecycle
  surface (storage type, instance generation). All 8
  controls net-new — no overlap with existing RDS
  catalog. Aurora (4): `AURORA.SINGLEINSTANCE` (Aurora
  cluster with no reader has worse availability than
  Multi-AZ standard RDS — must provision a fresh
  instance on writer failure where Multi-AZ RDS has a
  pre-warmed standby, high), `AURORA.BACKTRACK` (Aurora
  MySQL without backtrack — recovery from operator-
  caused destructive incidents reverts to multi-hour
  snapshot-restore-and-cutover; Aurora MySQL only,
  PostgreSQL gated out, medium), `AURORA.SERVERLESS.V1`
  (cluster on Aurora Serverless v1 with cold-start
  cliff plus missing IAM auth / Performance Insights /
  read replicas / Global DB; v1 EOL announced,
  medium), `AURORA.GLOBAL.UNENCRYPTED` (Global Database
  secondary cluster unencrypted — primary's
  cross-region replication becomes the path that
  takes data out of encrypted storage, high). HA (2):
  `HA.REPLICA.SAMEAZ` (read replica in same AZ as
  primary — AZ event takes both offline; the most
  common AWS outage class is single-AZ, medium),
  `HA.REPLICA.CONFIG` (replica security configuration
  drifts from primary — broader SG, weaker parameter
  group, public flag mismatch — replica becomes the
  soft target for the same data, high). Lifecycle (2):
  `LIFECYCLE.STORAGETYPE` (gp2 instead of gp3 —
  burst-credit-exhaustion latency cliffs misattributed
  to application bugs, low), `LIFECYCLE.GENERATION`
  (db.m4 / db.r4 / db.t2 / db.m3 — Xen-era hypervisor
  surface inherits the XSA CVE class same as
  CTL.EC2.NITRO.001 catches on EC2, plus an
  instance-family retirement deadline, medium).
  Chains: `rds_aurora_single_point` (single-instance
  Aurora + no cluster deletion protection — uses
  existing CTL.RDS.CLUSTER.DELETION.PROTECT.001;
  cluster is one API call from irrecoverable, threshold
  2, compound critical), `rds_replica_exposure`
  (REPLICA.CONFIG drift OR REPLICA.SAMEAZ; threshold 1
  fast-firing on any replica defect),
  `rds_aurora_dr_gap` (GLOBAL.UNENCRYPTED OR no
  cross-region path — uses RDS-5's
  CTL.RDS.BACKUP.CROSSREGION.001). 19 e2e fixtures
  including 4 engine-gate variants
  (singleinstance-postgres-fail asserts both Aurora
  engines are caught, backtrack-pg-pass asserts the
  PostgreSQL gate skips the control), and a 3-diff
  REPLICA.CONFIG variant exercising compound drift.
  8 triage overrides. Final RDS batch; the 6
  batches together added 45 net-new RDS controls.
- **RDS-5 — backup deepening, cross-region DR, and
  snapshot sharing security (7 new controls, 3 chains).**
  Fifth RDS gap-closure batch. Closes the data-
  resilience and snapshot-boundary surface that the
  earlier RDS batches did not reach. Spec asked for
  ~8 controls; one duplicated `CTL.RDS.ENCRYPT.BACKUP.001`
  (RDS-1's automated-backup encryption check), so 7
  distinct additions shipped. Backup (3):
  `BACKUP.RETENTION.COMPLIANCE` (compliance-tagged
  instance with retention below the framework floor —
  PCI 1y, HIPAA 6y, SOX 7y; fires only when the
  obligation is present, high), `BACKUP.CROSSREGION`
  (no cross-region recovery path of any kind — no
  AWS Backup cross-region copy, no automated-backup
  replication, no cross-region read replica; regional
  outage = total data unavailability, medium),
  `BACKUP.CROSSREGION.ENCRYPT` (cross-region copy
  unencrypted at destination because copy operation
  omitted `--kms-key-id`; source-region audit reads
  encrypted but the off-region copy is plaintext,
  high). Snapshot sharing (4):
  `SNAPSHOT.UNENCRYPTED.SHARED` (snapshot shared with
  named accounts in plaintext; receiving account
  restores and reads everything, distinct from
  CTL.RDS.SNAPSHOT.PUBLIC.001 which catches `all`,
  high), `SNAPSHOT.CROSSENV` (production-tagged
  snapshot shared with non-production account; same
  pattern as CTL.EC2.EBS.CROSSENV.SNAPSHOT.001 in
  the database domain, high), `SNAPSHOT.AWSKEY.SHARED`
  (snapshot encrypted with aws/rds is shared
  cross-account; the share appears successful but
  restore fails with KMS access-denied — operational
  failure disguised as successful sharing, surfacing
  during DR rehearsals and audit-copy workflows,
  medium), `SNAPSHOT.STALE` (manual snapshot > 365
  days old; cost accumulation plus retention vs
  deletion-policy gap for GDPR / HIPAA endpoints,
  low). Chains: `rds_backup_failure` (existing
  ENCRYPT.BACKUP + (no cross-region OR retention
  below compliance) = backup posture broken on
  multiple dimensions), `rds_snapshot_leakage`
  (UNENCRYPTED.SHARED OR CROSSENV OR existing
  SNAPSHOT.PUBLIC; threshold 1, fast-firing for
  any sharing-boundary breach), `rds_snapshot_unusable`
  (AWSKEY.SHARED OR CROSSREGION.ENCRYPT off; backup
  exists but is either inaccessible or insecure).
  17 e2e fixtures including a no-obligation gate
  variant (RETENTION.COMPLIANCE asserts non-regulated
  workloads are not flagged), an automated-snapshot
  gate variant (STALE asserts the type-gate skips
  RDS-managed automated snapshots), and a compound
  CROSSENV-plus-unencrypted variant. 7 triage
  overrides. RDS backup / snapshot coverage:
  partial → comprehensive.
- **RDS-4 — authentication, Secrets Manager integration,
  and RDS Proxy security (6 new controls, 3 chains).**
  Fourth RDS gap-closure batch. Closes the credential-
  lifecycle and Proxy-security surface that RDS-1/2/3 did
  not cover. Spec asked for ~8 controls; three duplicated
  existing catalog entries (CTL.RDS.IAMAUTH.001 covered
  IAM.ENFORCE; CTL.SECRETS.ROTATION.001 covered the
  generic SM rotation case which the proposed RDS-specific
  variant subsumes; CTL.SECRETSMANAGER.POLICY.PUBLIC.001
  covered SECRET.POLICY's public-policy core), so 6
  distinct additions shipped. Authentication (3):
  `AUTH.MASTERUSER` (master username matches a well-known
  default — admin / root / postgres / sa / master /
  dbadmin / mysql / oracle — handing the attacker half
  the credential pair for free; remediation requires
  instance recreation since engines have no master-
  rename, medium), `AUTH.MASTERPASSWORD.AGE` (master
  password not rotated within 90 days; long-lived admin
  credentials accumulate exposure across shell history,
  config repos, build artifacts, and rotated-out team
  members, high), `SECRET.EXISTS` (database credentials
  not in Secrets Manager — therefore in config files,
  ECS task definitions, Lambda env vars, SSM Parameter
  Store as String, or hardcoded; multiple copies, no
  rotation, no audit, high). RDS Proxy (3): `PROXY.IAM`
  (Proxy does not require IAM auth on client connections;
  applications still hold the database password defeating
  the centralization that motivated the Proxy, medium),
  `PROXY.TLS` (Proxy backend connection not TLS-required;
  same false-encryption pattern as CDN-to-S3-origin and
  Cloudflare Flexible mode — client side TLS terminates
  at the Proxy and the Proxy-to-DB hop carries credentials
  and query data plaintext through the VPC where any
  same-VPC observer reads them, high), `PROXY.EXPOSURE`
  (Proxy SG permits ingress beyond app tier; the Proxy's
  own auth/TLS defenses fire against every reachable
  principal instead of the curated app tier, medium).
  Chains: `rds_credential_lifecycle` (no SM secret +
  (no rotation OR stale master password) — uses existing
  CTL.SECRETS.ROTATION.001), `rds_auth_weakness` (no IAM
  auth + (predictable username OR public secret policy)
  — uses existing CTL.RDS.IAMAUTH.001 +
  CTL.SECRETSMANAGER.POLICY.PUBLIC.001), `rds_proxy_insecure`
  (no backend TLS + (no IAM OR broad SG)). 14 e2e fixtures
  including engine-specific MASTERUSER variants
  (admin / postgres) and a Proxy false-TLS variant
  asserting client-side TLS does not redeem backend
  plaintext. 6 triage overrides. RDS Proxy coverage:
  1 (ghost) → 4 controls. RDS auth coverage: partial →
  comprehensive.
- **RDS-3 — ghost references and orphaned resources
  (8 new controls, 3 chains).** Third RDS gap-closure
  batch. Extends Stave's ghost-reference pattern
  (cross-inventory existence checks) to the database
  domain. All 8 controls net-new — no overlap with
  the existing RDS catalog. Ghost references (6):
  `GHOST.SUBNETGROUP` (DB subnet group references a
  deleted subnet → Multi-AZ failover places standby in
  a non-existent subnet during the AZ outage that
  triggered the failover, high), `GHOST.PARAMGROUP`
  (instance references a deleted parameter group →
  silent regression to permissive engine defaults
  while the console reads healthy, high),
  `GHOST.OPTIONGROUP` (deleted option group → Oracle
  TDE / SQL Server audit / S3 integration silently
  disable, medium), `GHOST.EVENTSNS` (event
  subscription targets a deleted SNS topic → events
  fire, notifications drop into the void; same pattern
  as CTL.CLOUDWATCH.ALARM.GHOST.001 on the RDS side,
  high), `GHOST.PROXYSECRET` (RDS Proxy references a
  deleted Secrets Manager secret → DELAYED failure on
  pool refresh hours after the secret deletion,
  critical — the only critical in the batch and
  the most dangerous ghost pattern in the catalog),
  `GHOST.SG` (instance attaches a deleted security
  group → undefined network policy at next
  modification; distinct from CTL.VPC.SG.GHOST.001
  which catches the SG-rule side, high). Orphaned
  resources (2): `ORPHAN.SNAPSHOT` (snapshot whose
  source instance has been deleted → full database
  contents readable to any principal with
  rds:RestoreDBInstanceFromDBSnapshot rights, medium),
  `ORPHAN.SUBNETGROUP` (DB subnet group with zero
  associated instances → cleanup-incomplete signal,
  pins underlying VPC subnets, low). Chains:
  `rds_ghost_cascade` (≥2 of subnetgroup / paramgroup
  / eventsns / sg ghosts = systematic decommissioning
  failure), `rds_proxy_failure` (proxy secret OR
  proxy SG ghost = either alone causes Proxy failure
  with delayed surfacing), `rds_decommission_incomplete`
  (orphan snapshot + (orphan subnetgroup OR ghost
  paramgroup) = data + config + settings all
  un-cleaned). 19 e2e fixtures including
  proxysecret-active-fail (delayed failure with
  active connections), subnetgroup-allghost-fail
  (complete placement failure), and
  orphan-snapshot-unencrypted-fail (compound). 8
  triage overrides. Ghost reference total in the
  catalog: 42 → 48.
- **RDS-2 — logging deepening, CloudWatch alarms, and event
  subscriptions (10 new controls, 3 chains).** Second RDS
  gap-closure batch. Closes the operational-monitoring
  surface that RDS-1 (TLS / encryption / parameter group)
  did not reach. All 10 planned controls were net-new
  after dedup against existing CTL.RDS.MONITORING.001
  (Enhanced Monitoring boolean), CTL.RDS.PERFORMANCE.INSIGHTS.001
  (PI + KMS boolean), CTL.RDS.EVENTS.001 (generic critical
  subscription boolean), CTL.RDS.LOG.001 (audit boolean),
  and CTL.RDS.CLUSTER.LOGGING.001 (Aurora cluster scope) —
  the new controls deepen those areas with specific
  configuration checks. Monitoring (4): `MONITORING.INTERVAL`
  (Enhanced Monitoring interval > 15s collapses short-event
  visibility, medium), `PERFINSIGHTS.RETENTION` (PI retention
  below 7-day free-tier baseline collapses trend / regression
  / forensics window, low), `ALARM.CPU` (no CPUUtilization
  alarm; spike from runaway query, connection storm, SQL-
  injected cryptominer, or DoS detected via app symptom
  instead, medium), `ALARM.CONNECTIONS` (no
  DatabaseConnections alarm; Lambda cold-start storm
  saturates max_connections without warning, medium).
  Alarms (2): `ALARM.STORAGE` (no FreeStorageSpace alarm;
  read-only transition arrives without warning and writes
  fail mid-transaction, high — only high-severity alarm
  control), `ALARM.REPLICATION` (no ReplicaLag alarm on
  instances with read replicas; stale-read incidents
  present as application data-quality bugs). Logging (2):
  `LOG.RETENTION` (CloudWatch log group retention below
  framework floor; PCI 1y, HIPAA 6y, SOX 7y, audit data
  unrecoverable, medium), `LOG.SLOWQUERY` (slow-query log
  disabled; performance + SQL-injection + DoS signals
  collapse to a single dull "slow database" symptom,
  medium). Events (2): `EVENTS.DELETION` (no deletion
  event subscription; pairs with deletion protection as
  detective control when preventive control is bypassed
  by drift, high), `EVENTS.SECURITY` (no security-event
  subscription; SG / parameter / configuration / certificate
  changes detected only via CloudTrail mining, medium).
  Chains: `rds_monitoring_blind` (no CPU + (no storage OR
  no connections) = three primary load signals
  unmonitored), `rds_audit_incomplete` (slow-query off +
  (short retention OR no export) = audit chain broken at
  multiple points), `rds_event_gap` (no deletion-event +
  (no security-event OR no deletion protection) = change
  detection plus preventive control both gone). 22 e2e
  fixtures including engine variants (slow-query MySQL +
  PostgreSQL pass) and scope-gate variants (replication
  alarm standalone pass for instances without replicas).
  10 triage overrides. RDS monitoring coverage: partial →
  comprehensive.
- **RDS-1 — TLS, encryption, and parameter-group security
  (6 new controls, 3 chains).** First RDS gap-closure
  batch. Closes the database-engine-configuration
  surface that VPC, IAM, and generic-encryption controls
  do not reach. Prompt spec asked for ~10 controls; four
  turned out to duplicate existing ones (`CTL.RDS.SSL.001`
  and `CTL.RDS.SSL.ENFORCE.001` covered TLS.ENFORCE;
  `CTL.RDS.PARAM.GROUP.001` covered PARAM.DEFAULT;
  `CTL.RDS.LOG.001` covered PARAM.LOGGING;
  `CTL.RDS.PERFORMANCE.INSIGHTS.001` covered
  ENCRYPT.PI), so shipped 6 distinct additions.
  TLS (2): `TLS.VERSION` (instance accepts TLS 1.0/1.1
  → sub-modern transport encryption + downgrade path
  attacks, medium), `TLS.CACERT` (outdated AWS-issued CA
  certificate → pending TLS connection failure cliff at
  CA rotation, with emergency-mode disabled-verification
  regression risk, medium). Encryption (2):
  `ENCRYPT.CMK` (instance encrypted with aws/rds shared
  key instead of CMK → no disable, no key-policy audit,
  no cross-account snapshot share, medium),
  `ENCRYPT.BACKUP` (automated backups stored
  unencrypted while live instance reports encrypted →
  recoverable plaintext copy of the database
  unnoticeable in console, high). Parameter group (2):
  `PARAM.PASSWORDHASH` (PostgreSQL password_encryption
  set to md5 instead of scram-sha-256 → unsalted
  catalog-level password compromise via public rainbow
  tables, medium), `PARAM.LOGEXPORT` (instance does
  not export logs to CloudWatch → audit data invisible
  to centralized logging, alerting, and SIEM, distinct
  from existing CTL.RDS.CLUSTER.LOGGING.001 which
  covers Aurora clusters, high). Chains:
  `rds_plaintext_database` (TLS not enforced + at-rest
  not encrypted OR backup not encrypted = plaintext
  reachable through more than one channel),
  `rds_audit_blind` (audit logging off + log export
  off OR default parameter group = compromise leaves
  no record of data accessed), `rds_encryption_weak`
  (aws/rds key + deprecated TLS OR md5 password hash
  = encryption that does not survive serious adversary
  review). 13 e2e fixtures (12 base pass/fail +
  passwordhash-mysql-pass variant asserting the control
  is a no-op on non-PostgreSQL engines). 6 triage
  overrides. RDS parameter-level security: 0 → 4
  controls (combined with existing PARAM.GROUP / LOG).
- **EC2-6 — key pair lifecycle and remaining EC2 gaps
  (6 new controls, 2 chains).** Final EC2 gap-closure
  batch. Closes the API-observable key-pair surface
  (most key-pair gaps — password auth, root login,
  authorized_keys, host key verification — are OS-level
  and not visible from the EC2 / SSM API; this batch
  covers what is visible) plus addressable LT/ASG drift.
  Key pair lifecycle (3): `KEYPAIR.SHARED` (key pair
  shared across > 5 instances → blast radius of one
  leaked private half is N instances and rotation is
  rarely paid in practice, medium), `KEYPAIR.NOKEY.SSHOPEN`
  (no key pair attached but SG allows port 22 →
  ambiguous SSH plane, either brute-forceable, invisibly
  authorized post-launch, or gratuitously exposed,
  medium), `KEYPAIR.SSM.PREFERRED` (SSM-managed instance
  also has key pair + SG SSH → redundant attack surface
  when SSM provides better auth, audit, and revocation,
  low). Launch template / ASG drift (3):
  `LT.VERSION.STALE` (LT default version != latest →
  authored hardening not in effect; new launches use
  older config, medium), `ASG.LAUNCHCONFIG` (ASG on
  legacy launch configuration → no IMDSv2 enforcement,
  no version history, no mixed-instance support, medium),
  `LT.PUBLICIP` (LT forces AssociatePublicIpAddress=true
  → overrides subnet architecture, instances designed for
  private subnets launch internet-facing, high). Chains:
  `ec2_ssh_attack_surface` (SHARED + NOKEY-SSHOPEN +
  broad SG CIDR = high blast radius AND easy to reach),
  `ec2_lt_security_drift` (LT stale + forces public IP
  + ghost AMI = template is the source of truth and
  multiple drift signals reproduce on every launch).
  13 e2e fixtures (12 base pass/fail + extreme-50-instance
  variant for KEYPAIR.SHARED). 6 triage overrides.
  EC2 gap closure complete: 6 batches, 47 net-new
  controls (≈8 per batch; spec asked for ~58 but
  duplicates against existing catalog dropped each
  batch).
- **EC2-5 — trusted platform and network exposure deepening
  (7 new controls, 3 chains).** Fifth EC2 gap-closure
  batch. Opens the trusted-platform domain (was 0
  controls) and deepens network exposure beyond the
  security-group surface that VPC-1 / VPC-7 covered.
  Prompt spec asked for ~8 controls; one turned out to
  duplicate an existing one (`CTL.EC2.NETWORK.DIRECT.001`
  covered DIRECTEXPOSE), so shipped 7 distinct additions.
  Trusted platform (4): `NITRO` (Xen-based instance type
  inherits the historical Xen XSA CVE class and is gated
  out of Nitro-only hardening features, medium),
  `SECUREBOOT` (UEFI-capable instance without Secure Boot
  → bootkit / rootkit persistence below the OS-level
  detection threshold, medium), `NITROTPM` (NitroTPM-
  capable instance without it → no hardware-rooted
  attestation, EBS-detach-and-read attacks remain viable,
  low), `TENANCY.SENSITIVE` (compliance-tagged workload
  on shared tenancy → contractual / framework gap even
  when technical isolation is sufficient, medium).
  Network exposure deepening (3): `NETWORK.DUALHOMED`
  (instance with ENIs in two security zones IS the bridge
  between them — architectural segmentation bypass with
  no audit trail, high), `NETWORK.SRCDSTCHECK` (source/
  destination check disabled on a non-NAT/VPN/appliance
  → instance can route, proxy, and address-spoof at
  kernel level, high), `NETWORK.MULTIPLE.SG` (instance
  with > 5 SGs has effective rule set as union of
  hundreds of rules, exceeding practical reviewability,
  medium). Chains: `ec2_hardware_security_gap` (non-Nitro
  + Secure Boot off OR sensitive-on-shared-tenancy =
  layered hardware defenses removed),
  `ec2_network_pivot` (DUALHOMED OR SRCDSTCHECK = each
  alone makes the instance a kernel-level pivot point),
  `ec2_direct_exposure` (DIRECT + MULTIPLE.SG +
  HIGHPORTS = no upstream LB protection AND unauditable
  local rules AND known-risky services exposed). 18 e2e
  fixtures (12 base pass/fail + 6 variants:
  nitro-t2-fail, dualhomed-3tier-fail, srcdstcheck-nat-pass,
  tenancy-nonsensitive-pass + 2 redundant pass cases).
  7 triage overrides. Trusted platform: 0 → 4 controls.
- **EC2-4 — instance lifecycle and orphaned resources
  (6 new controls, 3 chains).** Fourth EC2 gap-closure
  batch. Closes the post-termination decommission-leak
  surface and the long-lived-instance retirement surface.
  Prompt spec asked for ~8 controls; two turned out to
  duplicate existing ones (`CTL.EC2.INSTANCE.AGE.001`
  covered RUNNING.AGED; `CTL.CLOUDWATCH.ALARM.GHOST.001`
  covered GHOST.ALARM), so shipped 6 distinct additions.
  Instance lifecycle (2): `INSTANCE.STOPPED.AGED` (stopped
  > decommission threshold accumulates EBS, ENIs, IAM
  attachments, all readable on a single Start, medium),
  `INSTANCE.EOL` (running on retired instance family →
  capped security primitives now and unrecoverable on next
  AZ failover, medium). Orphaned resources (3):
  `ENI.ORPHAN` (detached > threshold → IP/SG-quota leak,
  attach-back lateral movement, low), `SNAPSHOT.AMI.DEREGISTERED`
  (AMI deregistration leaves snapshots → indefinite
  historical-state retention readable to anyone with
  CreateVolume, medium), `KEYPAIR.ORPHAN` (key pair with
  no current users → persistent SSH backdoor potential
  via re-launched AMIs, medium). Resource-side ghost (1):
  `ROUTE53.HEALTHCHECK.GHOST` (health check whose target
  was deleted → alert fatigue + cross-tenant probe risk
  on reissued IPs, low) — resource-side twin of
  CTL.ROUTE53.DANGLING (DNS-record side). Chains:
  `ec2_dormant_attack_surface` (long-stopped instance +
  orphan ENI/keypair = forgotten access path),
  `ec2_decommission_incomplete` (snapshot + ENI + keypair
  artifacts together prove cleanup workflow stopped after
  AMI deregistration), `ec2_permanent_vulnerability`
  (EOL family + aged + unmanaged = no remediation pipeline
  before the EOL deadline). 12 e2e fixtures. 6 triage
  overrides.
- **EC2-1 — launch template ghost references and AMI security
  (6 new controls, 3 chains).** First EC2 gap-closure
  batch. Extends the ghost-reference pattern to launch
  templates — Stave's architectural moat now covers the
  compute supply chain in addition to S3, IAM, KMS, VPC,
  EventBridge, CloudWatch, Route53, GitHub CODEOWNERS, and
  ELB. Prompt spec asked for ~10 controls; three turned out
  to duplicate existing ones (`CTL.EC2.AMI.GHOST.001` covered
  LT.GHOST.AMI; `CTL.EC2.AMI.CURRENCY.001` covered both
  AMI.STALE and AMI.DEPRECATED), so shipped 6 distinct
  additions. Launch-template ghosts (4): `LT.GHOST.SG`
  (deleted SG → silent posture downgrade to default SG when
  instances launch, high), `LT.GHOST.KEYPAIR` (deleted key
  pair → unmanageable instance, medium), `LT.GHOST.SUBNET`
  (deleted subnet → AZ redundancy loss or launch failure,
  high), `LT.GHOST.PROFILE` (deleted instance profile →
  runtime IAM credential failure invisible to EC2 health
  checks, high). AMI security (2): `AMI.UNTRUSTED` (AMI from
  account outside the trusted publisher set — supply-chain
  compromise via base image, high), `AMI.ENCRYPTION` (AMI
  EBS snapshots not encrypted — data-at-rest exposure on
  every instance launched from it, medium). Chains:
  `ec2_lt_ghost_cascade` (multiple LT ghost references
  indicate systematic decommissioning failure),
  `ec2_ami_supply_chain` (untrusted AMI + stale or
  unencrypted), `ec2_scale_out_failure` (deregistered AMI OR
  stale AMI — both compromise auto-scaling safety). 13 e2e
  fixtures (12 base + amazon-pass variant for AMI.UNTRUSTED
  asserting Amazon-published AMIs are trusted). 6 triage
  overrides. Ghost reference total across catalog: 37 → 41.
  Docs and README regenerated (1392 controls).
- **VPC-8 — lateral movement, network segmentation, and IPv6
  controls (8 controls, 3 chains). Final VPC batch.** Closes
  the category-14 (lateral movement) and category-12 (IPv6)
  clusters; completes the eight-batch VPC gap-closure
  programme.
  Segmentation (5): `SEGMENT.ENVMIX` (production and non-
  production share network path, high), `SEGMENT.TIERING`
  (web/app/data tiers in same subnet, medium), `SEGMENT.BASTION`
  (bastion has unrestricted internal egress, high),
  `SEGMENT.EASTWEST` (TGW inter-VPC traffic uninspected, medium),
  `SEGMENT.LAMBDA` (VPC-attached Lambda has unrestricted SG
  egress, medium).
  IPv6 (3): `IPV6.EGRESSONLY` (IPv6 VPC without egress-only IGW
  — bidirectional internet exposure since IPv6 has no NAT,
  high), `IPV6.ROUTE.PUBLIC` (subnet private on IPv4 but public
  on IPv6 — the most deceptive IPv6 misconfiguration, high),
  `IPV6.NACL` (NACL IPv6 rules don't match IPv4 restrictions —
  the parity gap at the NACL layer, medium).
  Chains: `vpc_lateral_movement` (envmix + bastion or eastwest),
  `vpc_ipv6_shadow_exposure` (no EIGW + ROUTE.PUBLIC or SG IPv6
  parity gap), `vpc_segmentation_failure` (no tiering + default
  NACL or default SG in use).
  18 e2e fixtures (16 base + two worst-case variants:
  envmix-tgw with cross-VPC environment mixing via TGW, and
  ipv6-route-public-natigw with NAT for IPv4 but IGW for IPv6).
  8 triage overrides. Docs and README regenerated (1386 controls).
- **refactor: extract capability vocabulary from core engine.**
  Moved `ValidCapabilities` from `internal/core/controldef/` to
  `internal/builtin/capabilities/`. Core now defines the
  `CapabilityRegistry` contract; the catalog layer provides the
  data. After this change, no domain expansion (AWS, M365,
  Cloudflare, EKS, GCP, Azure, or any future domain) requires
  modifying `internal/core/`. 108 domain-expansion commits, zero
  core changes — that pattern now extends to any new
  attack-path capability strings as well. `Validate()` is now
  structural-only; vocabulary is checked via the new
  `ValidateCapabilities(registry)` method. 12 production
  callers updated to thread the registry through; tests use
  locally-declared registries instead of the previously-global
  vocabulary.
- **VPC-7 — load balancer ghost references, DNS firewall, and
  Network ACL controls (9 controls, 3 chains).** Combines three
  smaller gap clusters from categories 2 (NACLs), 8 (DNS), and
  9 (ELB). ELB ghost family: `TARGET.GHOST` (deregistered or
  terminated targets remain registered, medium), `LISTENER.GHOST`
  (listener rule forwards to a deleted target group — silent
  502/503, high), `CERT.GHOST` (expired or deleted ACM cert on
  HTTPS listener — public TLS failure, high), `SG.GHOST` (LB
  references a deleted security group — inconsistent firewall
  state, high). DNS firewall: `DNSFIREWALL.ENABLED` (no Route53
  Resolver DNS Firewall rule group on VPC, medium),
  `DNSFIREWALL.MANAGEDLISTS` (DNS Firewall present but no AWS
  managed threat-intel lists, medium). NACL: `DEFAULT.INUSE`
  (subnet uses default allow-all NACL — no subnet-level
  defense-in-depth, medium), `RULE.ORDER` (deny rules ordered
  after matching allow rules — never evaluate, medium),
  `UNRESTRICTED` (custom NACL allows all traffic — defense-in-
  depth theater, medium). Chains: `elb_ghost_cascade`
  (multiple LB ghost references — systematic decommissioning
  failure), `vpc_dns_exfiltration` (no DNS firewall + unrestricted
  DNS egress or no flow logs), `vpc_nacl_false_confidence`
  (ineffective deny rules OR allow-all custom NACL — appears
  filtered, isn't). 20 e2e fixtures (18 base + 2 worst-case
  variants: target-ghost-total with every target a ghost and
  cert-ghost-deleted distinguished from merely expired).
  9 triage overrides. Docs and README regenerated (1378 controls).
- **VPC-6 — flow log deepening and VPC endpoint coverage (9 controls,
  3 chains).** Closes the category-7 flow-log cluster and the
  category-6 endpoint cluster. Prompt spec asked for 10 controls;
  `MISSING.S3` was a duplicate of the existing
  `CTL.VPC.ENDPOINT.S3.001`, so shipped 9. Flow-log additions:
  `SUBNET` (sensitive subnet with no coverage at either subnet or
  VPC scope, medium), `STATUS` (flow log configured but not ACTIVE —
  the "everything appears to work" pattern, high), `FORMAT` (default
  format omits pkt-srcaddr/tcp-flags/etc. needed for forensics,
  medium), `DESTINATION.SECURE` (public/unencrypted/deletable/low-
  retention destination, high, OR predicate across four dimensions),
  `BIDIRECTIONAL` (TrafficType is ACCEPT or REJECT only — half the
  record missing, medium). Endpoint additions:
  `MISSING.CRITICAL` (missing interface endpoint for one or more of
  KMS/Secrets Manager/STS/SSM/CloudWatch Logs/ECR, medium),
  `SG.BROAD` (endpoint SG permits full VPC CIDR rather than specific
  workload SGs, medium), `DNS` (Private DNS disabled — endpoint
  bypassed because standard service DNS routes to public IP, low).
  Chains: `vpc_flow_visibility_gap` (flow logs not active + partial
  capture or insecure destination), `vpc_endpoint_bypass` (no
  Private DNS + broad SG or anonymous policy), `vpc_private_subnet_leakage`
  (missing S3 gateway or critical interface endpoints + unrestricted
  egress). 18 e2e fixtures (16 base + 2 worst-case variants:
  status-deliver-error with ACTIVE status but ERROR delivery, and
  endpoint-many-missing with all six critical endpoints absent).
  8 triage overrides. Docs and README regenerated (1369 controls).
- **VPC-5 — AWS Network Firewall deepening (5 controls, 3 chains).**
  Closes the Network Firewall gap cluster in category 10. Prompt
  spec asked for 8 controls; three turned out to duplicate existing
  ones (`CTL.VPC.NETWORK.FIREWALL.001` covered ENABLED,
  `CTL.NETFIREWALL.MULTIAZ.001` covered SINGLEAZ, `CTL.NETFIREWALL.LOG.001`
  covered LOGGING), so shipped 5 distinct additions. New controls:
  `ROUTING` (firewall deployed but route tables bypass it — the
  "smoke detector not connected to power" pattern, critical),
  `RULES.STATEFUL` (no stateful rule groups — packet filter, not
  connection-aware firewall, high), `RULES.PERMISSIVE` (allow-any
  rule inside a rule group short-circuits inspection, high),
  `MODE` (stateful default is ALERT — detection without
  prevention, high), `TLS` (no TLS inspection — HTTPS content
  bypass, medium). Chains: `netfirewall_ineffective`
  (routing-bypass + alert-mode or no-logging — security theater),
  `netfirewall_content_blind` (no TLS + no stateful = blind to
  both content and context), `vpc_no_inspection` (no firewall +
  no flow logs or unrestricted egress). 12 e2e fixtures (10 base
  + two worst-case variants: routing-silent with configured-looking
  rules, mode-suricata with 1247 stateful rules still in alert).
  5 triage overrides. Docs and README regenerated (1361 controls).
- **VPC-4 — internet connectivity and subnet architecture controls
  (10 controls, 3 chains).** Closes the category-4 internet-connectivity
  gaps and subnet-architecture gaps from category 3. Covers the
  "public-by-default" failure mode (main route table with IGW route +
  subnet `MapPublicIpOnLaunch`) and the database-in-public-subnet
  pattern. New controls: `IGW.UNNECESSARY` (latent IGW attachment,
  medium), `NAT.SINGLEAZ` (single-AZ egress bottleneck, medium),
  `NAT.LOGGING` (egress choke-point unlogged, medium), `EIP.ORPHANED`
  (unassociated Elastic IP, low), `EIP.EXCESSIVE` (multiple EIPs on
  one instance, medium), `SUBNET.AUTOPUBLIC` (`MapPublicIpOnLaunch`
  subnet default, high), `SUBNET.PRIVATEDB` (database subnet has IGW
  route, high), `ROUTETABLE.MAIN.PUBLIC` (main route table has IGW
  route, high), `ROUTETABLE.ORPHANED` (unassociated route table,
  low), `DEFAULT.RESOURCES` (workloads in default VPC, high). Chains:
  `vpc_default_exposure` (resources in default VPC + auto-public-IP
  or default SG in use), `vpc_public_by_default` (main-RT IGW route +
  subnet auto-public), `vpc_database_exposure` (database in public
  subnet OR `CTL.RDS.PUBLIC.001`). 20 e2e fixtures, 10 triage
  overrides, docs and README regenerated (1356 controls).
- **VPC-3 — VPN, Client VPN, and Direct Connect controls (8 controls, 3
  chains).** Closes the hybrid-connectivity gap cluster in the VPC
  taxonomy. Site-to-site VPN: `ENCRYPTION.WEAK` (sub-AES-256 cipher
  suites, high), `TUNNEL.DOWN` (redundancy loss or connectivity outage,
  high), `PSK` (shared-secret peer authentication, medium), `LOGGING`
  (tunnel event log disabled, medium). Client VPN: `AUTH` (all-traffic
  allow with no authorization rules, high), `LOGGING` (connection log
  disabled, high), `SPLITTUNNEL` (client bridges VPC and internet,
  medium). Direct Connect: `ENCRYPTION` (no VPN overlay and no MACsec,
  high). Chains: `vpc_vpn_compromise` (weak cipher + no log or PSK),
  `vpc_clientvpn_exposure` (all-traffic + no log or split tunnel),
  `vpc_hybrid_unencrypted` (any unencrypted hybrid path). 18 e2e
  fixtures, 8 triage overrides, docs and README regenerated
  (1346 controls).
- **VPC-2 — peering and Transit Gateway controls (9 controls, 3 chains).**
  Closes the largest remaining cluster in the VPC taxonomy: cross-VPC
  connectivity. Peering coverage adds `CROSSACCOUNT` (peer outside the
  organization, high), `BIDIRECTIONAL` (return routes not required by the
  use case, medium), `PENDING` (stale pending-acceptance request, medium),
  and `DNS` (resolution disabled, low). Transit Gateway coverage adds
  `ROUTING.ALLTOALL` (segmentation collapse, high), `FLOWLOGS` (central
  hub unlogged, high), `PROPAGATION` (VPN/DX route injection risk,
  medium), `BLACKHOLE` (silent traffic loss, medium), and
  `ATTACHMENT.ISOLATED` (isolated VPC attached to a shared hub, medium).
  Chains: `vpc_peering_exposure` (cross-account peer + broad routing),
  `vpc_tgw_segmentation_failure` (all-to-all + unlogged or isolated
  attachment), `vpc_transit_ghost` (blackhole routes + endpoint ghost
  refs). Skipped `PEERING.ROUTING.BROAD` — duplicates the existing
  `CTL.VPC.PEERING.ROUTES.001` (same field, same check). 18 e2e fixtures,
  9 triage overrides, docs and README regenerated (1337 controls).
- **DELTA section on findings.** Mechanically derived fix paths computed
  from the predicate and observed values. Each DeltaPath shows the
  property label (from registry), current observed value, and the fix
  action (operator inversion). For AND predicates, independent fix paths
  shown with "any ONE eliminates this finding" header. Uses the same
  property registry as defect derivation. Coverage: 672/675 controls.
  Counterfactual verified: applying the delta's suggested change
  eliminates the finding. Renders in both text and JSON output.
- **Predicate-derived defect descriptions.** Controls without per-control
  defect overrides now get mechanically generated DEFECT text from their
  predicate tree. A property-path registry maps observation fields to
  domain-meaningful labels (150+ overrides, algorithmic fallback for the
  rest). Combined with operator-phrase mapping, the derivation produces
  accurate sentences like "EBS volume encryption is not enabled" or
  "S3 BlockPublicAcls setting is not enabled." Coverage: 672 of 675
  controls (99.6%) now have defect descriptions — 121 from per-control
  overrides, 551 from derivation, 3 not derivable (complex predicates).
  Per-control overrides still take precedence. Derivation runs in shared
  core, used by both CLI and library.
- **Family template inheritance verified end-to-end.** Targeted test
  (`TestApply_FamilyTemplateInheritance`) confirms 42 of 54 findings
  inherit family-level infection/failure from the builtin catalog, 12
  retain per-control overrides. Inheritance works through the embedded
  `_triage/` tree loaded by the builtin ControlStore. File-based loader
  applies triage when `_triage/` exists in the controls directory;
  self-contained fixtures without `_triage/` fall back to inline fields
  (backward compatible).
- **Triage separation: `_triage/` directory with family templates and
  per-control overrides.** Security definitions (predicate,
  classification, severity) and troubleshooting context (defect,
  infection, failure) now live in separate files. 121 per-control
  overrides extracted from control YAMLs into
  `controls/_triage/overrides/`. 47 family-level templates authored
  in `controls/_triage/families/`, providing infection/failure prose
  for every control family. Engine joins both trees at runtime with
  per-field inheritance: override > family template > empty. Coverage:
  121 controls have full per-control triage (override); remaining
  554 inherit family-level infection/failure. The `_triage/` directory
  is `_`-prefixed so the control scanner skips it during YAML
  discovery.
- **Defect/infection/failure metadata on 40 IAM controls** —
  CRED (7), TRUST (6), ROLE (6), IDENTITY (6), ROOT (5), SCP (4),
  PASSWORD (4), ZT (2) sub-families authored. Covers credential
  lifecycle (rotation, expiry, dormancy, recurrence), trust policy
  hardening (confused deputy, OIDC scoping, source-ARN conditions,
  external ID), role hygiene (category mixing, intent tags, permission
  drift, break-glass TTL), blast radius analysis (resource threshold,
  cross-account, chain depth, sensitive resource concentration), root
  account hardening (MFA, access keys, usage), SCP guardrails
  (dangerous allows, OU coverage, identity creation), password policy,
  and zero trust principles. 0 flagged as ambiguous. 1 golden updated
  (e2e-hipaa-cross-domain, additive only — ROOT controls). Total
  authored: 121 of 675 controls (17.9%). Remaining IAM: 20 controls
  across smaller sub-families. Next batch: complete remaining IAM
  (20 controls) then pivot to K8S (64 controls).
- **Defect/infection/failure metadata on 38 IAM controls** —
  IAM.ESCALATE (22) and IAM.POLICY (16) sub-families authored. Covers
  all Rhino Security Labs privilege-escalation techniques (PassRole
  chains, self-modification, credential manipulation, trust policy
  rewriting, group-hop escalation), plus policy hygiene controls
  (admin wildcard, NotAction shadow logic, separation of duties,
  ghost references, inline policies, MFA enforcement). 0 controls
  flagged as ambiguous. 0 goldens updated (IAM controls not exercised
  by existing fixtures). Total authored: 81 of 675 controls (12.0%).
  Next batch: remaining IAM sub-families (62 controls) or pivot
  to K8S (64 controls).
- **Defect/infection/failure metadata on all 29 CTL.EC2 controls** —
  complete EC2 family authored in one batch. Each control now carries
  `defect`, `infection`, and `failure` prose enabling adopters to triage
  findings without external reference. Covers: encryption (EBS volumes,
  snapshots, Nitro Enclaves), network exposure (public IPs, IMDSv2,
  security groups, VPC endpoints, subnets, default VPC), identity
  (instance profiles, IAM roles, user-data credentials), audit (detailed
  monitoring, SSM session logging), governance (launch templates, SSM
  management), resilience (ASG health checks, termination protection),
  and version currency (AMI age). Total authored: 43 of 675 controls
  (14 S3 + IAM + Lambda prior + 29 EC2 this batch). No case
  programs affected (none exercise EC2 controls). 1 golden file updated
  (e2e-hipaa-cross-domain, additive only). Next batch: IAM
  sub-families (ESCALATE + POLICY, ~38 controls).
- **Three per-service IAM privilege-escalation controls** grounded in
  three disclosed incidents. Each detects a distinct privesc path
  where a principal can invoke a service whose role exceeds the
  principal's effective permissions. Per-service framing was chosen
  over a generalized predicate so service-specific preconditions
  (`CAPABILITY_IAM` for CloudFormation, source-repo write for
  CodeBuild) can gate the finding and suppress the CI/CD-pipeline
  false-positive class.
  - `CTL.IAM.ESCALATE.PASSROLE.CREATESTACK.001` — `iam:PassRole`
    plus `cloudformation:CreateStack` without a `CAPABILITY_IAM`
    denial. Grounded in the Yani disclosure (Sep 2022).
    CCM: `CCC-04`, `IAM-05`, `IAM-16`.
  - `CTL.IAM.ESCALATE.PASSROLE.RUNINSTANCES.001` — `iam:PassRole`
    plus `ec2:RunInstances` on an instance-profile role whose
    permissions exceed the principal's. Grounded in the Security
    Shenanigans disclosure (Oct 2020). CCM: `IAM-05`, `IAM-16`.
  - `CTL.IAM.ESCALATE.STARTBUILD.001` — `codebuild:StartBuild`
    plus source-repo write on a project whose service role exceeds
    the principal's. Non-PassRole variant. Grounded in the HTB
    Business CTF disclosure (Jun 2025). CCM: `AIS-06`, `IAM-05`,
    `IAM-16`.
  Observation contract (consumed by the controls) extends
  `identity.escalation` with per-vector objects: `passrole_createstack`,
  `passrole_runinstances`, `startbuild_source_write`. Each carries
  `present`, `target_role`, `permission_delta`, and vector-specific
  fields (`via_capability_iam`, `target_project`, `source_type`).
  Extractor work to populate these fields lives outside this repo;
  fixtures carry the shape hand-authored.
- **CCM v4 mapping metadata on controls** — optional `compliance.ccm_v4`
  list on `ctrl.v1` accepting CSA CCM v4 control IDs in `DOMAIN-NN`
  form (e.g., `IAM-05`, `CCC-07`). Absence = not yet mapped; empty list
  = no CCM mapping applicable. 630 / 630 built-in controls back-filled
  via directory + function inference (100% coverage). Reference at
  `docs/reference/ccm-v4-controls.md`.
- **CCM v4 mappings propagate to evaluation findings** — additive
  `control_compliance_ccm_v4` field on each finding in `out.v0.1`
  output; no change to the existing `control_compliance` map or any
  other framework mappings (SOC 2, PCI, NIST, FedRAMP, ISO, HIPAA, CIS).
- **CCM v4 mappings carried in OCSF export** — populated into the
  OCSF 1.1 `compliance.requirements` array as `CCM:<ID>` strings so
  downstream SIEMs can filter by framework prefix. No change to other
  OCSF fields. Wire-format `schema_version` stays at `out.v0.1` since
  the change is additive under the 0.1.x contract.
- `stave config delete <key>` — remove a project config key, reverting to default
- Severity levels populated on all 43 S3 controls (10 critical, 20 high, 11 medium, 2 low)
- Compliance metadata (`compliance` field) on control definitions — maps framework names to control IDs
- Compliance mappings on 8 key controls (CIS AWS v1.4.0, PCI DSS v3.2.1, SOC 2)
- `--min-severity` flag on `apply` — filter controls by minimum severity level
- `--control-id` flag on `apply` — run a single specific control
- `--exclude-control-id` flag on `apply` — exclude specific controls (repeatable)
- `--compliance` flag on `apply` — run only controls with a mapping for the given framework
- `stave report` severity breakdown section (findings by severity table)
- `stave report` compliance summary section (framework → findings count + controls)
- SEVERITY column in report TSV output
- `control_severity` and `control_compliance` fields in evaluation findings output

### Changed
- **Breaking:** Removed `--out` flag from `apply`, `check`, `verify`, `ci diff`,
  `ci baseline check`, `report`, `ci gate`, `snapshot diff`, `snapshot upcoming`,
  and `snapshot status`/`snapshot risk` (formerly `snapshot hygiene`). Use shell redirection (`> file`) instead. Commands that
  create files (`generate`, `ingest`, `ci baseline save`, `enforce`, `ci fix-loop`)
  keep `--out` unchanged.
- **Breaking:** Removed `--summary-out` flag from `snapshot upcoming`. Pipe output
  to capture: `stave snapshot upcoming > "$GITHUB_STEP_SUMMARY"`.
- **Breaking:** Removed `-O` shorthand from `ci gate`.
- **Breaking:** Removed `-o` shorthand from `--out` flag on enforce, fix-loop, verify,
  ci diff, generate, report, baseline, and ingest. `-o` now consistently means
  `--observations` across all commands.
- **Breaking:** Removed `-i` shorthand from `--input` on ingest. `-i` now consistently
  means `--controls`.
- **Breaking:** Removed `-s` shorthand from `--step` on template. `-s` now consistently
  means `--sort`.
- `stave report --format json` now includes `findings_by_severity` and `compliance_summary` aggregations
- S3 extractor functions now accept `context.Context` for cancellation support,
  consistent with observation and control loaders
- Enabled `goimports` formatter in golangci-lint configuration

### Fixed

- **`scripts/aws-snapshot.sh` writes the file names the provided
  transform reads.** It wrote `iam-roles.json`, `iam-users.json`,
  `iam-groups.json`, `iam-password-policy.json`, `s3-buckets.json`,
  `s3-pab-<bucket>.json`, `ec2_volumes.json`, `iam-attached-<role>.json`,
  `kms-policy-<keyid>.json` and `ec2-userdata-<instance>.json`, which the
  transform skipped without a warning, so IAM roles, users and groups, S3
  buckets, EBS volumes and KMS key policies were missing from the
  observations. The files are now `iam_roles.json`, `iam_users.json`,
  `iam_groups.json`, `iam_password_policy.json`, `s3_buckets.json`,
  `s3-public-access-<bucket>.json`, `ebs_volumes.json`,
  `role-attached-<role>.json`, `kms-key-<keyid>.json` and
  `ec2-user-data-<instance>.json`. Pass `--account-id` and `--region` to
  the transform: it builds role and key ARNs from them, so the collector
  no longer stamps ARNs into the files. `docs/transform/capture.md` lists
  the same names.

## [0.0.1] - 2026-02-17

### Added
- Core evaluation engine with duration tracking and recurrence detection
- 40 S3 controls covering public exposure, ACL, encryption, versioning, access logging, lifecycle, object lock, tenant isolation, and write scope
- CLI commands: validate, apply, diagnose, ingest --profile aws-s3, apply --profile aws-s3, verify, enforce, report, counterfactual, capabilities, alias, trace
- `--template` flag on apply, diagnose, and validate for custom output formatting
- Command alias system (`stave alias set|list|delete`) with user config storage
- JSON and text output formats
- Observation schema (obs.v0.1) and control DSL (ctrl.v1)
- Terraform plan extraction for S3 assets
- Golden-file E2E test framework with 95+ test cases
- OpenSSF Scorecard, signed releases, SLSA provenance, SBOM

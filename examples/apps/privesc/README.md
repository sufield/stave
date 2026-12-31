# privesc-demo

Detects 31 Bishop Fox IAM privilege-escalation paths on the AWS Emulator
(the original 30 plus privesc2), and the two lateral paths iam-015 and
iam-018. It captures IAM with Steampipe, plus one
GetAccountAuthorizationDetails call for policy versions, into one SQLite
file, transforms that to a
Stave observation (obs.v0.1), and evaluates it in memory with `pkg/stave`.
Nothing but the `.db` reaches the disk.

```
privesc-demo run      [snapshot.db]   capture, transform, evaluate
privesc-demo capture  [snapshot.db]   Steampipe and the emulator only
privesc-demo evaluate [snapshot.db]   no AWS, no Steampipe
privesc-demo record <snapshot.db> <evidence.db>
                                      copy the capture, record its obs.v0.1 snapshot
privesc-demo verify <evidence.db>     derive the snapshot again, compare bytes
```

Each finding is printed with the policy, statement and action that grant it.
Exit status: 0 done, 1 evaluation failed, 2 refused, capture failed or an
input contract broken, 4 an output contract broken. For `record` and
`verify`: 2 for bad input (no file, file exists, artifact missing, corrupt
or stale), 4 for anything unexpected.

This is a demo for learning, not production tooling. It refuses real AWS:
the endpoint must be `https` on loopback, and a snapshot must come from the
emulator's account, 000000000000.

## Layout

```
~/work/transform/   the transform library, its own repo
              (github.com/sufield/transform): IAM logic, paths.json,
              snapshot schema. Standard library only (database/sql).
contract/     checks bytes against the stage contracts (JSON Schema validator)
demo/         dev only, never deployed
  cmd/privesc-demo/   the command
  steampipe/          emulator capture and the real-AWS guard
  testdata/           one .db per lab, expected.json, baseline.txt
../evidence/  the evidence package (github.com/sufield/evidence), its own
              go.mod; moves to its own repo later
```

The app requires the library at a pushed commit
(`github.com/sufield/transform`); the library imports nothing outside the standard
library (its own tests check that, and that its `go.mod` lists no Stave or
cgo dependency). No package imports Stave's `internal/` (`layout_test.go`).
The app's module path is already the final one,
`github.com/sufield/stave/examples/apps/privesc`; its `replace` line points
at this repository's root (`../../..`), so the app always builds against the
Stave it ships with. CI runs its tests against the saved `.db` files
(`.github/workflows/example-privesc.yml`); no emulator or Steampipe needed.

The joins (principal to policies to documents) are SQL in SQLite
(`json_each`). Go only parses policies and decides the IAM rules.

## Regenerating the lab data

The tests here read the saved `.db` files and need nothing else. Capturing
them needs the AWS emulator, which lives in stave-labs: the scripts that
drive it (`demo/dev.sh`, `demo/labs.sh`, `demo/clear-emulator.sh`,
`demo/iam-vulnerable/setup.sh`, `demo/check-gaad.sh`, ...) are in the
stave-labs copy of this app, `workshop/emulator/apps/privesc`, with its
prerequisites. Copy a regenerated `demo/testdata/` back here.

## How the lab data is captured

Every escalation lab runs alone on a clean emulator: clear its memory, apply
only that lab's Terraform file from `02-infrastructure/iam-vulnerable`,
capture and evaluate, save `demo/testdata/labs/<lab>.db`, clear again.

`labs.sh --traps` captures the trap labs in `demo/testdata/traps.json`
the same way (alone, on a cleared emulator) without judging them;
`TestTraps` decides, from each trap's `silent` and `fires` lists:

- fp1 to fp5 (Bishop Fox): must stay silent (Deny, AWS-managed policy
  targets, a date condition that cannot hold)
- fn1 to fn4 (Bishop Fox): must fire (split policies, resource patterns, a
  date condition that always holds, NotAction)
- four permissions-boundary fixtures of this app's own, in
  `demo/iam-vulnerable/fixtures/` of the stave-labs copy (Bishop Fox has none): a boundary that
  blocks an identity grant, one that allows it, and trust-only assumption
  for a user (not blocked) and a role (blocked)
- `permissive-role-trust`: a role trusting only `:root` stays silent

**iam-lean is the oracle.** In iteration 0 each lab also ran through the
capture the labs already used (`workspace/bishopfox/README.md` Steps 2 and
3: AWS CLI, iam-lean `transform`, `stave apply`). Its result is kept in
`demo/testdata/baseline.txt`: 29 of 30, AssumeRole missing.
`TestMatchesBaseline` checks every lab it passed still passes here. That
CLI capture was removed from this app in iteration 8; `TestDifferential`
compares with iam-lean on the same data instead.

## Checks

`go test ./...` here: unit tests, per-lab fixtures, path count gate, import
rules, refusal cases. Tests that need the emulator skip themselves; the
emulator checks (`check-gaad.sh`, `stability.sh`) run from the stave-labs
copy. `TestPathsGate` evaluates a copy of each lab's own `.db`, with something
to gain in it, and fails below `minPaths`, which each iteration raises.

## Status

| Iteration | Gate | Result |
|---|---|---|
| 0 | 30 paths in `paths.json`, baseline recorded | done: oracle 29 of 30 |
| 1 | walking skeleton, real-AWS guard, capture check, 50 runs | done: 3 of 30 |
| 2 | wildcards, NotAction, Resource, NotResource, `${aws:username}`, own vs any targets; NOCONDITION twins | done: 12 of 30, all six twins fire |
| 3 | PassRole plus a new compute resource | done: 22 of 30 |
| 4 | takeover of an existing resource, as a latent capability | done: 29 of 30 |
| 5 | trust policies: named principal, `:root`, explicit Deny | done: 30 of 30; the `:root`-only role stays silent |
| 6 | precision: Deny, conditions, group inheritance, permissions boundaries, already-admin principals | done: 30 of 30; 0 of 5 fp traps fire; 4 of 4 fn traps; 4 of 4 boundary fixtures |
| 7 | differential test against iam-lean's transform | done: 44 snapshots, 1475 disagreements, 0 unexplained (12 rulings) |
| 8 | cut over: emulator track for the Bishop Fox labs; CLI capture removed from this app | done: 30 of 30, every baseline pass kept; 107 of 107 open fields name policy and statement; one .db, 0 JSON written |
| 9 | copy into `stave/examples/apps/privesc` | done (2026-12-24), with its own CI job |
| 10 | extract the transform as a library | done: `~/work/transform`, 30 of 30 through it; its `go.mod` lists no Stave or cgo dependency |
| 11 | roles that modify users: iam-015, iam-018 | done: 2 new paths, evaluated by the app's own controls; 3 of 3 lateral fixtures; 30 of 30 unchanged |
| 12 | capture and transform stage contracts | done: CaptureConfig, CapturedIAM, IamSnapshot checked at each boundary; exit 2 input, 4 output; 28 not-collected fields listed; 30 of 30 unchanged |
| 13 | privesc2 (SetDefaultPolicyVersion) as path 31 | done: 31 of 31; policy versions captured (snapshot schema 2); 2 of 2 version traps quiet |

The design and the remaining iterations are in the design doc.

## Latent capabilities

A path that takes over a user, joins a group, assumes a role or passes one to a
service is reported only if that gives the principal more access than it has.
Attaching or writing a policy on a role is reported only if the principal can
come to use that role. The snapshot has all users, groups and roles, so if none
counts, the path is closed, also with Resource `"*"`. AWS's own service-linked
roles don't count.

Alone on the emulator, 14 labs have nothing to gain: privesc13 has no group,
the ten PassRole labs and privesc14 no stronger role, and privesc9 and
privesc12 no role that their user can use. So the tests add an admin group, an
admin role and, for the lab's user, a role to use to a copy of the saved
snapshot (`withTargets` in `gate_test.go`). `evaluate` on the saved `.db` of
one of these labs doesn't report its path.

The seven takeover paths (iteration 4: Lambda, Glue, CloudFormation, EC2
Instance Connect, SageMaker presigned URL, SSM) are always latent: the
snapshot is IAM only, so whether a function, stack or instance exists is
unknown. Their evidence reads "can reach existing Lambda functions", never
"has an exploitable Lambda path".

## privesc2: SetDefaultPolicyVersion

`iam:SetDefaultPolicyVersion` escalates only if a customer policy attached
to the principal (directly or through a group) has a non-default version
that grants more than the default; switching to it needs no new document.
pathfinding.cloud has no entry for this path, and Stave has no separate
control: `CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001` names both actions and
reads `create_policy_version`, which privesc1 and privesc2 share (as
iam-lean does).

Steampipe has no table for non-default versions, so capture makes one
paginated GetAccountAuthorizationDetails call (customer-managed policies,
through the AWS SDK, same endpoint, keys and CA) into `iam_policy_version`.
Documents are kept as returned, URL-encoded; the transform decodes them.
This bumped the snapshot schema to version 2, and every saved snapshot was
captured again.

Terraform cannot create policy versions, so the privesc2 lab notes say to
add one by hand. `expected.json` and `traps.json` rows can carry a `post`
step that `labs.sh` runs after setup: `demo/iam-vulnerable/second-version.sh` (stave-labs copy)
adds a version and sets the default back to v1. Two traps stay quiet: the
lab with a single version, and one whose other version grants a subset of
the default (the same action on one resource).

## Evidence: the capture and the snapshot Stave evaluated, in one file

`record` copies a finished `snapshot.db` to a new file with the
[`evidence`](../evidence/README.md) package and records the obs.v0.1
snapshot derived from that copy in its `_evidence` table, as the artifact
`iam.snapshot`, format `obs.v0.1`, producer `transform/` plus
`iam.Version` (a hand-raised release and the first 12 hex digits of the
SHA-256 of `paths.json`). The capture itself is never written to. `verify`
derives the snapshot again from the evidence file's tables and compares
bytes, so an edited table, a changed option or changed code shows up as
stale, even if nobody raised the version.

```
privesc-demo record snapshot.db evidence.db   # principals=5 bytes=8336 sha256=...
privesc-demo verify evidence.db               # ok principals=5 sha256=...
privesc-demo evaluate evidence.db             # works: the raw tables are still there
```

The snapshot is checked against `IamSnapshot` before it is recorded.
Stave's obs.v0.1 check (`ValidateContentContract`) is not in `pkg/stave`,
so it is not run (pending.md); every valid `IamSnapshot` is valid obs.v0.1.

> **An evidence file holds the raw captured data.** Protect it like the
> capture itself. `verify` shows the file is consistent, not where it came
> from: whoever can edit it can change tables, payload and hash together.

## Stage contracts (capture and transform)

Each stage validates its input before it works and its output before it
returns, and never repairs another stage's data. The contracts are JSON
Schema 2020-12 in `~/work/transform/pipeline.schema.json`
(`urn:privesc:schema:pipeline:v0.1`); the app's `contract/` package
compiles them once, with format assertions on, using the validator Stave
already uses, and checks the exact bytes that cross each boundary.

| Stage | Input | Output |
| --- | --- | --- |
| Capture | `CaptureConfig`: https endpoint on loopback, credentials file, CA bundle (must equal `AWS_CA_BUNDLE`), extension; no keys, so it is safe to log | `CapturedIAM`: `snapshot.db.partial` exported as one document, checked before the rename |
| Transform | `CapturedIAM` | `IamSnapshot`: obs.v0.1 with closed objects, every catalog path on every asset, real booleans, no nulls, evidence on every open field |

Beyond the schema, the transform output must list every captured user and
role exactly once and give every asset every path field
(`transform.CheckOutput`). The transform never omits a path: an
already-admin principal gets every field `present: false`, and a path it
cannot decide is an error naming the principal and the path. It decodes
URL-encoded policy documents (as IAM APIs return them) and nothing else
downstream does.

A broken input is a `ContractError` with side `input`, exit 2 (the
producer upstream must fix it); a broken output has side `output`, exit 4
(this stage's bug). The command prints the error and its JSON (the
`ContractError` contract: stage, side, contract, a JSON Pointer per bad
value) and returns no partial result; a capture leaves no database.

`control_paths_test.go` checks every escalation field a control reads
(Stave's catalog, read only, and the app's own controls) is produced
(`paths.json`) or listed with a reason in `~/work/transform/iam/not_collected.json`
(28 fields, all outside the 30 Bishop Fox paths). Evaluate and render
contracts are not implemented here.

### Where this departs from the contract design

- **Evidence stays in the snapshot.** The design says to drop fields no
  control reads; `granted_by` is kept, because it is how every finding
  names its policy and statement. `IamSnapshot` declares it (closed
  object, no nulls), so it cannot carry AWS data such as tags.
- **JSON, not YAML.** The catalog files are `paths.json` and
  `not_collected.json`, matching the existing catalog.
- **`control_paths_test.go` lives in the app,** not the transform package:
  the library is standard-library only and cannot see Stave's controls.
- **No real-AWS branch in `CaptureConfig`.** The design allows real AWS
  with no endpoint; the demo refuses real AWS, so an endpoint on loopback
  is required.
- **Action case.** Matching ignores case; evidence keeps the action as the
  policy wrote it, so actions are not case-folded in the output.

## The app's own controls

Stave's catalog has no control for iam-015 and iam-018, and Stave is not
changed here, so the app keeps two ctrl.v1 controls in
`demo/cmd/privesc-demo/controls/`, embedded in the binary:

- `CTL.IAM.ESCALATE.ATTACHUSERPOLICY.ACCESSKEY.001` reads
  `attach_user_policy_access_key`
- `CTL.IAM.ESCALATE.PUTUSERPOLICY.ACCESSKEY.001` reads
  `put_user_policy_access_key`

Each field is open when both actions reach one user other than the caller
(the library's `same_target` paths). `stave.Apply`'s `ControlsDir` replaces
the built-in catalog rather than adding to it, so `evaluate` runs a second
`Apply` over the same snapshot with only these controls, from a temporary
directory it removes afterwards. Three fixtures of this app's own
(`demo/iam-vulnerable/fixtures/lateral-*.tf`) check them on the emulator:
attach and put fire on a role and a user, and a split grant (attach on one
user, access key on another) stays quiet.

## Differential test against iam-lean

`TestDifferential` feeds both transforms the same snapshot. Each saved
`.db` is exported, in `t.TempDir()`, as the AWS CLI JSON files the old labs
captured (plus role and group inline policies, which iam-lean also reads),
iam-lean's `transform` runs on that folder, and the sets of open
(principal, escalation field) are compared. Every disagreement must match a
ruling in `demo/testdata/rulings.json`, and every ruling must be used.

The binary comes from the workshop image (Linux; Go tests run in the dev
container) and is not in the repo:

    id=$(docker create stave-workshop)
    docker cp $id:/usr/local/bin/transform ~/.cache/privesc-demo/linux_arm64/iam-lean-transform
    docker rm $id

`demo/dev.sh` (stave-labs copy) passes it as `PRIVESC_IAM_LEAN`; without it the test is
skipped. Most disagreements are the emulator's own admin user. The rest:
Deny, Resource, Condition and boundaries that iam-lean ignores, wildcards
in NotAction, own-user and own-group targets on roles, `sts:AssumeRole`
with no trusting role, targets that give nothing more or that the principal
can't use, trust-only assumption iam-lean misses, and
`put_user_policy`, a field it never writes.

## Decision rules

- An explicit Deny, in any policy of the principal, its groups or its
  boundary, beats every Allow. A Deny whose condition cannot be settled
  does not block; the finding stays and lists it as `Deny op:key`.
- Conditions on `aws:TokenIssueTime` and `aws:CurrentTime` with `Date*`
  operators are decided against the capture time. Every other condition
  key is listed under `undecided_conditions` and the finding is kept.
- A user's groups' policies (inline and attached) apply to the user.
- A permissions boundary limits every identity grant.
- A principal with an unconditional Allow of `*` on `*`, no Deny and no
  narrowing boundary is already admin: it gets
  `identity.policies.has_admin_access` and no escalation fields, and the
  report lists it on its own line.

## AssumeRole rules

For a caller in the same account: a trust policy naming the caller's ARN is
enough on its own; one naming the account (`:root`, the account ID) or `*`
also needs an identity Allow for `sts:AssumeRole`; an explicit Deny in the
trust policy, the caller's policies or its boundary always blocks. A
boundary that omits `sts:AssumeRole` blocks a role named by ARN but not a
user named by ARN. The evidence names the
trust policy as `trust:<role ARN>`.

## Known limits

- **privesc2 compares action patterns only.** A non-default version counts
  as broader when it allows an action pattern the default does not (an
  Allow with NotAction counts as `*`). Resource, Condition and Deny are not
  compared, so a version that differs only there is missed or, if it
  narrows by resource, over-reported.

- **Roles that can modify users, partly covered.** The own-user and
  own-group controls (privesc7, 8, 10, 11, 13) apply to users only, so their
  `-role` twins stay silent. Iteration 11 adds pathfinding.cloud's iam-015
  and iam-018 for users and roles alike: `iam:AttachUserPolicy` or
  `iam:PutUserPolicy`, plus `iam:CreateAccessKey`, on the same other user.
  Still silent: a role that can change a user but has no way to log in as
  that user (no access key, login profile or other credential path).

- `collected_by` is not written yet; Stave's schema now accepts it, so the
  transform can set it to the emulator user.
- The emulator's own `emulator` user has full access and shows up as
  escalating until already-admin principals are separated (iteration 6).
- ec2-001 also needs the passed role to have an instance profile; instance
  profiles are not captured, so this is not checked.
- The two trust-only boundary rules follow AWS's documentation; they are
  not yet confirmed in a real AWS sandbox (the emulator is not a reliable
  judge of IAM enforcement).

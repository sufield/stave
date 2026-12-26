# iam

> **This is a sample app.** It shows one complete pipeline, built with one set of choices: Steampipe to collect, SQLite to store, and Go to connect the steps. None of these is required. Swap any of them for the tools you already use and build your own pipeline.
>
> Two things stay the same: Stave reads `obs.v0.1` and writes `out.v0.1`.

| Step | This sample uses | You could use |
|---|---|---|
| Collect | Steampipe | AWS CLI, CloudQuery, your own inventory |
| Store | SQLite | DuckDB, Postgres, plain files |
| Transform | `transform` (Go library) | Your own, in any language, checked with the [conformance tests](../../../testdata/transform-conformance/README.md). They take the output of scripts/aws-snapshot.sh as input, not this app's SQLite tables. To use them, your transform must also read that format. |
| Evaluate | Stave library | Stave CLI |
| Remediate | `remediation` (Go library) | Your own runbooks or infrastructure code |
| Report | Terminal output | Jira, Slack, a SIEM |
| Run | `make demo` | CI, cron, Lambda |

`transform` and `remediation` read SQLite tables. If you store the data elsewhere, load it into those tables ([`schema.sql`](schema.sql)) or replace the two libraries as well.

Every step can be swapped except Stave's evaluation, where the only choice is library or CLI. So the same `obs.v0.1` snapshot gets the same verdict in every pipeline when the Stave version, controls and settings match.

This demo finds the ways an IAM user or role can become account admin and prints the AWS CLI commands that fix each one, using Steampipe, SQLite, [transform](https://github.com/sufield/transform), [Stave](https://github.com/sufield/stave) and [remediation](https://github.com/sufield/remediation) as libraries in one Go program. It runs on Bishop Fox's 31 deliberately vulnerable IAM labs, which it sets up on the local AWS emulator, checks, and removes again; it refuses any other endpoint.

This folder is its own Go module. It uses published versions of Stave, transform and remediation, pinned in [`go.mod`](go.mod), not the Stave source around it.

## Run it

You need only Git, `make` and Docker. The first run builds two images, which takes a few minutes:

```
git clone https://github.com/sufield/stave.git
cd stave/examples/apps/iam
make demo
```

Run every command below from this folder, `examples/apps/iam`.

After the build log it runs the 3 default labs and prints:

```
privesc1-CreateNewPolicyVersion: as expected
  CRITICAL  arn:aws:iam::000000000000:role/privesc1-CreateNewPolicyVersion-role  CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001  iam:CreatePolicyVersion via arn:aws:iam::000000000000:policy/privesc1-CreateNewPolicyVersion
  CRITICAL  arn:aws:iam::000000000000:user/privesc1-CreateNewPolicyVersion-user  CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001  iam:CreatePolicyVersion via arn:aws:iam::000000000000:policy/privesc1-CreateNewPolicyVersion

  How to fix
  1. Role privesc1-CreateNewPolicyVersion-role could rewrite its own policy, or switch it back to a version that allowed more, and so give itself more access. This detaches privesc1-CreateNewPolicyVersion, the only policy that allows it.
     Closes:      arn:aws:iam::000000000000:role/privesc1-CreateNewPolicyVersion-role  CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001
     Run:         aws iam detach-role-policy --role-name privesc1-CreateNewPolicyVersion-role --policy-arn arn:aws:iam::000000000000:policy/privesc1-CreateNewPolicyVersion
     Undo:        aws iam attach-role-policy --role-name privesc1-CreateNewPolicyVersion-role --policy-arn arn:aws:iam::000000000000:policy/privesc1-CreateNewPolicyVersion
     Affects:     no one else
     Check first: Policy privesc1-CreateNewPolicyVersion stays attached to user privesc1-CreateNewPolicyVersion-user: they keep this access and may have their own finding.
  2. User privesc1-CreateNewPolicyVersion-user could rewrite its own policy, or switch it back to a version that allowed more, and so give itself more access. This detaches privesc1-CreateNewPolicyVersion, the only policy that allows it.
     Closes:      arn:aws:iam::000000000000:user/privesc1-CreateNewPolicyVersion-user  CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001
     Run:         aws iam detach-user-policy --user-name privesc1-CreateNewPolicyVersion-user --policy-arn arn:aws:iam::000000000000:policy/privesc1-CreateNewPolicyVersion
     Undo:        aws iam attach-user-policy --user-name privesc1-CreateNewPolicyVersion-user --policy-arn arn:aws:iam::000000000000:policy/privesc1-CreateNewPolicyVersion
     Affects:     no one else
     Check first: Policy privesc1-CreateNewPolicyVersion stays attached to role privesc1-CreateNewPolicyVersion-role: they keep this access and may have their own finding.

privesc4-CreateAccessKey: as expected
  CRITICAL  arn:aws:iam::000000000000:role/privesc4-CreateAccessKey-role  CTL.IAM.ESCALATE.CREATEACCESSKEY.001  iam:CreateAccessKey via arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey
  CRITICAL  arn:aws:iam::000000000000:user/privesc4-CreateAccessKey-user  CTL.IAM.ESCALATE.CREATEACCESSKEY.001  iam:CreateAccessKey via arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey

  How to fix
  1. Role privesc4-CreateAccessKey-role could create an access key for another user and act as them. This detaches privesc4-CreateAccessKey, the only policy that allows it.
     Closes:      arn:aws:iam::000000000000:role/privesc4-CreateAccessKey-role  CTL.IAM.ESCALATE.CREATEACCESSKEY.001
     Run:         aws iam detach-role-policy --role-name privesc4-CreateAccessKey-role --policy-arn arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey
     Undo:        aws iam attach-role-policy --role-name privesc4-CreateAccessKey-role --policy-arn arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey
     Affects:     no one else
     Check first: Policy privesc4-CreateAccessKey stays attached to user privesc4-CreateAccessKey-user: they keep this access and may have their own finding.
  2. User privesc4-CreateAccessKey-user could create an access key for another user and act as them. This detaches privesc4-CreateAccessKey, the only policy that allows it.
     Closes:      arn:aws:iam::000000000000:user/privesc4-CreateAccessKey-user  CTL.IAM.ESCALATE.CREATEACCESSKEY.001
     Run:         aws iam detach-user-policy --user-name privesc4-CreateAccessKey-user --policy-arn arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey
     Undo:        aws iam attach-user-policy --user-name privesc4-CreateAccessKey-user --policy-arn arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey
     Affects:     no one else
     Check first: Policy privesc4-CreateAccessKey stays attached to role privesc4-CreateAccessKey-role: they keep this access and may have their own finding.

privesc7-AttachUserPolicy: as expected
  CRITICAL  arn:aws:iam::000000000000:user/privesc7-AttachUserPolicy-user  CTL.IAM.ESCALATE.ATTACHUSERPOLICY.001  iam:AttachUserPolicy via arn:aws:iam::000000000000:policy/privesc7-AttachUserPolicy
  CRITICAL  arn:aws:iam::000000000000:user/privesc7-AttachUserPolicy-user  CTL.IAM.ESCALATE.ATTACHUSERPOLICY.NOCONDITION.001  iam:AttachUserPolicy via arn:aws:iam::000000000000:policy/privesc7-AttachUserPolicy

  How to fix
  1. User privesc7-AttachUserPolicy-user could attach any policy, such as an administrator policy, to itself. This detaches privesc7-AttachUserPolicy, the only policy that allows it.
     Closes:      arn:aws:iam::000000000000:user/privesc7-AttachUserPolicy-user  CTL.IAM.ESCALATE.ATTACHUSERPOLICY.001
                  arn:aws:iam::000000000000:user/privesc7-AttachUserPolicy-user  CTL.IAM.ESCALATE.ATTACHUSERPOLICY.NOCONDITION.001
     Run:         aws iam detach-user-policy --user-name privesc7-AttachUserPolicy-user --policy-arn arn:aws:iam::000000000000:policy/privesc7-AttachUserPolicy
     Undo:        aws iam attach-user-policy --user-name privesc7-AttachUserPolicy-user --policy-arn arn:aws:iam::000000000000:policy/privesc7-AttachUserPolicy
     Affects:     no one else
     Check first: Policy privesc7-AttachUserPolicy stays attached to role privesc7-AttachUserPolicy-role: they keep this access and may have their own finding.

Run one fix at a time. Then take a new snapshot before the next one, because each fix is written from this snapshot.

3 of 3 labs detected
```

Each line above "How to fix" is one finding: severity, the principal that can escalate, the Stave control, and the permission and policy that open the path. "as expected" means the lab's known path was found.

"How to fix" lists the commands for those findings. Findings with exactly the same commands share one fix, told from the first finding it closes; Affects lists everyone else whose access changes, including the others it closes. "No safe command:" gives the reason when there is none. The program never runs these commands. The demo removes each lab when it finishes, so they are here to read, not to run.

The program's exit codes. `make demo` reports a failure as `make: *** [demo] Error 1` (or 2) and then exits 2 itself:

| Exit code | Meaning |
|---|---|
| 0 | every lab gave its expected result |
| 1 | at least one lab did not |
| 2 | bad input, or setup, collection or evaluation failed |

`docker compose -f lab/compose.yaml down -v` removes the emulator and its data when you are done.

## How it works

For each lab: set up, then the pipeline, then print and destroy:

```
collect -> preprocess -> validate collected -> transform -> validate transformed -> apply -> findings -> remediate
```

Start with `runPipeline` in [`pipeline.go`](pipeline.go): it is these eight steps, one after the other.

| To learn | Read |
|---|---|
| The whole pipeline | [`pipeline.go`](pipeline.go) |
| How data is collected | [`utils/collect.go`](utils/collect.go), [`queries/`](queries), [`schema.sql`](schema.sql) |
| How the rows are made ready for transform | [`utils/preprocess.go`](utils/preprocess.go), [`utils/preprocess_policy_versions.go`](utils/preprocess_policy_versions.go) |
| How Steampipe is loaded, and what it lacks | [`utils/steampipe.go`](utils/steampipe.go), [`utils/restart.go`](utils/restart.go) |
| How the program reaches AWS | [`utils/aws.go`](utils/aws.go) |
| How transform's contracts are checked | [`utils/validate.go`](utils/validate.go) |
| How an undecided result is caught | [`utils/apply_check.go`](utils/apply_check.go) |
| How findings are saved and reported | [`utils/findings.go`](utils/findings.go), [`schema.sql`](schema.sql) |
| How each finding gets its fix | `remediate` in [`pipeline.go`](pipeline.go), [`utils/fixes.go`](utils/fixes.go), [`schema.sql`](schema.sql) |
| How settings are read | [`utils/settings.go`](utils/settings.go), [`lab/settings.go`](lab/settings.go) |
| How the test labs work (optional) | [`lab/`](lab) |

1. Collect: `utils.Collect` loads Steampipe into SQLite, runs [`queries/`](queries) into the tables of [`schema.sql`](schema.sql), and gets the collector's ARN.
2. Preprocess: `utils.Preprocess` adds the policy versions Steampipe has no table for (the one AWS call it makes), records the snapshot's source in `_snapshot_meta`, and refuses empty or foreign-account data.
   - Validate collected: `utils.ValidateCollected` proves the rows match `CapturedIAM`, transform's published input contract (`transform.PipelineSchema`), so a fault is the collector's and is named before transform runs.
3. Transform: `transform` calls `iam.Transform`, which decides which escalation paths are open to whom, and returns that as contract JSON (`snap.Reader`).
   - Validate transformed: `utils.ValidateTransformed` proves the JSON matches `IamSnapshot`, the output contract, and that every captured user and role is in it exactly once (`iam.CheckOutput`), so a fault is transform's and never reaches Stave.
4. Apply: `apply` gives those same bytes to `stave.Apply`, which judges them with Stave's built-in controls; `utils.CheckDecided` fails if it left anything undecided.
5. Findings: `utils.SaveFindings` saves that JSON, the findings and the policy statements behind them beside the raw rows. The printed lines are the `report` view in [`schema.sql`](schema.sql), which `utils.PrintReport` prints.
6. Remediate: `remediate` gives each finding's policy statements to `iam.Remediate` of the remediation library, which returns the commands that fix it, or the reason there is no safe one. `utils.SaveFixes` saves them; the `how_to_fix` view in [`schema.sql`](schema.sql) groups them and lays them out.

[`main.go`](main.go) runs it once per lab: `lab.Deploy` applies the lab's Terraform file on the emulator (Terraform is the only other program started), and `DetectedIn` compares the findings with the lab's entry in [`lab/labs.go`](lab/labs.go).

## What the validations prove

- **Validate collected** proves the shape of the collected data: every table and field transform reads is there with the right type, ARNs and account IDs are well formed, and nothing unexpected is added. It is checked against `CapturedIAM`, transform's published input contract (`transform.PipelineSchema`), so a fault is the collector's and is named before transform runs. It does not look inside policy documents: transform itself rejects an invalid policy statement, such as an `Effect` other than `Allow` or `Deny`, as an input error.
- **Validate transformed** proves transform's answer matches `IamSnapshot`, its output contract, and that every collected user and role is in it exactly once (`iam.CheckOutput`), so a fault is transform's and never reaches Stave.

Either failure stops the run with exit 2, names every fault, and leaves no database file. Nothing is repaired or skipped with a warning.

## What this does not check

Stave has 65 privilege-escalation controls (`CTL.IAM.ESCALATE.*`). transform decides 37 of them. The other 28 need data this demo does not collect, such as Lambda function and layer permissions, KMS key policies, S3 bucket policies or ECS tasks, so Stave leaves them undecided on every principal (counted from a real run of lab 4). Undecided never counts as passed, and those controls never produce a finding here.

A lab with no findings means none of the checked paths was found. It does not mean the account is safe.

## Try more

Run other labs, by number or name. The default is `IAM_LABS` in [`lab/lab.env`](lab/lab.env):

```
make demo LABS=5,13
make demo LABS=all
```

A name it does not know, such as `make demo LABS=help`, prints the list of 31 and stops with exit 2.

Edit a policy and see the result change:

```
# in lab/scenarios/privesc4-CreateAccessKey.tf, replace iam:CreateAccessKey with iam:GetUser
make demo LABS=4      # NOT as expected, and make prints Error 1
git checkout lab/scenarios
```

## Look at the results

Each lab leaves one SQLite database, `lab/out/<lab>.db`, replaced by the next run. It holds the collected rows, the JSON Stave was given, the findings, their evidence and their fixes:

```
sqlite3 lab/out/privesc4-CreateAccessKey.db "SELECT principal, control FROM findings"
```

```
arn:aws:iam::000000000000:role/privesc4-CreateAccessKey-role|CTL.IAM.ESCALATE.CREATEACCESSKEY.001
arn:aws:iam::000000000000:user/privesc4-CreateAccessKey-user|CTL.IAM.ESCALATE.CREATEACCESSKEY.001
```

## Settings

Every setting is in one of two files, read with `os.Getenv`. Go has no
defaults: a missing setting stops the program with exit 2 and its name.
The files hold paths to key files, never keys.

- [`pipeline.env`](pipeline.env): what collecting and evaluating need
  without a lab: the controls, region, retries, and Steampipe's extension
  with its release and checksums (which `make install` and the Docker image
  also use).
- [`lab/lab.env`](lab/lab.env): the emulator's endpoint, key and CA files
  and account, the default labs, and where results go.

Edit them to change a value; `make run` and `make demo` load both. In
Docker, `lab/compose.yaml` also sets the three paths that differ in the
container. Whatever `IAM_ENDPOINT` says, the program refuses anything but
https on loopback (or the Compose service name).

## Without Docker for the program (on a Mac)

The program runs on the Mac itself. Only the emulator runs in Docker:
AWS ships it as a Linux package, with no macOS build.

1. Xcode Command Line Tools, the C compiler that cgo needs for SQLite:

   ```
   xcode-select --install
   ```

2. Go 1.27.5 or later, from [go.dev/dl](https://go.dev/dl/) or with
   Homebrew. An older Go 1.21+ downloads 1.27.5 by itself when it reads
   `go.mod`.

   ```
   brew install go
   go version
   ```

3. Terraform 1.17, from HashiCorp's tap (Homebrew's own formula stopped
   at 1.5):

   ```
   brew tap hashicorp/tap
   brew install hashicorp/tap/terraform
   terraform version
   ```

   Each lab runs `terraform init`, which downloads the AWS provider
   (6.75.0) unless it is cached. To download it once:

   ```
   mkdir -p ~/.terraform.d/plugin-cache
   export TF_PLUGIN_CACHE_DIR=~/.terraform.d/plugin-cache
   ```

4. [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/),
   started, for the emulator.

5. The emulator, built from [`lab/emulator/Dockerfile`](lab/emulator/Dockerfile)
   and listening on `127.0.0.1:9297`. It writes its keys and certificate to
   `~/.aws/emulator/9297`, where the program looks for them:

   ```
   docker build -t iam-emulator lab/emulator
   mkdir -p ~/.aws/emulator
   docker run -d --rm --name iam-emulator --user "$(id -u):$(id -g)" \
     -p 127.0.0.1:9297:9297 \
     -v ~/.aws/emulator:/home/emulator/.aws/emulator \
     iam-emulator
   curl --cacert ~/.aws/emulator/9297/ca.pem https://127.0.0.1:9297/__admin/health
   ```

   The last line prints `ok` once it is up (a second or two). Keep the
   `127.0.0.1:` in `-p`, or the emulator is open to your network. If an
   emulator already listens on 9297, use it and skip this step.

6. Steampipe's AWS extension (checksum checked), where `IAM_EXTENSION` in
   [`pipeline.env`](pipeline.env) says:

   ```
   make install
   ```

7. Run it. `make run` loads both settings files and runs the program:

   ```
   make run
   ```

`docker stop iam-emulator` stops the emulator; it keeps everything in
memory, so the next start is empty.

Every `make demo` above also works as `make run`, for example `make run LABS=5,13`.

## Where the labs come from, and versions

Go modules, base images, Steampipe, Terraform and its provider are pinned. The emulator is not: AWS serves only its latest release. `EMULATOR_VERSION` in [`lab/emulator/Dockerfile`](lab/emulator/Dockerfile) refuses any other.

The lab files in `lab/scenarios/` are from Bishop Fox's [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable), commit `0f29866`, unchanged, under the MIT licence in [`lab/scenarios/LICENSE`](lab/scenarios/LICENSE). Never apply them to a real AWS account.

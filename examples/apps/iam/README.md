# iam

This lab finds an IAM user or role that could become account admin. You run the commands that fix it, and a second program checks that they worked. It has 31 labs, and runs only on a local AWS emulator, never on your AWS account.

## The problem

One small permission can be enough to become admin. In lab 4, a user who may create access keys makes one for an admin:

```mermaid
flowchart LR
  user["Ordinary user"] -->|"iam:CreateAccessKey"| key["New key for an admin"] -->|"uses it"| admin["Controls the account"]
  class user step
  class key,admin bad
  classDef step fill:#e3edfb,stroke:#2f5fa7,color:#0f2340
  classDef bad fill:#fde2e1,stroke:#c0362c,color:#3b0d0a
```

Some paths need two permissions together. Removing either one breaks the path, so the fix removes just one. This is lab 3:

```mermaid
flowchart LR
  user["Ordinary user"] --> pass["iam:PassRole<br/>hand over an admin role"]
  user --> run["ec2:RunInstances<br/>start a server"]
  pass -->|"the fix blocks this"| server["Server with admin access"]
  run --> server
  class user,run step
  class pass person
  class server bad
  classDef step fill:#e3edfb,stroke:#2f5fa7,color:#0f2340
  classDef person fill:#fff1cf,stroke:#a8740a,color:#3a2700
  classDef bad fill:#fde2e1,stroke:#c0362c,color:#3b0d0a
```

## Run it

You need only Git, `make` and Docker. The first run takes a few minutes, because it builds two images:

```
git clone https://github.com/sufield/stave.git
cd stave/examples/apps/iam
make demo
```

It sets lab 4 up, finds its problems, prints the fix and leaves the lab running:

```
AWS emulator 1.0.1422
Setting up lab 4, privesc4-CreateAccessKey...

PROBLEM 1  This user can take over another user

  User    privesc4-CreateAccessKey-user
  Why     It can create an access key for another user and act as them.

PROBLEM 2  This role can take over a user

  Role    privesc4-CreateAccessKey-role
  Why     It can create an access key for a user and act as them.

FIX IT

  1. Open the lab shell:
     make shell

  2. Paste this, then type exit:
     aws iam detach-user-policy --user-name privesc4-CreateAccessKey-user --policy-arn arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey
     aws iam detach-role-policy --role-name privesc4-CreateAccessKey-role --policy-arn arn:aws:iam::000000000000:policy/privesc4-CreateAccessKey

  3. Check that it worked:
     make verify
```

The lab shell reaches the lab and not your AWS account. After the fix, `make verify` prints:

```
FIXED  Every problem is gone

  Gone        This user can take over another user
              (privesc4-CreateAccessKey-user)
  Gone        This role can take over a user (privesc4-CreateAccessKey-role)
```

Otherwise it prints `NOT FIXED`, what is gone, still open or new, and the fix for that. Some labs need a second round. Run it as often as you like.

`make demo LAB=13` sets another lab up, by number or name; `make demo LAB=help` lists all 31. `make demo LAB=own-deny` is one more: a user who is denied an action, but can delete that `Deny`. When you are done, `make clean` removes the lab, the emulator too. Ctrl-C during `make demo` does the same.

## How it works

| Program | What it does |
|---|---|
| `make demo` | Takes a snapshot, finds the problems, prints the fix |
| You | Run the fix |
| `make verify` | Takes a new snapshot, runs the same pipeline, says `FIXED`, or `NOT FIXED` and prints the next fix |

```mermaid
flowchart LR
  aws[("AWS")] --> collect["Collect<br/>Steampipe"]
  collect -->|"rows"| transform["Transform<br/>who can do what"]
  transform -->|"obs.v0.1"| stave["Stave<br/>is it unsafe?"]
  stave -->|"findings"| fix["Remediate<br/>how to fix it"]
  fix -->|"commands"| person(["Engineer"])
  class collect,transform,fix step
  class stave stave
  class person person
  classDef step fill:#e3edfb,stroke:#2f5fa7,color:#0f2340
  classDef stave fill:#dff3e4,stroke:#2c7a45,color:#0d2b17
  classDef person fill:#fff1cf,stroke:#a8740a,color:#3a2700
```

This is a sample app: one complete pipeline in Go, with Steampipe to collect, SQLite to store, and [transform](https://github.com/sufield/transform), [Stave](https://github.com/sufield/stave) and [remediation](https://github.com/sufield/remediation) as libraries. Every blue step can be swapped for the tools you already use. It has the same stages and layout as [`apps/ec2`](../ec2).

```
collect               take the snapshot, complete, with when, from which
                      account and with which Steampipe version
validate collected    refuse rows that can't be judged
transform             decide what the rows mean
validate transformed  check transform's answer against its contract
apply                 Stave judges it; save the findings
remediate             get the fix for each finding; save the fixes
```

Start with `Run` in [`pipeline/pipeline.go`](pipeline/pipeline.go): it takes the snapshot, and `analyze` does the other five steps. [`main.go`](main.go) (`make demo`), [`verify/main.go`](verify/main.go) and [`lab/check/main.go`](lab/check/main.go) all call it. No program ever runs a fix.

| To learn | Read |
|---|---|
| How data is collected | [`utils/collect.go`](utils/collect.go), [`pipeline/iam_user.sql`](pipeline/iam_user.sql) and the other three queries |
| How Steampipe is loaded, and what it lacks | [`utils/steampipe.go`](utils/steampipe.go), [`utils/restart.go`](utils/restart.go), [`utils/collect_policy_versions.go`](utils/collect_policy_versions.go) |
| How an empty snapshot is refused, and transform's contracts are checked | [`utils/validate.go`](utils/validate.go) |
| How an undecided result is caught | [`utils/apply_check.go`](utils/apply_check.go) |
| How findings and fixes are saved and printed | [`utils/findings.go`](utils/findings.go), [`utils/fixes.go`](utils/fixes.go) |
| How the screen and the details are laid out | the views in [`pipeline/schema.sql`](pipeline/schema.sql) |
| How the two runs are compared | [`pipeline/compare.sql`](pipeline/compare.sql) |
| How the labs work (optional) | [`lab/`](lab) |

`make demo` leaves its rows, the JSON Stave was given and the results in `lab/out/before.db`, and `make verify` in `lab/out/after.db`. The `details` view has everything the screen leaves out: ARNs, control IDs, what to check before the fix, undo, who else it affects, and what changed. One check is on the screen too: when several new `Deny` policies may not all fit in a user's inline policies, `FIX IT` says which commands AWS may refuse. It needs SQLite 3.44 or later:

```
sqlite3 lab/out/before.db "SELECT line FROM details"
```

`make demo` and `make verify` keep nothing else. Stave's own full report, which names ARNs too, isn't kept on disk.

| Exit code | `iam` (`make demo`) | `verify` (`make verify`) | `check` (`make check-labs`) |
|---|---|---|---|
| 0 | found the lab's problem; the lab is running | `FIXED`: every problem is gone and none is new | every lab has all its findings and no other, the harmless scenarios have none, the path behind a `Deny` that the user can delete was found, so were those through a role or group that the user can create, every refused call and cut-off list stopped the run, and every permissions boundary was applied |
| 1 | did not find it; the lab is removed | `NOT FIXED` | not so for at least one |
| 2 | an error or Ctrl-C; the lab is removed | an error, or no lab: `Run make demo first.` | an error or Ctrl-C |

These are the programs' codes. `make` prints them, as in `make: *** [verify] Error 1`, but itself exits 2 for any code but 0. Ctrl-C before the program starts gives 130. However often you press Ctrl-C during `make demo`, the lab is removed; if that fails, for example because Docker stopped, it says so.

## Test the pipeline

`make check-labs` sets labs 1, 4 and 7 up one after the other, and removes them. `make check-labs LABS=all` does all 31. It first removes the lab of `make demo`. It checks seven things:

- **Every finding, and no other.** [`lab/labs.go`](lab/labs.go) lists what must be found in each lab: which user or role, and which control. If a finding is missing, or there is one too many, the check fails and names it.
- **Nothing in a harmless account.** In [`harmless-user.tf`](lab/scenarios/harmless-user.tf) a user may create access keys for others, but the only other user it can reach has no permissions. In [`harmless-role.tf`](lab/scenarios/harmless-role.tf) a user may run a function as any role, but the only role that Lambda can use has no policies. In [`harmless-policy.tf`](lab/scenarios/harmless-policy.tf) a user may attach and write policies on any role, but can't use the only role there. None of them gains anything, so any finding is a mistake.
- **A `Deny` that the user can delete.** In [`own-deny.tf`](lab/scenarios/own-deny.tf) a `Deny` keeps a user from creating access keys, but the user may delete the policy it is in. It must be found.
- **A role or group that the user can create.** In [`new-role.tf`](lab/scenarios/new-role.tf) and [`new-group.tf`](lab/scenarios/new-group.tf) no existing role or group helps the user, but they may create one, make it admin, and assume or join it. Both must be found.
- **A refused call stops the run.** It refuses each AWS call that reads the account, one at a time: "AWS refused" must never read as "there is none".
- **A list that is cut off stops the run.** Steampipe reads only the first page of some lists, and "there is more" must never read as "there is none" either.
- **Each permissions boundary counts.** Users and roles with different boundaries are each judged with their own.

## Settings

Every setting is in one of two files, read with `os.Getenv`. Go has no defaults: a missing one stops the program with exit 2 and its name.

- [`pipeline.env`](pipeline.env): the controls, region, retries, and Steampipe's extension with its release and checksums.
- [`lab/lab.env`](lab/lab.env): the emulator's endpoint, key and CA files and account, the default labs, and where results go.

Whatever `IAM_ENDPOINT` says, the programs refuse anything but the emulator.

## When changing a role counts

A user who may attach or write policies on a role gains something only if they can also use that role. So the app reports it only for a role that is **usable**: the user can assume it, change who may assume it, pass it to a service that it trusts, or get to it through another user or role that they can take over. A role that may change itself always counts, and so does a new role that the user can create and then use.

- If only someone else can use the role, there is no finding. Changing it can still do harm, such as breaking what runs as that role, but it gives the user no more access.
- If the snapshot can't tell, the role counts, for example when it trusts a service and the user may change the code that runs there.
- Service-linked roles, which only AWS can change, never count here.

## When the fix is a `Deny`

The fix removes an action from a policy that names it. If it can't, for example because a wildcard allows the action, or to stop a user from assuming a role, it adds an inline policy that denies it. That policy also stops the user or role from changing its own inline policies, or it could delete the `Deny` again. So someone else has to run the fix, and its undo.

## What this app does not check

- **Other paths:** Stave has 63 `CTL.IAM.ESCALATE.*` privilege-escalation controls (the `internal/controls/iam/escalation/` directory also holds two `CTL.IAM.MANAGED.ACCOUNTMGMT.*` controls), and transform decides 35 of them. The others need data this app does not collect, such as Lambda layers, KMS key policies or S3 bucket policies. They never count as passed.
- **Access from a resource policy:** to see whether a user gains anything from another user, group or role, the app compares their IAM policies only. Access that comes from a resource policy, such as a bucket policy or a key policy, isn't seen. If a role can read a secret bucket only because the bucket's policy names it, the app says there is nothing to gain from that role.
- **Who else needs the access:** the fix can take it from other users and roles too. On a real account, read what to check first in `details`.

No findings, or `FIXED`, does not mean the account is safe.

## Where the labs come from, and versions

The files in `lab/scenarios/` are from Bishop Fox's [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable), commit `0f29866`, unchanged, under the MIT licence in [`lab/scenarios/LICENSE`](lab/scenarios/LICENSE). Never apply them to a real AWS account.

These files in the same folder are not from Bishop Fox:

- [`usable-role.tf`](lab/scenarios/usable-role.tf) adds to labs 9 and 12 a role without permissions that their user can assume. In Bishop Fox's files only the emulator's admin can use a role there, so changing it gives the user nothing. With the new role the user has one more finding: they can assume a role that they can make an admin.
- [`stronger-role.tf`](lab/scenarios/stronger-role.tf) and [`stronger-group.tf`](lab/scenarios/stronger-group.tf) add an admin role or group to 12 labs. The app reports a takeover only if the user gains access by it, and in Bishop Fox's files these labs have no role or group that is worth taking over. Lab 13 gets the group. Labs 3, 14, 15, 16, 18 and 20 to 25 get the role. The other labs need neither: every lab also has the emulator's own admin user. `make demo` and `make check-labs` deploy the same.
- `own-deny.tf` is for `make demo LAB=own-deny` and `make check-labs`.
- `new-role.tf`, `new-group.tf`, `harmless-user.tf`, `harmless-role.tf`, `harmless-policy.tf`, `refused-calls.tf`, `cut-lists.tf` and `boundaries.tf` are for `make check-labs` only.

This folder is its own Go module, with published versions pinned in [`go.mod`](go.mod). Base images, Steampipe, Terraform and the AWS CLI are pinned too. The emulator is not: AWS serves only its latest release. `make demo` downloads it when it has changed, and prints its version. If AWS can't be reached, it goes on with the one you have and says so.

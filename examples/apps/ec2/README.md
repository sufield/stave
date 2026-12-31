# ec2

This lab finds a public EC2 server whose role keys an attacker could steal. You run the command that fixes it, and a second program checks that it worked. It runs only on a local AWS emulator, never on your AWS account.

## Run it

You need only Git, `make` and Docker. The first run takes a few minutes, because it builds two images:

```
git clone https://github.com/sufield/stave.git
cd stave/examples/apps/ec2
make demo
```

It sets the lab up, finds the problem, prints the fix and leaves the lab running:

```
AWS emulator 1.0.1422
Setting up the lab, about 30 seconds...

PROBLEM  An attacker could steal the keys of this server's role

  Server  i-010298f71b9b64cc6
  Why     It hands out role keys without a token. A software flaw could leak
          them to whoever can reach the server. This app doesn't check which
          ports are open.

FIX IT

  1. Open the lab shell:
     make shell

  2. Paste this, then type exit:
     aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-010298f71b9b64cc6 --http-tokens required

  3. Check that it worked:
     make verify
```

The lab shell reaches the lab and not your AWS account. After the fix, `make verify` prints:

```
FIXED  An attacker can no longer steal the role's keys without a token

  Gone        IMDSv1 allowed
  Gone        The attack chain
  Still open  Public IP: Decide whether this server needs a public IP
```

Without the fix it prints `NOT FIXED`, and what is gone and still open. Run it as often as you like. The public IP stays, because only a person can decide whether a server needs one.

When you are done, `make clean` removes the lab, the emulator too. Ctrl-C during `make demo` does the same.

## How it works

| Program | What it does |
|---|---|
| `make demo` | Takes a snapshot, finds the problem, prints the fix |
| You | Run the fix |
| `make verify` | Takes a new snapshot, runs the same pipeline, says `FIXED` or `NOT FIXED` |

This is a sample app: one complete pipeline in Go, with Steampipe to collect, SQLite to store, and [transform](https://github.com/sufield/transform), [Stave](https://github.com/sufield/stave) and [remediation](https://github.com/sufield/remediation) as libraries. Swap any of them for the tools you already use. It has the same stages and layout as [`apps/iam`](../iam).

```
collect               take the snapshot, complete, with when, from which
                      account and with which Steampipe version
validate collected    refuse rows that can't be judged
transform             decide what the rows mean
validate transformed  check transform's answer against its contract
apply                 Stave judges it; save the findings
remediate             get the fix for each finding; save the fixes
```

Start with `Run` in [`pipeline/pipeline.go`](pipeline/pipeline.go): it takes the snapshot, and `analyze` does the other five steps. [`main.go`](main.go) (`make demo`) and [`verify/main.go`](verify/main.go) both call it. Neither program ever runs a fix.

| To learn | Read |
|---|---|
| How data is collected | [`utils/collect.go`](utils/collect.go), [`pipeline/ec2_instance.sql`](pipeline/ec2_instance.sql) |
| How Steampipe is loaded, and what it lacks | [`utils/steampipe.go`](utils/steampipe.go), [`utils/restart.go`](utils/restart.go) |
| How an empty snapshot is refused, and transform's contracts are checked | [`utils/validate.go`](utils/validate.go) |
| How an undecided result is caught | [`utils/apply_check.go`](utils/apply_check.go) |
| How findings, chains and fixes are saved and printed | [`utils/findings.go`](utils/findings.go), [`utils/fixes.go`](utils/fixes.go) |
| How the screen and the details are laid out | the views in [`pipeline/schema.sql`](pipeline/schema.sql) |
| How the two runs are compared | [`pipeline/compare.sql`](pipeline/compare.sql) |
| How the lab works (optional) | [`lab/`](lab) |

`make demo` leaves its rows, the JSON Stave was given and the results in `lab/out/before.db`, and `make verify` in `lab/out/after.db`. The `details` view has everything the screen leaves out: ARNs, control IDs, the full explanations, undo, and what changed. It needs SQLite 3.44 or later:

```
sqlite3 lab/out/before.db "SELECT line FROM details"
sqlite3 lab/out/after.db "SELECT line FROM details"
```

| Exit code | `ec2` (`make demo`) | `verify` (`make verify`) |
|---|---|---|
| 0 | found the attack chain; the lab is running | `FIXED` |
| 1 | did not find it; the lab is removed | `NOT FIXED`, even if the attack chain is gone |
| 2 | an error or Ctrl-C; the lab is removed | an error, or no lab: `Run make demo first.` |

These are the programs' codes. `make` prints them, as in `make: *** [verify] Error 1`, but itself exits 2 for any code but 0. Ctrl-C before the program starts gives 130. However often you press Ctrl-C during `make demo`, the lab is removed; if that fails, for example because Docker stopped, it says so.

## Settings

Every setting is in one of two files, read with `os.Getenv`. Go has no defaults: a missing one stops the program with exit 2 and its name.

- [`pipeline.env`](pipeline.env): the controls, region, retries, and Steampipe's extension with its release and checksums.
- [`lab/lab.env`](lab/lab.env): the emulator's endpoint, key and CA files and account, the chain to look for, and where results go.

## Change it

- **Another instance:** edit [`lab/scenario/main.tf`](lab/scenario/main.tf), for example `http_tokens = "required"` on the public instance. `make demo` then finds no chain and exits with an error.
- **Another control:** collect its data in `pipeline/ec2_instance.sql` and `pipeline/schema.sql`, map it in your own transform, and add it to `EC2_CONTROLS`. The run fails if Stave cannot decide it on every instance.
- **A real account:** this app does not collect from one. `LocalEmulator` in [`lab/deploy.go`](lab/deploy.go) refuses it, and the pipeline itself never mentions the lab.

This folder is its own Go module, with published versions pinned in [`go.mod`](go.mod). Base images, Steampipe, Terraform and the AWS CLI are pinned too. The emulator is not: AWS serves only its latest release. `make demo` downloads it when it has changed, and prints its version. If AWS can't be reached, it goes on with the one you have and says so.

## Using this on a real server

This app runs only on the emulator, but the fix is the same on a real server. Use your own region and instance ID.

**Check this first.** See whether software on the server still asks for its settings or keys without a token, over the last 14 days:

```
aws cloudwatch get-metric-statistics --region REGION --namespace AWS/EC2 --metric-name MetadataNoToken --dimensions Name=InstanceId,Value=INSTANCE_ID --start-time START --end-time END --period 86400 --statistics Sum
```

Go if every Sum is 0. If any is above 0, update that software first, or it will stop getting them. An empty answer is not a go: the server may have been off. If the server runs containers and its hop limit is 1, first decide whether to raise it to 2, or they may stop getting settings and keys.

**Fix:**

```
aws ec2 modify-instance-metadata-options --region REGION --instance-id INSTANCE_ID --http-tokens required
```

**Undo:**

```
aws ec2 modify-instance-metadata-options --region REGION --instance-id INSTANCE_ID --http-tokens optional
```

**Good to know:**

- If an Auto Scaling group or launch template made the server, fix it there too.
- This doesn't cancel stolen keys. If you suspect theft, check the role's use.
- A fix is made from a snapshot. Take a new one if the server has changed since.
- Decide whether the server needs a public IP.

**What this app does not check:**

- **IPv6:** only public IPv4 addresses count as public.
- **User data:** the chain can also include secrets in user data. This app does not collect it.
- **Whether the role is an admin:** it names the instance profile, not what its role may do. [`apps/iam`](../iam) checks roles.
- **Security groups:** a public IP does not prove that a port is open.
- **Everything else:** Stave could not decide 45 other EC2 controls on this data. Findings for controls outside `EC2_CONTROLS` (such as `CTL.EC2.INCOMPLETE.001`, which says disk encryption was not collected) are skipped and not saved in the `findings` table.

No findings, or a chain that is gone, does not mean the account is safe.

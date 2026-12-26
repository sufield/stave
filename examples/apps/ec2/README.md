# ec2

> **This is a sample app.** It shows one complete pipeline, built with one set of choices: Steampipe to collect, SQLite to store, and Go to connect the steps. Swap any of them for the tools you already use. It has the same stages and layout as [`apps/iam`](../iam), so if you have read one you can read the other.

This demo finds a public EC2 instance that still answers IMDSv1 requests, so a flaw in its software could let an attacker steal its role's keys. It prints the AWS CLI command that fixes it, waits while you run that command, then takes a new snapshot and shows that the attack chain is gone. It uses Steampipe, SQLite, [transform](https://github.com/sufield/transform), [Stave](https://github.com/sufield/stave) and [remediation](https://github.com/sufield/remediation) as libraries in one Go program. It runs only on the local AWS emulator, and refuses any other endpoint.

## Run it

You need only Git, `make` and Docker. The first run builds two images, which takes a few minutes:

```
git clone https://github.com/sufield/stave.git
cd stave/examples/apps/ec2
make demo
```

It sets up two instances: a public one with a role that allows IMDSv1, and a private one that requires tokens. Then it prints (`...` marks text cut here):

```
Before the fix
  2 instances collected
  HIGH      arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  CTL.EC2.IMDSV2.001  EC2 Instances Must Require IMDSv2
  HIGH      arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  CTL.EC2.PUBLIC.001  EC2 Instances Must Not Have Public IP Addresses
  CRITICAL  arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  ec2_public_credential_exposure  attack chain, because of CTL.EC2.IMDSV2.001 and CTL.EC2.PUBLIC.001. At risk: the role in instance profile arn:aws:iam::000000000000:instance-profile/ec2-app-web
  49 other EC2 controls were not decided, because this app does not collect the data they need

  How to fix
  1. Instance i-01e4a1b4e8baa0d46 in us-east-1 has a metadata service: a local address where software on the instance gets its settings and, if it ...
     Closes:      arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  CTL.EC2.IMDSV2.001
     Run:         aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-01e4a1b4e8baa0d46 --http-tokens required
     Undo:        aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-01e4a1b4e8baa0d46 --http-tokens optional
     Affects:     no other resource
     Check first: Software on this instance that still uses IMDSv1 will stop getting answers from the metadata service: its region, instance ID and ...
  No safe command: CTL.EC2.PUBLIC.001: there is no command for the public IP of arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46: some instances need a public address ... so a person has to decide. ...

Run the command above in another terminal (make shell). Then press Enter to check again.
```

Now fix it, as an engineer would. In another terminal, in the same folder, `make shell` opens a shell with the AWS CLI already pointed at the emulator. Paste the `Run:` command there, then go back and press Enter:

```
What changed
  2 instances collected this time
  GONE         arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  CTL.EC2.IMDSV2.001
  GONE         arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  ec2_public_credential_exposure
  STILL THERE  arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46  CTL.EC2.PUBLIC.001: there is no command for the public IP of arn:aws:ec2:us-east-1:000000000000:instance/i-01e4a1b4e8baa0d46: some instances need a public address ... so a person has to decide. ...

The attack chain is gone. This is about that chain only, not the rest of the account.
```

The public IP finding stays, because only a person can decide whether the instance needs that address. If you press Enter without running the command, everything is still there and the exit code is 1.

The program never runs a fix while you are there to do it. With no terminal attached, as in CI, the lab code runs the printed command itself, says so, and continues. The lab is destroyed at the end, also after an error or Ctrl-C. `docker compose -f lab/compose.yaml down -v` removes the emulator too.

| Exit code | Meaning |
|---|---|
| 0 | the first run found the chain, and the second shows it is gone |
| 1 | the second run still finds it, or the first did not |
| 2 | bad input, or setup, collection or evaluation failed |

`make demo` prints the program's code as `make: *** [demo] Error 1` (or 2) and then exits 2 itself.

## How it works

```
collect -> preprocess -> validate collected -> transform -> validate transformed -> apply -> findings -> remediate
```

Start with `runPipeline` in [`pipeline.go`](pipeline.go): it is these eight steps, one after the other. [`main.go`](main.go) runs it twice, before and after the fix.

| To learn | Read |
|---|---|
| How data is collected | [`utils/collect.go`](utils/collect.go), [`queries/ec2_instance.sql`](queries/ec2_instance.sql) |
| How Steampipe is loaded, and what it lacks | [`utils/steampipe.go`](utils/steampipe.go), [`utils/restart.go`](utils/restart.go) |
| How an empty snapshot is refused | [`utils/preprocess.go`](utils/preprocess.go) |
| How transform's contracts are checked | [`utils/validate.go`](utils/validate.go) |
| How an undecided result is caught | [`utils/apply_check.go`](utils/apply_check.go) |
| How findings, chains and fixes are saved and printed | [`utils/findings.go`](utils/findings.go), [`utils/fixes.go`](utils/fixes.go), the views in [`schema.sql`](schema.sql) |
| How the two runs are compared | [`queries/compare.sql`](queries/compare.sql) |
| How the lab works (optional) | [`lab/`](lab) |

Each run leaves its rows, the JSON Stave was given and the results in `lab/out/before.db` and `lab/out/after.db`:

```
sqlite3 lab/out/before.db "SELECT chain, control FROM chain_controls"
```

## What this does not check

- **IPv6:** only public IPv4 addresses count as public.
- **User data:** the chain can also include secrets in user data. This app does not collect it.
- **Whether the role is an admin:** it names the instance profile, not what its role may do. [`apps/iam`](../iam) checks roles.
- **Security groups:** a public IP does not prove that a port is open.
- **Everything else:** Stave could not decide 49 other EC2 controls on this data. `CTL.EC2.INCOMPLETE.001`, which says disk encryption was not collected, is in the `findings` table but not printed.

No findings, or a chain that is gone, does not mean the account is safe.

## Settings

Every setting is in one of two files, read with `os.Getenv`. Go has no defaults: a missing one stops the program with exit 2 and its name.

- [`pipeline.env`](pipeline.env): the controls, region, retries, and Steampipe's extension with its release and checksums.
- [`lab/lab.env`](lab/lab.env): the emulator's endpoint, key and CA files and account, the chain to look for, and where results go.

## Change it

- **Another instance:** edit [`lab/scenario/main.tf`](lab/scenario/main.tf), for example `http_tokens = "required"` on the public instance. The first run then finds no chain, and the program exits 1.
- **Another control:** collect its data in `queries/` and `schema.sql`, map it in your own transform, and add it to `EC2_CONTROLS`. The run fails if Stave cannot decide it on every instance.
- **A real account:** not supported here. `LocalEmulator` in [`lab/deploy.go`](lab/deploy.go) refuses it, and the pipeline itself never mentions the lab.

This folder is its own Go module, with published versions pinned in [`go.mod`](go.mod). Base images, Steampipe, Terraform and the AWS CLI are pinned too. The emulator is not: AWS serves only its latest release.

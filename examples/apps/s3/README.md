# s3

This lab finds an S3 bucket that anyone on the internet can read and list. You run the command that fixes it, and a second program checks that it worked. It runs only on a local AWS emulator, never on your AWS account.

## Run it

You need only Git, `make` and Docker. The first run takes a few minutes, because it builds two images:

```
git clone https://github.com/sufield/stave.git
cd stave/examples/apps/s3
make demo
```

It sets the lab up, finds the problems, prints the fix and leaves the lab running:

```
AWS emulator 1.0.1422
Setting up the lab, about 10 seconds...

PROBLEM  Anyone on the internet can read files in this bucket

  Bucket  dev-blog-awsgoat-bucket-000000000000
  Why     They need no AWS login. They get the files through its bucket policy.

PROBLEM  Anyone on the internet can list the files in this bucket

  Bucket  dev-blog-awsgoat-bucket-000000000000
  Why     They get the list through its bucket policy and its ACL. It shows the
          names of the files, not their content.

FIX IT

  1. Open the lab shell:
     make shell

  2. Paste this, then type exit:
     aws s3api put-public-access-block --region us-east-1 --bucket dev-blog-awsgoat-bucket-000000000000 --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

  3. Check that it worked:
     make verify
```

The lab has a second bucket. It is fine, so it isn't reported. The lab shell reaches the lab and not your AWS account. After the fix, `make verify` prints:

```
FIXED  Every problem with this bucket is gone

  Bucket      dev-blog-awsgoat-bucket-000000000000

  Gone        Anyone can read its files
  Gone        Anyone can list its files
```

Without the fix it prints `NOT FIXED`, and what is gone and still open. Run it as often as you like.

An object can have public access of its own, and this app doesn't read objects. Where that is possible, both programs say so: `Could not check: <bucket>. Its objects can have their own public access, which this app doesn't read.`

When you are done, `make clean` removes the lab, the emulator too. Ctrl-C during `make demo` does the same.

## How it works

| Program | What it does |
|---|---|
| `make demo` | Takes a snapshot, finds the problems, prints the fix |
| You | Run the fix |
| `make verify` | Takes a new snapshot, runs the same pipeline, compares |

This is a sample app: one complete pipeline in Go, with Steampipe to collect, SQLite to store, and [transform](https://github.com/sufield/transform), [Stave](https://github.com/sufield/stave) and [remediation](https://github.com/sufield/remediation) as libraries. Swap any of them for the tools you already use. It has the same stages and layout as [`apps/ec2`](../ec2).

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
| How data is collected | [`utils/collect.go`](utils/collect.go), [`pipeline/s3_bucket.sql`](pipeline/s3_bucket.sql) |
| How Steampipe is loaded, and what it lacks | [`utils/steampipe.go`](utils/steampipe.go), [`utils/restart.go`](utils/restart.go), [`utils/collect_buckets.go`](utils/collect_buckets.go) |
| How an empty snapshot is refused, and transform's contracts are checked | [`utils/validate.go`](utils/validate.go) |
| How an undecided result is caught | [`utils/apply_check.go`](utils/apply_check.go) |
| How findings and fixes are saved and printed | [`utils/findings.go`](utils/findings.go), [`utils/fixes.go`](utils/fixes.go) |
| How the screen and the details are laid out | the views in [`pipeline/schema.sql`](pipeline/schema.sql) |
| How the two runs are compared | [`pipeline/compare.sql`](pipeline/compare.sql) |
| How the lab works (optional) | [`lab/`](lab) |

`make demo` leaves its rows, the JSON Stave was given and the results in `lab/out/before.db`, and `make verify` in `lab/out/after.db`. The `details` view has everything the screen leaves out: ARNs, control IDs, the full explanations, what to check first, undo, and what changed. It needs SQLite 3.44 or later:

```
sqlite3 lab/out/before.db "SELECT line FROM details"
sqlite3 lab/out/after.db "SELECT line FROM details"
```

| Exit code | `s3` (`make demo`) | `verify` (`make verify`) |
|---|---|---|
| 0 | found a problem; the lab is running | `FIXED` |
| 1 | found none; the lab is removed | `NOT FIXED` |
| 2 | an error, a refused AWS call or Ctrl-C; the lab is removed | the same, or no bucket at all, or no lab: `Run make demo first.` |
| 5 | found none, but could not check a bucket; the lab is removed | neither: the bucket is `UNDECIDED`, or `NOT FOUND` in the new snapshot |

These are the programs' codes. `make` prints them, as in `make: *** [verify] Error 1`, but itself exits 2 for any code but 0. Ctrl-C before the program starts gives 130. However often you press Ctrl-C during `make demo`, the lab is removed; if that fails, for example because Docker stopped, it says so.

`make check-lab` tests that a snapshot is complete or there is none: it refuses each AWS call, one at a time, and cuts the list of buckets off after its first page, which is all that Steampipe reads. Every run must stop. It first removes the lab of `make demo`.

## Settings

Every setting is in one of two files, read with `os.Getenv`. Go has no defaults: a missing one stops the program with exit 2 and its name.

- [`pipeline.env`](pipeline.env): the controls, region, retries, and Steampipe's extension with its release and checksums.
- [`lab/lab.env`](lab/lab.env): the emulator's endpoint, key and CA files and account, and where results go.

Whatever `S3_ENDPOINT` says, the programs refuse anything but the emulator. The lab's network also has no way out to the internet.

## Using this on a real bucket

This app runs only on the emulator, but the fix is the same on a real bucket. Use your own region and bucket name.

**Check this first.** If the bucket is a public website or download page, stop: the fix takes it offline. Then see whether another AWS account uses the bucket through its policy:

```
aws s3api get-bucket-policy --region REGION --bucket BUCKET --query Policy --output text
```

If one does, don't run the fix yet: it cuts that account off too, even if the policy names it.

**Fix:**

```
aws s3api put-public-access-block --region REGION --bucket BUCKET --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

**Undo:** the same command with the old values. `aws s3api get-public-access-block --region REGION --bucket BUCKET` shows them, so run that before the fix.

**What this app does not check:**

- **The account-wide setting:** if it is on, it may already block a bucket that is reported here. Steampipe can't read it from the emulator, so the fix says so in `details`.
- **Access of single objects:** see `Could not check` above.
- **Who can write or delete:** only reading and listing by anyone on the internet are checked.
- **Everything else:** Stave could not decide 132 other S3 controls on this data.

`FIXED`, or no findings, does not mean the account is safe.

## Where the lab comes from, and versions

[`lab/scenario/main.tf`](lab/scenario/main.tf) is the bucket "dev" of INE's [AWSGoat](https://github.com/ine-labs/AWSGoat), commit `0ca9678`, `modules/module-1/main.tf`, lines 3280 to 3335, unchanged, under the MIT licence in [`lab/scenario/LICENSE`](lab/scenario/LICENSE). Never apply it to a real AWS account. The changes are around it:

- Only this bucket is used. The website files that AWSGoat uploads to it are left out, so it is empty.
- [`provider.tf`](lab/scenario/provider.tf) pins AWSGoat's provider `~> 5.24.0` to 5.24.0 and points it at the emulator: S3 and STS endpoints, path style, and the emulator's account only.
- [`fine.tf`](lab/scenario/fine.tf) adds the bucket that is fine.

This folder is its own Go module, with published versions pinned in [`go.mod`](go.mod). Base images, Steampipe, Terraform and the AWS CLI are pinned too. The emulator is not: AWS serves only its latest release. `make demo` downloads it when it has changed, and prints its version. If AWS can't be reached, it goes on with the one you have and says so.

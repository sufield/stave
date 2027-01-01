# scripts/

Shell scripts for installing Stave and collecting snapshots.

| Script | Purpose |
|--------|---------|
| `bootstrap.sh` | One-command setup on a fresh Ubuntu machine: installs mise, clones Stave, installs the pinned Go toolchain. |
| `check-examples.sh` | Runs the example scripts that need only Stave. CI runs it through `make examples-check`. |
| `lint-patterns.sh` | Runs the ast-grep bug pattern rules on the changed Go files. Run it through `make lint-patterns`. `lint-patterns_test.sh` tests it. |
| `snapshot-s3-bucket.sh` | Writes an `obs.v0.1` snapshot of one S3 bucket, ready for `stave apply`. See [First S3 snapshot](../docs/getting-started/first-s3-snapshot.md). |
| `aws-snapshot.sh` | AWS snapshot collector. Gathers read-only AWS CLI JSON into `raw/` and prints the iam-lean `transform` and `stave apply` commands that finish the job. Requires AWS CLI v2 with SecurityAudit credentials and `jq`. |

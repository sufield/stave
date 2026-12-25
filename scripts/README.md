# scripts/

Shell scripts for installing Stave and collecting snapshots.

| Script | Purpose |
|--------|---------|
| `bootstrap.sh` | One-command setup on a fresh Ubuntu machine: installs mise, clones Stave, installs the pinned Go toolchain. |
| `quickstart.sh` | From "I use these AWS services" to findings. Runs `stave plan --services` then `stave apply` against an observations directory. |
| `aws-snapshot.sh` | AWS snapshot collector. Gathers read-only AWS CLI JSON into `raw/` and prints the iam-lean `transform` and `stave apply` commands that finish the job. Requires AWS CLI v2 with SecurityAudit credentials and `jq`. |
| `transform-conformance.sh` | Checks a transform against the capture and expected-output pairs in `testdata/transform-conformance/`. Usage: `bash scripts/transform-conformance.sh -- <transform command>`. Requires `jq`. |

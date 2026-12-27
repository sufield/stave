# scripts/

Shell scripts for installing Stave and collecting snapshots.

| Script | Purpose |
|--------|---------|
| `bootstrap.sh` | One-command setup on a fresh Ubuntu machine: installs mise, clones Stave, installs the pinned Go toolchain. |
| `check-examples.sh` | Runs the example scripts that need only Stave. CI runs it through `make examples-check`. |
| `aws-snapshot.sh` | AWS snapshot collector. Gathers read-only AWS CLI JSON into `raw/` and prints the iam-lean `transform` and `stave apply` commands that finish the job. Requires AWS CLI v2 with SecurityAudit credentials and `jq`. |

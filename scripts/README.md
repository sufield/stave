# scripts/

Shell scripts for installing Stave and collecting snapshots.

| Script | Purpose |
|--------|---------|
| `bootstrap.sh` | One-command setup on a fresh Ubuntu machine: installs mise, clones Stave, installs the pinned Go toolchain. |
| `quickstart.sh` | From "I use these AWS services" to findings. Runs `stave-collect discover` then `stave apply` against an observations directory. |
| `aws-snapshot.sh` | AWS snapshot collector. Gathers read-only AWS CLI JSON into `raw/`. Convert to obs.v0.1 using the Lean 4 extractors. Requires AWS CLI v2 with SecurityAudit credentials and `jq`. |

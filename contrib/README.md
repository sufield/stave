# contrib/

Community-contributed integration scripts for running Stave in external toolchains.

## atlantis/

**`stave-post-plan.sh`** -- Atlantis post-plan hook that gates `atlantis apply` on a Stave evaluation.

Stave does not convert Terraform plans. The hook runs **your** extractor (`STAVE_EXTRACTOR`), which must write `obs.v0.1` observations, then runs `stave apply` and fails closed: the plan passes only when Stave exits 0. Violations (exit 3), data gaps (exit 5), errors (exit 2/4), a missing prerequisite, or a failed extractor all fail the plan.

Configuration via environment variables:

| Variable | Default | Purpose |
|----------|---------|---------|
| `STAVE_EXTRACTOR` | _(required)_ | Command run as `$STAVE_EXTRACTOR <plan-file> <observations-dir>`; writes obs.v0.1 JSON into the directory |
| `STAVE_CONTROLS` | _(built-in catalog)_ | Path to custom controls directory |
| `STAVE_PROFILE` | _(all controls)_ | Run only the controls of this pack, e.g. `hipaa` (see `stave plan --packs`) |
| `STAVE_MAX_UNSAFE` | _(Stave default)_ | Max unsafe duration threshold |

Prerequisites: `stave` on the Atlantis server PATH, plus your extractor.

## hooks/

**`pre-commit`** -- Git pre-commit hook that blocks commits introducing unsafe configurations.

Runs `stave apply` on `observations/` when observation or control files are staged, and other YAML files in a Stave project. The commit goes through only when Stave exits 0: violations (exit 3), undecided results (exit 5), errors, and a missing `stave` all block it, and the hook says why.

It runs the built-in controls. It doesn't run your own controls in `controls/`.

Install:

```bash
cp contrib/hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

Configuration via environment variables:

| Variable | Default | Purpose |
|----------|---------|---------|
| `STAVE_PRECOMMIT_PROFILE` | _(all controls)_ | Run only the controls of this pack, e.g. `hipaa` |
| `STAVE_PRECOMMIT_SKIP` | `0` | Set to `1` to skip the hook |

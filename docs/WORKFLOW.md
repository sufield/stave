# Stave Workflow: From Zero to Verified

You know which AWS services you use. Stave tells you what to collect and what its standardized input must contain. You collect and convert it with your own tools; Stave evaluates it.

**Stave does not need AWS credentials and never calls AWS**. It reads `obs.v0.1` observation files you produce.

Two distinct artifacts:

| Term | What it is | Who produces it |
|------|-----------|-----------------|
| **Snapshot** | raw provider API output (`aws iam list-roles` JSON) | your collector (AWS CLI, Steampipe, …) |
| **Observation** (`obs.v0.1`) | Stave's standardized input, carrying the derived signals controls read | an **extractor** that converts snapshots → observations |

```
discover ─▶ plan    ─▶ collect   ─▶ convert   ─▶ apply        ─▶ fix  ─▶ check   ─▶ repeat
 (what to    (what     (raw       (snapshots     (-o reads               (resolved/
  collect +   gets      snapshots)  → obs.v0.1)   observations)           remaining/
  signals)    checked)              ▲ NOT Stave                           new)
```

## Step 1 — Discover: what to collect, and what the observations must contain

```bash
stave-collect discover --services iam,s3,ec2,lambda,cloudtrail
```

Resolves the packs covering those services and merges their requirements: the read-only **API calls** to collect (your snapshots), the **observation signals** the converted `obs.v0.1` must carry (e.g. `identity.permission_drift.unused_service_ratio`), and the **minimum collector IAM permissions**. Hand it to compliance. Every call is read-only. `--format json` for tooling.

## Step 2 — Plan: what will Stave check?

```bash
stave plan --services iam,s3,ec2,lambda,cloudtrail
```

One row per control that would evaluate, asset type it applies to, and observation field it reads (with service and severity): the fields your transform must emit for those controls to decide.

> `stave plan` previews **what will be checked** (before you collect). `stave lint`
> checks whether already-converted **observations are ready** (after you convert). Different jobs.

## Step 3 — Collect : snapshots

Run the manifest's API calls with whatever produces JSON. AWS CLI, Steampipe, your internal tool into a raw snapshot directory:

```bash
mkdir -p snapshots
aws iam list-roles  --output json > snapshots/iam_roles.json
aws s3api list-buckets --output json > snapshots/s3_buckets.json
# … the rest of the calls from `stave-collect discover` …
```

## Step 4 — Convert : snapshots → observations

Snapshots are raw API shapes; Stave reads the standardized `obs.v0.1` form.

Convert raw AWS CLI JSON to `obs.v0.1` using the **Lean 4 extractors**
(`github.com/sufield/iam-lean, Stave/Extract/`), then evaluate with `stave apply`:

```bash
# doctest:skip — illustrative; observations/ does not exist in the repo
stave apply --observations observations/
```

## Step 5 — Apply: evaluate per service group, get findings fast

```bash
stave apply -o examples/public-bucket/observations
```

`-o` / `--observations` reads the `obs.v0.1` observations. `--services` scopes evaluation to
those services' controls (a different `policy_fingerprint` proves the scope is real). Exit code
**3** means violations were found. A successful evaluation, not an error.

## Step 6 — Fix

Remediate the criticals first (each finding carries a `remediation` hint and a declarative `fix_plan`). Re-collect the affected service group and re-convert → new observations.

## Step 7 — Check: did the fixes work?

```bash
stave diff testdata/e2e/e2e-01-violation/observations testdata/e2e/e2e-01-violation/observations --controls internal/controls
```

Reports **RESOLVED / STILL-FAILING / NEW**. Each `--after` can become the next `--before`.

## Step 8 — Repeat

Fix more, re-collect, re-convert, `diff` again. Each observation set is a timestamped artifact; the diff between two is the proof of remediation.

---

## The whole loop, copy-paste

```bash
stave-collect discover --services iam,s3,ec2,lambda,cloudtrail
stave plan     --services iam,s3,ec2,lambda,cloudtrail
# 3. collect raw snapshots with your tools (commands printed by discover)
# 4. convert snapshots -> obs.v0.1 observations with your extractor (NOT Stave)
stave apply -o examples/public-bucket/observations
# 6. fix, re-collect, re-convert -> ./observations-fixed
stave diff testdata/e2e/e2e-01-violation/observations testdata/e2e/e2e-01-violation/observations --controls internal/controls
```

`scripts/quickstart.sh` runs steps 1–2 (and 5 if you pass a converted observations directory).

## Mapping Intent to Command

| Your question | Command |
|---------------|---------|
| "Which snapshots do I need?" | `stave-collect discover --services …` lists the exact read-only API calls |
| "Which controls should I run?" | `stave plan` shows them by service and severity |
| "I fixed things — now what?" | `stave diff <before> <after>` |

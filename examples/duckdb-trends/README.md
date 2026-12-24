# Posture trends with DuckDB

Stave computes no scores, trends or forecasts. It writes one deterministic
assessment per run; a query engine turns a folder of them into trends.
This example does that with [DuckDB](https://duckdb.org) and plain SQL.

## Run it

```sh
# one assessment per run, e.g. nightly in CI
stave apply --observations ./obs --format json > runs/$(date -u +%F).json

./run.sh runs/          # or ./run.sh for the bundled sample
```

Requires the `duckdb` CLI. `run.sh` defines an `assessments` view over
`DIR/*.json` and runs `trends.sql`, which prints:

| Query | Answers |
|-------|---------|
| Daily posture | Violations per run, split by severity |
| Churn | Findings opened and closed since the previous run |
| Forecast | Violations expected 30 days after the last run (linear fit) |
| Persistent findings | Findings open in every run |

Each query is standalone SQL over the `stave apply` JSON fields
(`run.eval_time`, `status`, `findings[]`), so add your own:
time-to-fix per control, per-team rollups from your own ownership table,
or `COPY ... TO 'trends.parquet'` for a dashboard tool.

## Sample data

`assessments/` holds eight synthetic daily runs, trimmed to the fields
the queries read. Each day adds one finding to the day before.

A Go program can run the same SQL over the saved files through a DuckDB
driver. Stave itself has no DuckDB dependency.

# external-forecast

Reproduces the linear-extrapolation posture forecast behind
`stave-grc trend forecast` in Python, and checks it against Stave's
own result. The math is plain least-squares regression, so any
numerics environment can compute it from Stave's output.

The example closes a may8.md cleanup item: *"app/forecast/
needs an external example program before its core code can
be deprecated."* This is the first link in the deprecation
chain — once the math has an external reference and cmd/trend
has a path to call it (or its own minimal port), the core
package can shrink to zero.

## What it does

```
input.json (score + MTTR history)
  |
  +---> forecast.py        (stdlib least-squares fit)       --> external.json
  |
  +---> verify_against_core.go  (calls forecast.Compute)    --> core.json
                                                                |
                                                  semantic-equal compare
                                                  → matches after numeric normalization
```

`forecast.py` is a 100-line stdlib-only script that:

1. Reads a JSON file of score + MTTR history
2. Runs the same sum-x / sum-y / sum-xy / sum-x² least-squares
   formulation as Stave's forecast (no numpy
   dependency keeps the example runnable with just `python3`)
3. Projects forward by `horizon_days`
4. Applies the same clamps as core (score ∈ [0,100], MTTR
   ≥ 0)
5. Classifies each SLA series as ON_TRACK / AT_RISK /
   BREACHING using the same thresholds (`> deadline` →
   BREACHING; `> deadline * 0.8` → AT_RISK)
6. Emits JSON in the same shape as `stave.PostureForecast`

`verify_against_core.go` loads the same `input.json` and calls
`stave.ComputePostureForecast` from the public Go library
(`pkg/stave`). The two outputs should agree to within a small
floating-point tolerance.

## Run

```bash
cd stave/examples/external-forecast
./run.sh
```

Output:

```
external matches core — semantic equality on normalized JSON
```

## Prerequisites

- Python 3.9+ (stdlib only — no `pip install` step)
- Go (any version that builds the rest of the repo)

## Semantic-vs-textual comparison

The two outputs disagree byte-for-byte: Python's `json.dumps`
emits whole-number floats as `24.0` while Go's `encoding/json`
emits them as `24`. The diff is purely serialization
formatting — the math is identical. `run.sh` normalizes
whole-number floats to ints before comparing so the
semantic equality survives the formatting quirk.

Floats are then compared with a 1e-9 relative tolerance, not
bit-for-bit: the Go compiler may fuse multiply-adds (FMA) on
arm64, so the last bits of a result (e.g. `83.6` vs
`83.59999999999992`) can differ from Python's unfused math.

## Why this matters

You can run the forecast wherever your posture scores already
live (a notebook, a dashboard job) without running Stave there,
and get the numbers `stave-grc trend forecast` would give.

## Fixture description

`input.json` is a deterministic 14-day score history rising
0.2 per day from 75 to 77.6, plus two SLA-MTTR series:

- **critical** — 7 days declining 30 → 24h. Projected MTTR
  goes negative under linear extrapolation; clamped to 0.
  Final deadline 24h → ON_TRACK.
- **high** — 7 days rising 120 → 150h. Projected MTTR is
  300h. Deadline 168h → BREACHING.

Two different status outcomes in one fixture so the
classification branches both exercise.

## Out of scope

- Non-linear forecast models (ARIMA, exponential smoothing).
  The core today only does linear; the external example
  matches.
- The actual deprecation commit. This example unblocks it
  without performing it.

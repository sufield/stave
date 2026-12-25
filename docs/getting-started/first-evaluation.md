# First Evaluation

Run Stave against demo fixtures — no AWS account needed.

## Quick demo

```bash
# Build from source (or: go install github.com/sufield/stave/cmd/stave@latest)
cd stave && make build

# Evaluate a bucket that stays publicly readable for 24 hours (exit 3: findings)
./stave apply --observations examples/public-bucket/observations --max-unsafe 1h
```

## Step-by-step

```bash
# 1. Evaluate a bucket whose policy grants public read (exit 3: findings)
./stave apply \
  --observations examples/s3-public-read-policy/fixtures/before/observations/ \
  --eval-time 2026-01-08T00:00:00Z

# 2. List the built-in S3 controls and the fields each reads
./stave plan --services s3

# 3. Try a compound chain scenario: SSRF to the instance metadata service
./stave apply \
  --observations examples/imds-ssrf-chain/fixtures/writeup-config/observations/ \
  --eval-time 2026-05-10T12:00:00Z
```

`--eval-time` must be at or after the newest snapshot in the folder; the
snapshot file names give their capture times.

## What's next

- [Import your own snapshots](import-snapshots.md) — bring real data
- [CI integration](ci-integration.md) — gate merges on findings
- Browse the [examples](../../examples/README.md) for scenarios close to your environment

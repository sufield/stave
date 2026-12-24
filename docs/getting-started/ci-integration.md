# CI Integration

Gate merges on security findings. Stave outputs SARIF, JSON, and
text which is compatible with GitHub Code Scanning, GitLab SAST, and
any CI system.

## GitHub Actions with SARIF

Upload findings to GitHub Code Scanning:

```yaml
- name: Evaluate
  run: stave apply --observations ./snapshots/ --format sarif > results.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

See [integrations/github-actions-sarif/](../../internal/integrations/github-actions-sarif/)
for a complete workflow.

## CI gate (fail on findings)

```bash
# doctest:skip — requires evaluation JSON from stave apply
# Exit 3 if violations found, exit 0 if clean
stave ci gate --policy fail_on_any_violation --in output/evaluation.json

# Fail only on new violations (baseline comparison). Comparisons need every
# finding listed, so produce the evaluation with --include-atomic; a
# compound-only file is refused with exit 2.
stave apply --observations ./snapshots/ --include-atomic --format json > output/evaluation.json
stave ci baseline save --in output/evaluation.json
stave ci gate --policy fail_on_new_violation --in output/evaluation.json --baseline output/baseline.json
```

`fail_on_any_violation` fails on single-control and compound (chain)
findings. Baselines record compound
findings by `finding_id`, so a new attack chain is a new finding.

## Gate one team's resources

Stave has no team routing. To gate the assets one team owns, filter the
evaluation by asset ID prefix:

```bash
# doctest:skip — requires snapshots
stave apply -o ./snapshots --include-atomic --format json > out.json   # exits 3 on any violation; let CI continue
jq -e --arg p "payments-" '
  [.findings[], .chain_findings[]?, .indeterminate[]?]
  | map(select((.asset_id // "") | startswith($p))) | length == 0' out.json
```

`jq` exits 0 only when no finding, compound finding or missing-data result
has an asset ID starting with the prefix. Limit: a compound finding names
one representative `asset_id` (the lowest of its `contributing_assets`), so a
chain that spans teams matches only that asset's prefix, and one without an
`asset_id` matches none. Keep the full `stave ci gate` running somewhere.

## Pre-commit hook

```bash
# See integrations/pre-commit/ for setup
stave lint --controls testdata/e2e/e2e-01-violation/controls --observations testdata/e2e/e2e-01-violation/observations
```

See [integrations/pre-commit/](../../internal/integrations/pre-commit/) for configuration.

## More integrations

- [Atlantis](../../internal/integrations/atlantis/) — Terraform PR automation
- [Slack webhook](../../internal/integrations/slack-webhook/) — post findings to a channel
- [All integrations](../../internal/integrations/README.md)

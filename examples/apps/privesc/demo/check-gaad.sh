#!/bin/bash
# Iteration 1 capture check: pipe get-account-authorization-details from the
# workshop image straight into the Go test that compares it with a fresh
# Steampipe capture. Writes no files. Clears the emulator, deploys every
# IAM-only lab for a full account to compare, and clears it again after.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
"$here/clear-emulator.sh"
trap '"$here/clear-emulator.sh"' EXIT
"$here/iam-vulnerable/setup.sh" >/dev/null
docker run --rm \
  --network container:stave-emulator \
  -v "${HOME}/.aws/emulator:/emulator-state:ro" \
  -e AWS_ENDPOINT_URL=https://127.0.0.1:9297 \
  -e AWS_CA_BUNDLE=/emulator-state/9297/ca.pem \
  -e AWS_SHARED_CREDENTIALS_FILE=/emulator-state/9297/emulator_credentials \
  -e AWS_DEFAULT_REGION=us-east-1 \
  stave-workshop aws iam get-account-authorization-details --output json \
| PRIVESC_GAAD=- "$here/dev.sh" sh -c 'go test -c -o /tmp/steampipe.test ./demo/steampipe && /tmp/steampipe.test -test.v -test.run TestCaptureMatchesGAAD'
# go test does not pass stdin to the test, so the compiled test binary runs directly.

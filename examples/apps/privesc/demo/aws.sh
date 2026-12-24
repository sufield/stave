#!/bin/bash
# The AWS CLI against the emulator, for fixing a lab by hand:
#   demo/aws.sh iam detach-user-policy --user-name ... --policy-arn ...
# Runs in the workshop image; the endpoint, keys and CA come from the
# emulator's state folder, so it cannot reach real AWS.
set -euo pipefail
exec docker run --rm -i \
  --network container:stave-emulator \
  -v "${HOME}/.aws/emulator:/emulator-state:ro" \
  -e AWS_ENDPOINT_URL=https://127.0.0.1:9297 \
  -e AWS_CA_BUNDLE=/emulator-state/9297/ca.pem \
  -e AWS_SHARED_CREDENTIALS_FILE=/emulator-state/9297/emulator_credentials \
  -e AWS_DEFAULT_REGION=us-east-1 -e AWS_PAGER= \
  stave-workshop aws "$@"

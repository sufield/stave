#!/bin/bash
# Run privesc-demo run N times (default 50) in the dev container against the
# emulator; count clean runs that report privesc4. Each run uses a fresh .db.
# privesc4 is set up alone on a cleared emulator, which is cleared again after.
set -euo pipefail
n="${1:-50}"
here="$(cd "$(dirname "$0")" && pwd)"
"$here/clear-emulator.sh"
trap '"$here/clear-emulator.sh"' EXIT
"$here/iam-vulnerable/setup.sh" privesc4-CreateAccessKey.tf >/dev/null
"$(cd "$(dirname "$0")" && pwd)/dev.sh" sh -c '
  go build -o /tmp/pd ./demo/cmd/privesc-demo
  export AWS_ENDPOINT_URL=https://127.0.0.1:9297
  ok=0
  for i in $(seq '"$n"'); do
    rm -f /tmp/s.db
    if /tmp/pd run /tmp/s.db 2>/dev/null | grep -q "user/privesc4-CreateAccessKey-user CTL.IAM.ESCALATE.CREATEACCESSKEY.001"; then ok=$((ok+1)); else echo "run $i failed"; fi
  done
  echo "$ok of '"$n"' runs clean"
  [ "$ok" = '"$n"' ]'

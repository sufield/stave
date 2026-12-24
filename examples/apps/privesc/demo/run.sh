#!/bin/bash
# privesc-demo against the emulator, from the host, for the lab walkthrough:
#   demo/run.sh                 run: capture, transform, evaluate -> snapshot.db
#   demo/run.sh evaluate        re-evaluate the saved snapshot.db, no AWS
# snapshot.db lands in the app folder (git-ignored), replaced on each run.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exec "$here/dev.sh" sh -c "AWS_ENDPOINT_URL=https://127.0.0.1:9297 go run ./demo/cmd/privesc-demo ${1:-run} snapshot.db"

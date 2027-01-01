#!/usr/bin/env bash
# Runs the example of collect-snapshots.md, from the root of the repository:
#   bash docs/how-to/collect-snapshots/run.sh
# It fails if one of the three results isn't the one that the page gives.
set -euo pipefail
cd "$(dirname "$0")/../../.."
stave="${STAVE:-./stave}"
example=docs/how-to/collect-snapshots
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Only the control that reads the field, so that the output is short.
mkdir "$tmp/controls"
cp internal/controls/iam/policy/CTL.IAM.CROSS.ENV.PATH.001.yaml "$tmp/controls/"

run() { # case, expected exit code
  local rc=0
  mkdir "$tmp/$1"
  python3 "$example/add_environment.py" "$example/accounts.csv" "$example/$1" 2026-01-01T00:00:00Z > "$tmp/$1/snapshot.json"
  echo "=== $1"
  "$stave" apply --controls "$tmp/controls" --observations "$tmp/$1" --eval-time 2026-01-01T00:00:00Z || rc=$?
  echo "exit $rc"
  echo
  [ "$rc" = "$2" ] || { echo "$1: want exit $2" >&2; exit 1; }
}
run trusted-by-dev 3
run trusted-by-prod 0
run unlisted-account 5

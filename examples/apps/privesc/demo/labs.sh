#!/bin/bash
# Run each Bishop Fox lab in isolation on a clean emulator:
#   clear emulator memory -> setup (only this lab's Terraform) ->
#   capture + evaluate -> teardown (clear emulator memory again)
#
#   labs.sh [lab ...]                default: all 30 in testdata/expected.json
#   labs.sh --traps [lab ...]        trap labs in testdata/traps.json: capture
#                                    only, judged by the Go tests
#
# Default mode runs privesc-demo and saves each lab's snapshot as
# testdata/labs/<lab>.db (the offline test fixtures). Prints PASS|MISS <lab>
# per lab and a count. The old CLI capture's result per lab is kept in
# testdata/baseline.txt; iam-lean is compared by TestDifferential.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
expected="$here/testdata/expected.json"
traps=0
[ "${1:-}" = --traps ] && { traps=1; expected="$here/testdata/traps.json"; shift; }
labs=("$@")
[ ${#labs[@]} -gt 0 ] || labs=($(jq -r '.[].lab' "$expected"))

clear_emulator() { "$here/clear-emulator.sh"; }

# One build for every lab; the binary lives in a Docker volume, not the repo.
"$here/dev.sh" go build -o /root/.cache/go-build/privesc-demo ./demo/cmd/privesc-demo
mkdir -p "$here/testdata/labs"

pass=0
for lab in "${labs[@]}"; do
  row=$(jq -c --arg l "$lab" '.[] | select(.lab == $l)' "$expected")
  [ -n "$row" ] || { echo "FAIL: unknown lab $lab" >&2; exit 2; }
  tf=$(jq -r .tf <<<"$row"); principal=$(jq -r .principal <<<"$row"); control=$(jq -r .control <<<"$row")

  clear_emulator
  "$here/iam-vulnerable/setup.sh" "$tf" >/dev/null
  # optional post-setup step, e.g. a second policy version (privesc2)
  if [ "$(jq -r '.post // empty | length' <<<"$row")" != "" ]; then
    post=(); while IFS= read -r a; do post+=("$a"); done < <(jq -r '.post[]' <<<"$row")
    "$here/iam-vulnerable/${post[0]}" "${post[@]:1}" >/dev/null
  fi
  if [ $traps = 1 ]; then
    if "$here/dev.sh" sh -c "AWS_ENDPOINT_URL=https://127.0.0.1:9297 /root/.cache/go-build/privesc-demo capture demo/testdata/labs/$lab.db" >/dev/null 2>&1; then result=CAPTURED; else result=FAILED; fi
    clear_emulator
    echo "$result $lab"
    continue
  else
    out=$("$here/dev.sh" sh -c "AWS_ENDPOINT_URL=https://127.0.0.1:9297 /root/.cache/go-build/privesc-demo run demo/testdata/labs/$lab.db" 2>/dev/null || true)
    if grep -q "/$principal $control\$" <<<"$out"; then result=PASS; else result=MISS; fi
  fi
  clear_emulator   # teardown: nothing from this lab reaches the next
  [ "$result" = PASS ] && pass=$((pass+1))
  echo "${result:-MISS} $lab $principal $control"
done
[ $traps = 1 ] || echo "$pass of ${#labs[@]} labs pass"

#!/usr/bin/env bash
# Runs every example script that needs only Stave, and fails if one fails or
# prints an error it didn't act on. Scripts that need another tool are listed.
# Build stave first (make build). Usage: scripts/check-examples.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
export STAVE_DISABLE_ASSESSMENT_CACHE=1 NO_COLOR=1

log=$(mktemp)
trap 'rm -f "$log"' EXIT
ran=0 failed=0 skipped=""
for script in examples/*/run*.sh; do
    if grep -q 'stave-reason not found' "$script"; then
        skipped+="  $script: stave-reason"$'\n'
        continue
    fi
    tool=$(grep -v -- '--version' "$script" | grep -oE '(^ *|\| *|\()(souffle|z3|duckdb) ' | head -1 | tr -d ' |(')
    if [ -n "$tool" ]; then
        skipped+="  $script: $tool"$'\n'
        continue
    fi
    ran=$((ran + 1))
    bash "$script" >"$log" 2>&1 </dev/null
    code=$?
    if [ "$code" -ne 0 ] || grep -qE '^\[ERR\]|unknown flag|command not found|Traceback' "$log"; then
        failed=$((failed + 1))
        echo "FAIL $script (exit $code)"
        tail -20 "$log" | sed 's/^/    /'
    else
        echo "ok   $script"
    fi
done

printf '\nNot run, they need another tool:\n%s\n' "$skipped"
echo "$ran ran, $failed failed"
[ "$ran" -gt 0 ] && [ "$failed" -eq 0 ]

#!/usr/bin/env bash
# The action's Evaluate step: runs stave apply, writes the PR comment and
# sets the outputs. cmd/stave/stave_verify_action_test.go tests it.
set -euo pipefail
tmp="${RUNNER_TEMP:-/tmp}/stave-verify" # the action's last step removes it
mkdir -p "$tmp"

# --include-atomic: without it, the JSON leaves out the findings when an
# attack chain fires, and the count would be 0.
args=( apply -o "$INPUT_SNAPSHOT_PATH" --include-atomic )
[ -n "$INPUT_PACK" ]     && args+=( --pack "$INPUT_PACK" )
[ -n "$INPUT_CONTROLS" ] && args+=( --controls "$INPUT_CONTROLS" )
[ -n "$INPUT_NOW" ]      && args+=( --eval-time "$INPUT_NOW" )

rc=0
"$STAVE" "${args[@]}" --format json > "$tmp/stave.json" 2> "$tmp/stave.err" || rc=$?
case "$rc" in
  0) status=pass ;;
  3) status=fail ;;
  5) status=undecided ;; # no findings, but data is missing
  *) echo "stave apply failed (exit $rc):"; cat "$tmp/stave.err"; exit "$rc" ;;
esac
if [ "$INPUT_SARIF" = "true" ]; then
  src=0
  "$STAVE" "${args[@]}" --format sarif > "$tmp/stave.sarif" 2> "$tmp/stave.err" || src=$?
  # A missing or broken report would look like no findings in the Security tab.
  case "$src" in 0|3|5) ;; *) : > "$tmp/stave.sarif" ;; esac
  if [ ! -s "$tmp/stave.sarif" ]; then
    echo "::error::stave apply --format sarif failed (exit $src), so the Security tab gets no report. Fix the error below, or set sarif: false."
    cat "$tmp/stave.err"
    exit 1
  fi
fi

counts=$(python3 "$ACTION_PATH/stave_pr_report.py" --findings "$tmp/stave.json" --out "$tmp/stave-comment.md")
read -r findings undecided <<< "$counts"
{
  echo "status=$status"
  echo "finding-count=$findings"
  echo "undecided-count=$undecided"
  if [ -s "$tmp/stave.sarif" ]; then echo "sarif-file=$tmp/stave.sarif"; fi
} >> "$GITHUB_OUTPUT"
echo "Stave: $status, $findings finding(s), $undecided undecided control(s)."

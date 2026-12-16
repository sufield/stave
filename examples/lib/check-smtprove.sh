#!/usr/bin/env bash
# Runs every example's smtprove program, pipes its SMT-LIB output
# into z3, and compares the solver's output with the example's
# expected/z3-*-output.txt file. The programs start no solver:
# this script does the piping.
#
# Usage (from the stave/ directory):
#   examples/lib/check-smtprove.sh            # compare
#   examples/lib/check-smtprove.sh -update    # rewrite the expected files
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
command -v z3 >/dev/null 2>&1 || { echo "z3 not found on PATH" >&2; exit 2; }

update=0
[[ "${1:-}" == "-update" ]] && update=1

# example  phase-argument  expected-file
runs=(
  "apigw-private-api-scoped-deny - z3-output.txt"
  "cloudtrail-stop-logging - z3-data-events-output.txt"
  "cognito-self-register-to-aws-creds - z3-output.txt"
  "iam-21-privesc-5-patterns - z3-output.txt"
  "iam-attach-user-policy-self before z3-before-output.txt"
  "iam-attach-user-policy-self after z3-after-output.txt"
  "iam-autoscaling-privesc-bypass - z3-output.txt"
  "iam-overpermission-wildcard before z3-before-output.txt"
  "iam-overpermission-wildcard after z3-after-output.txt"
  "iam-overpermission-wildcard bybit-pattern-before z3-bybit-pattern-before-output.txt"
  "iam-overpermission-wildcard bybit-pattern-after z3-bybit-pattern-after-output.txt"
  "s3-broad-write-scope before z3-before-output.txt"
  "s3-broad-write-scope after z3-after-output.txt"
  "s3-cross-account-replication-overperm - z3-output.txt"
  "s3-public-list-policy before z3-before-output.txt"
  "s3-public-list-policy after z3-after-output.txt"
  "s3-public-read-policy before z3-before-output.txt"
  "s3-public-read-policy after z3-after-output.txt"
  "s3-tenant-prefix-isolation before z3-before-output.txt"
  "s3-tenant-prefix-isolation after z3-after-output.txt"
  "sns-secrets-compound-chain - z3-output.txt"
)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail=0
for r in "${runs[@]}"; do
  read -r ex phase file <<<"$r"
  args=()
  [[ "$phase" != "-" ]] && args=("$phase")
  smt="$work/$ex-$phase.smt2"
  if ! go run "./examples/$ex/smtprove" ${args[@]+"${args[@]}"} > "$smt"; then
    echo "FAIL $ex $phase: smtprove failed" >&2
    fail=1
    continue
  fi
  got="$work/$ex-$phase.out"
  z3 -in < "$smt" > "$got" 2>&1
  want="examples/$ex/expected/$file"
  if (( update )); then
    cp "$got" "$want"
    echo "wrote $want"
  elif diff -u "$want" "$got" > "$work/diff"; then
    echo "ok   $ex $phase"
  else
    echo "FAIL $ex $phase: solver output differs from $want" >&2
    cat "$work/diff" >&2
    fail=1
  fi
done
exit "$fail"

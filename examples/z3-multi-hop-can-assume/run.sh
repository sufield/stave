#!/usr/bin/env bash
# Multi-hop can_assume — transitive reachability through up to 3
# sts:AssumeRole hops. The sixth distinct SMT query shape:
# bounded transitive closure over a binary edge predicate.
#
# Vulnerable fixture: 3-hop chain developer → onboarding-role
# → operator-role → admin-role exists, all reciprocal trust
# admits in place. Witness names every intermediate. SAT.
#
# Remediated fixture: operator-role's trust no longer admits
# onboarding-role. Closed-world axiom on can_assume strips the
# middle edge. No assignment of (hop1, hop2) satisfies the
# disjunction. UNSAT.
#
# Cross-checked with cvc5 when available. Fixture is small —
# fewer than 20 assume-edge facts — so cvc5's finite-model-find
# decides under tlimit.

set -uo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
example_root=$(cd "$script_dir/.." && pwd)
stave_root=$(cd "$example_root/.." && pwd)
stave_bin=${STAVE_BIN:-$stave_root/stave}
reason_bin=${STAVE_REASON_BIN:-stave-reason}
if ! command -v "$reason_bin" >/dev/null 2>&1; then
    echo "stave-reason not found: put it on PATH or set STAVE_REASON_BIN (it exports Stave's facts)" >&2
    exit 1
fi
fixture_root="$example_root/iam-multi-hop-trust"
query="$script_dir/query.smt2"
control_dir="$fixture_root/controls"
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

if [[ ! -x "$stave_bin" ]]; then
    echo "stave binary not found at $stave_bin"
    echo "build with: cd $stave_root && make build"
    exit 1
fi
if ! command -v z3 >/dev/null 2>&1; then
    echo "z3 not found on PATH (apt install z3 / brew install z3)"
    exit 1
fi
have_cvc5=0
if command -v cvc5 >/dev/null 2>&1; then
    have_cvc5=1
fi

solve_with_z3() {
    cat "$1" "$query" | z3 -in 2>&1 | head -n 1 | tr -d '[:space:]'
}

solve_with_cvc5() {
    local out
    out=$(cat "$1" "$query" | cvc5 --lang smt2 --finite-model-find --produce-models --tlimit 30000 2>&1)
    if echo "$out" | grep -q "interrupted by timeout"; then
        echo "(timeout)"
        return
    fi
    echo "$out" | head -n 1 | tr -d '[:space:]'
}

run_one() {
    local label=$1
    local obs_dir=$2
    local expected=$3

    local facts="$work_dir/$label.smt2"
    "$reason_bin" export sir \
        --controls "$control_dir" \
        --observations "$obs_dir" \
        --eval-time 2026-01-09T00:00:00Z \
        --format smt2 > "$facts" || { echo "error: stave-reason export sir failed; see the error above" >&2; exit 1; }

    local z3_verdict cvc5_verdict
    z3_verdict=$(solve_with_z3 "$facts")

    if (( have_cvc5 )); then
        cvc5_verdict=$(solve_with_cvc5 "$facts")
        printf '%-12s  expected=%-5s  z3=%-5s  cvc5=%-9s' "$label" "$expected" "$z3_verdict" "$cvc5_verdict"
    else
        cvc5_verdict="(skipped)"
        printf '%-12s  expected=%-5s  z3=%-5s  cvc5=%-9s' "$label" "$expected" "$z3_verdict" "$cvc5_verdict"
    fi

    local status="OK"
    local fail=0
    if [[ "$z3_verdict" != "$expected" ]]; then
        status="FAIL (z3 disagrees with expected)"
        fail=1
    elif (( have_cvc5 )); then
        case "$cvc5_verdict" in
            "(timeout)"|"unknown")
                status="OK (cvc5 inconclusive, z3 decides)"
                ;;
            "$z3_verdict")
                ;;
            *)
                status="FAIL (cvc5 disagrees with z3)"
                fail=1
                ;;
        esac
    fi
    printf '  %s\n' "$status"
    return $fail
}

failures=0
run_one "vulnerable" "$fixture_root/fixtures/vulnerable/observations" "sat"   || failures=$((failures+1))
run_one "remediated" "$fixture_root/fixtures/remediated/observations" "unsat" || failures=$((failures+1))

if (( have_cvc5 == 0 )); then
    echo
    echo "note: cvc5 not on PATH — cross-check skipped."
fi

if (( failures > 0 )); then
    echo
    echo "$failures verdict(s) did not match expectation"
    exit 1
fi

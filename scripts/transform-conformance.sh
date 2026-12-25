#!/usr/bin/env bash
#
# Check a transform against the published conformance pairs in
# testdata/transform-conformance/<case>/: raw/ holds aws-snapshot.sh output,
# expected/ the obs.v0.1 snapshots the provided transform (iam-lean) writes.
#
# Usage:
#   bash scripts/transform-conformance.sh -- <transform command...>
#
# For each case the transform is run as
#   <transform command...> <case>/raw <out-dir> --account-id 000000000000 --now 2026-01-01T12:00:00Z
# and must write the same files as expected/. Files are compared as JSON
# with keys sorted and assets sorted by type then id, so key and asset order
# don't matter; every value does.
#
# Exit codes: 0 every case passes; 1 a case fails; 2 usage error.
set -uo pipefail

[ "${1:-}" = "--" ] && shift
if [ "$#" -eq 0 ]; then
	echo "usage: $0 -- <transform command...>" >&2
	exit 2
fi
command -v jq >/dev/null 2>&1 || { echo "ERROR: jq not found on PATH" >&2; exit 2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CASES="$ROOT/testdata/transform-conformance"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

norm() { jq -S '.assets |= sort_by(.type, .id)' "$1"; }

failed=0
for case_dir in "$CASES"/*/; do
	name=$(basename "$case_dir")
	if ! "$@" "$case_dir/raw" "$OUT/$name" --account-id 000000000000 --now 2026-01-01T12:00:00Z >"$OUT/$name.log" 2>&1; then
		echo "FAIL $name: transform exited non-zero"
		sed 's/^/  /' "$OUT/$name.log"
		failed=1
		continue
	fi
	case_ok=1
	for want in "$case_dir"/expected/*.json; do
		got="$OUT/$name/$(basename "$want")"
		if [ ! -f "$got" ]; then
			echo "FAIL $name: missing $(basename "$want")"
			case_ok=0
		elif ! diff -u <(norm "$want") <(norm "$got") >"$OUT/$name.diff"; then
			echo "FAIL $name: $(basename "$want") differs"
			sed 's/^/  /' "$OUT/$name.diff" | head -40
			case_ok=0
		fi
	done
	[ "$case_ok" = 1 ] && echo "ok   $name" || failed=1
done
exit "$failed"

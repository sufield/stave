#!/usr/bin/env bash
# Runs the bug pattern rules (sgconfig.yml) on the Go files changed since BASE,
# uncommitted changes included. Run it from the folder that has sgconfig.yml:
#   make lint-patterns                     # since the previous commit
#   make lint-patterns BASE=origin/main    # everything since origin/main
set -euo pipefail
die() { echo "lint-patterns: $*" >&2; exit 1; }

command -v ast-grep >/dev/null || die "ast-grep isn't installed. Fix: npm i -g @ast-grep/cli"
base=${BASE:-HEAD~1}
from=$(git merge-base "$base" HEAD 2>/dev/null) ||
  die "no common commit of $base and HEAD. Fix: pass an existing commit or branch as BASE, or fetch more history. Why: only the files changed since then are checked."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# --relative: paths from this folder, also when it isn't the root of the repo.
git diff --relative --name-only --diff-filter=d -z "$from" -- '*.go' \
  ':(exclude)*_test.go' ':(exclude)*/tools/*' ':(exclude)*/iam/arn.go' ':(exclude)vendor/*' >"$tmp/files"
files=()
while IFS= read -r -d '' f; do
  [ -r "$f" ] || die "can't read $f. Fix: restore the file or its permissions. Why: ast-grep would leave it out without an error."
  files+=("$f")
done <"$tmp/files"
[ ${#files[@]} -gt 0 ] || { echo "lint-patterns: no changed Go files to check since $base"; exit 0; }

echo "lint-patterns: scanning ${#files[@]} changed Go file(s) since $base"
rc=0
ast-grep scan -c sgconfig.yml --inspect summary "${files[@]}" 2>"$tmp/err" || rc=$?
grep -v '^sg: summary' "$tmp/err" >&2 || true
[ "$rc" = 0 ] || die "failed: an error-level finding, or an error of ast-grep (exit $rc)"
# ast-grep exits with 0 when it can't read or decode a file.
! grep -q '^ERROR' "$tmp/err" || die "ast-grep reported an error"
grep -q "scannedFileCount=${#files[@]},skippedFileCount=0" "$tmp/err" ||
  die "ast-grep skipped a file: $(grep -o 'scannedFileCount=.*' "$tmp/err" || echo 'no file count'), want ${#files[@]} scanned. Fix: check that each file is UTF-8."

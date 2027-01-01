#!/usr/bin/env bash
# Tests lint-patterns.sh in both layouts: Stave as the root of the repo, as in
# the public one, and Stave in a subfolder. Run: make lint-patterns-test
set -euo pipefail
stave=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'chmod -R u+rwX "$tmp"; rm -rf "$tmp"' EXIT
failed=0

# lint <name> <want: pass|fail> <text that the output must have> [base]
lint() {
  local out rc=pass
  out=$(env -u BASE ${4:+BASE="$4"} make -s -f "$stave/Makefile" lint-patterns 2>&1) || rc=fail
  if [ "$rc" != "$2" ] || ! grep -qF -- "$3" <<<"$out"; then
    echo "FAIL $layout, $1: got $rc, want $2 with \"$3\". Output:"; echo "$out"; failed=1
  else
    echo "ok   $layout, $1"
  fi
}
commit() { git add -A . && git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -qm "$1"; }

for layout in root subfolder; do
  repo="$tmp/$layout"; dir="$repo"
  [ "$layout" = root ] || dir="$repo/stave"
  mkdir -p "$dir/scripts" "$dir/pkg/a"
  cp -R "$stave/rules" "$stave/sgconfig.yml" "$dir/"
  cp "$stave/scripts/lint-patterns.sh" "$dir/scripts/"
  git init -q -b main "$repo"
  cd "$dir"
  printf 'package a\n\nfunc Old() {}\n' > pkg/a/old.go
  printf 'package a\n\nfunc Gone() {}\n' > pkg/a/gone.go
  commit first
  git tag first

  echo x > notes.txt
  commit notes
  lint "no Go file changed" pass "no changed Go files"

  git rm -q pkg/a/gone.go
  printf 'package a\n\nfunc New() {}\n' > "pkg/a/with space.go"
  commit clean
  lint "a clean file, a deleted one" pass "scanning 1 changed Go file"

  printf 'package a\n\nimport "time"\n\nfunc Now() time.Time { return time.Now() }\n' > pkg/a/warn.go
  commit warning
  lint "a warning doesn't fail" pass "stave-bare-time-now"

  printf 'package a\n\nfunc F(x any) int {\n\tn := x.(int)\n\treturn n\n}\n' > pkg/a/bad.go
  commit bad
  lint "an error-level violation" fail "stave-unchecked-type-assertion"

  printf 'package a\n\nfunc Later() {}\n' > pkg/a/later.go
  commit later
  lint "default base: only the last commit" pass "scanning 1 changed Go file"
  lint "an older base finds the violation" fail "stave-unchecked-type-assertion" first
  lint "a base that doesn't exist" fail "nosuchbase" nosuchbase

  git rm -q pkg/a/bad.go
  commit removed
  printf 'package a\n// \xff\n' > pkg/a/later.go
  lint "a file that ast-grep skips" fail "ast-grep skipped"
  printf 'package a\n\nfunc Later() {}\n// x\n' > pkg/a/later.go
  if [ "$(id -u)" != 0 ]; then
    chmod 000 pkg/a/later.go
    lint "a file that can't be read" fail "can't read pkg/a/later.go"
    chmod 644 pkg/a/later.go
  fi
  printf 'id: broken\nlanguage: go\nrule: {kind: nosuch}\n' > rules/bug-patterns/broken.yml
  lint "ast-grep reports an error" fail "Cannot parse rule"
done
exit "$failed"

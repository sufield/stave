#!/usr/bin/env bash
# The action's last step: decides whether the check fails.
# cmd/stave/stave_verify_action_test.go tests it.
set -euo pipefail

failed=0
if [ "$INPUT_STRICT" = "true" ] && [ "$STATUS" = "fail" ]; then
  echo "::error::Stave found violations ($FINDING_COUNT finding(s)) — failing the check (strict)."
  failed=1
fi
if [ "$INPUT_FAIL_ON_UNDECIDED" = "true" ] && { [ "$STATUS" = "undecided" ] || [ "$UNDECIDED_COUNT" != "0" ]; }; then
  echo "::error::Stave could not decide everything ($UNDECIDED_COUNT control(s) undecided) — failing the check (fail-on-undecided). Add the missing data to the snapshot: the report lists it."
  failed=1
fi
exit "$failed"

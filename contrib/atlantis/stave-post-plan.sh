#!/usr/bin/env bash
# Stave Atlantis post-plan hook — gate `atlantis apply` on a Stave evaluation.
#
# Stave does not convert Terraform plans. Turning a plan into obs.v0.1
# observations is the job of your own extractor (Steampipe, CloudQuery,
# or a script you maintain). This hook runs that extractor, evaluates the
# observations with `stave apply`, and fails closed: the plan passes only
# when Stave reports no violations AND no data gaps.
#
# Install: add to atlantis.yaml as a post-plan workflow step.
#
# Environment:
#   PLANFILE / SHOWFILE — plan file (set by Atlantis)
#   STAVE_EXTRACTOR     — REQUIRED. Command invoked as
#                           $STAVE_EXTRACTOR <plan-file> <observations-dir>
#                         It must write one or more obs.v0.1 JSON files into
#                         <observations-dir> and exit 0.
#   STAVE_CONTROLS      — controls directory (default: built-in catalog)
#   STAVE_PROFILE       — compliance profile (optional, alphanumeric/hyphen)
#   STAVE_MAX_UNSAFE    — max unsafe duration (optional; Stave default if unset)
#
# Exit status (what Atlantis sees):
#   0  Stave exit 0 — no violations, no data gaps
#   1  anything else: violations (3), data gaps (5), input/internal
#      error (2/4), missing prerequisite, or extractor failure
set -euo pipefail

fail() {
    echo ""
    echo "**Stave check failed: $1**"
    exit 1
}

echo "## Stave Security Check"
echo ""

# ── Prerequisites: a misconfigured gate must not pass ─────

command -v stave >/dev/null 2>&1 || fail "stave is not on PATH"

PLANFILE="${PLANFILE:-${SHOWFILE:-}}"
{ [ -n "$PLANFILE" ] && [ -f "$PLANFILE" ]; } || fail "no plan file (PLANFILE/SHOWFILE unset or missing)"

EXTRACTOR="${STAVE_EXTRACTOR:-}"
[ -n "$EXTRACTOR" ] || fail "STAVE_EXTRACTOR is not set. Stave does not convert Terraform plans; point STAVE_EXTRACTOR at a command that writes obs.v0.1 observations"

PROFILE="${STAVE_PROFILE:-}"
if [ -n "$PROFILE" ] && ! printf '%s' "$PROFILE" | grep -qE '^[a-zA-Z0-9_-]+$'; then
    fail "invalid STAVE_PROFILE value"
fi

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
OBS_DIR="$WORKDIR/observations"
mkdir -p "$OBS_DIR"

# ── Extract observations (user-supplied) ──────────────────

# Word-split STAVE_EXTRACTOR on purpose so it may carry arguments.
# shellcheck disable=SC2086
$EXTRACTOR "$PLANFILE" "$OBS_DIR" || fail "extractor exited non-zero"
ls "$OBS_DIR"/*.json >/dev/null 2>&1 || fail "extractor wrote no observation files to $OBS_DIR"

# ── Evaluate ──────────────────────────────────────────────

NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ARGS=(--eval-time "$NOW" --format text)
if [ -n "${STAVE_MAX_UNSAFE:-}" ]; then
    ARGS+=(--max-unsafe "$STAVE_MAX_UNSAFE")
fi

RC=0
if [ -n "$PROFILE" ]; then
    command -v jq >/dev/null 2>&1 || fail "jq is required for STAVE_PROFILE"
    # --profile reads --input as an observation bundle.
    BUNDLE="$WORKDIR/bundle.json"
    jq -s '{schema_version: "obs.v0.1", snapshots: .}' "$OBS_DIR"/*.json > "$BUNDLE"
    stave apply --profile "$PROFILE" --input "$BUNDLE" "${ARGS[@]}" || RC=$?
else
    CONTROLS_ARGS=()
    if [ -n "${STAVE_CONTROLS:-}" ]; then
        CONTROLS_ARGS=(--controls "$STAVE_CONTROLS")
    fi
    stave apply ${CONTROLS_ARGS[@]+"${CONTROLS_ARGS[@]}"} --observations "$OBS_DIR" "${ARGS[@]}" || RC=$?
fi

echo ""
case $RC in
    0)
        echo "**No violations found.**"
        exit 0
        ;;
    3)
        echo "**Violations detected — plan should not be applied.**"
        echo ""
        echo "Fix the violations above before running \`atlantis apply\`."
        exit 1
        ;;
    5)
        fail "indeterminate — no violations, but required fields are missing from the observations (data gaps listed above). Extend the extractor, then re-plan"
        ;;
    *)
        fail "stave exited $RC (input or internal error; see the message above)"
        ;;
esac

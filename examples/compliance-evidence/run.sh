#!/usr/bin/env bash
# Compliance evidence for four snapshots. Fails if a verdict differs from expected/.
#
# Per (snapshot, framework) pair:
#   stave apply       → findings.json and trace.json
#   generate_evidence → evidence-packet.md, control-matrix.csv, executive-summary.md

set -uo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
example_root=$(cd "$script_dir/.." && pwd)
stave_root=$(cd "$example_root/.." && pwd)
stave_bin=${STAVE_BIN:-$stave_root/stave}
catalog="$stave_root/internal/controls"
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT

if [[ ! -x "$stave_bin" ]]; then
    echo "stave binary not found at $stave_bin" >&2
    echo "build with: cd $stave_root && make build" >&2
    exit 1
fi
python=(python3)
if ! python3 -c "import yaml" 2>/dev/null; then
    if ! command -v uv >/dev/null 2>&1; then
        echo "PyYAML not found, and generate_evidence.py reads YAML: install it (pip install pyyaml) or install uv" >&2
        exit 1
    fi
    python=(uv run --quiet --no-project --with pyyaml python)
fi

"${python[@]}" "$script_dir/test_generate_evidence.py" 2>"$work_dir/tests.log" || {
    cat "$work_dir/tests.log" >&2
    exit 1
}

failed=0
run_one() {
    local label=$1 obs_dir=$2 framework=$3 eval_time=$4
    local out="$script_dir/results/$label-$framework"
    mkdir -p "$out"

    local code=0
    "$stave_bin" apply \
        --controls "$catalog" \
        --observations "$obs_dir" \
        --eval-time "$eval_time" \
        --include-atomic \
        --trace "$work_dir/trace.json" \
        --format json > "$work_dir/findings.json" 2> "$work_dir/apply.log" || code=$?
    # 3: a control failed. 5: none failed, but data is missing.
    if [[ $code -ne 0 && $code -ne 3 && $code -ne 5 ]]; then
        cat "$work_dir/apply.log" >&2
        echo "error: stave apply exited $code for $label" >&2
        exit 1
    fi

    echo "=== $label / $framework ==="
    "${python[@]}" "$script_dir/generate_evidence.py" \
        --framework "$framework" \
        --findings "$work_dir/findings.json" \
        --trace "$work_dir/trace.json" \
        --catalog "$catalog" \
        --output "$out" \
        --eval-time "$eval_time" || exit 1

    # Only the verdicts: the number of mapped controls changes with the catalog.
    diff <(grep '^### ' "$script_dir/expected/$label-$framework/evidence-packet.md") \
         <(grep '^### ' "$out/evidence-packet.md") || {
        echo "error: a verdict of $label / $framework differs from expected/" >&2
        failed=1
    }
    echo
}

cognito="$example_root/cognito-self-register-to-aws-creds/fixtures"
for framework in soc2-cc hipaa-technical; do
    run_one cognito-writeup "$cognito/writeup-config/observations" "$framework" 2026-01-09T00:00:00Z
    run_one cognito-remediated "$cognito/remediated-config/observations" "$framework" 2026-01-09T00:00:00Z
done
run_one hipaa-bucket "$example_root/demo-s3-hipaa-compliance/fixtures/observations" \
    hipaa-technical 2026-01-15T00:00:00Z
# The same bucket, but only its name and kind were collected.
run_one incomplete-bucket "$script_dir/fixtures/incomplete-bucket/observations" \
    hipaa-technical 2026-01-15T00:00:00Z
exit "$failed"

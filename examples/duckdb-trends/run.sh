#!/usr/bin/env bash
# Posture trends from stave apply JSON, computed by DuckDB.
#
# Usage: run.sh [DIR]   DIR holds `stave apply --format json` outputs,
#                       one file per run (default: ./assessments).
set -uo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dir=${1:-$script_dir/assessments}

command -v duckdb >/dev/null || { echo "duckdb not found: https://duckdb.org/docs/installation" >&2; exit 1; }

duckdb -cmd "CREATE VIEW assessments AS
             SELECT * FROM read_json('$dir/*.json', union_by_name = true);" \
       < "$script_dir/trends.sql"

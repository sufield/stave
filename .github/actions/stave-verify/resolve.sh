#!/usr/bin/env bash
# Finds the stave binary: the one from the input, or a release, whose checksum
# is checked. Writes its path to the step's output "bin". Refuses a Stave that
# reports missing data as a pass, as v0.0.4 does.
# The names of the release files come from .goreleaser.yaml.
set -euo pipefail

fail() { echo "::error::$1"; exit 1; }

dir="${RUNNER_TEMP:-/tmp}/stave-verify" # the action's last step removes it
mkdir -p "$dir"

# use BINARY: asks it about a bucket whose public_read is missing. The answer
# must be "undecided" (exit 5). Its version proves nothing: a build of the
# source of v0.0.4 calls itself "edge" or "dev".
use() {
  local probe="$dir/probe" rc=0 version
  command -v "$1" > /dev/null || fail "Can't run $1. Set stave-binary to a Stave binary for this runner, v0.0.5 or later."
  mkdir -p "$probe/controls" "$probe/snapshot"
  cat > "$probe/controls/control.yaml" <<'YAML'
dsl_version: ctrl.v1
id: CTL.PROBE.PUBLIC.001
name: No public read
description: Checks that Stave reports missing data.
domain: exposure
severity: high
classification: state_assertion
type: unsafe_state
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.access.public_read
      op: eq
      value: true
YAML
  cat > "$probe/snapshot/snapshot.json" <<'JSON'
{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[{"id":"probe","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"}}}]}
JSON
  "$1" apply -o "$probe/snapshot" --controls "$probe/controls" > "$probe/log" 2>&1 || rc=$?
  case "$rc" in
    5) echo "bin=$1" >> "$GITHUB_OUTPUT"; return ;;
    0) ;; # its log says that all is well, so don't show it
    *) cat "$probe/log" ;;
  esac
  version=$("$1" --version 2> /dev/null | head -n 1) || true
  fail "This action needs Stave v0.0.5 or later. The one it got (${version:-unknown version}) doesn't report missing data as undecided (exit $rc, not 5), so it could pass a snapshot that it can't check. Set stave-version to v0.0.5 or later, or stave-binary to such a build. If v0.0.5 isn't released yet, build Stave from the main branch and set stave-binary."
}

if [ -n "$INPUT_STAVE_BINARY" ]; then
  use "$INPUT_STAVE_BINARY"
  exit 0
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "This action downloads Stave only on Linux and macOS. Install Stave in an earlier step and set stave-binary to its path." ;;
esac
arch=$(uname -m)
[ "$arch" = "x86_64" ] && arch=amd64
[ "$arch" = "aarch64" ] && arch=arm64

tag="$INPUT_STAVE_VERSION"
if [ "$tag" = "latest" ]; then
  tag=$(curl -fsSL https://api.github.com/repos/sufield/stave/releases/latest | jq -r .tag_name) ||
    fail "Can't ask GitHub for the latest Stave release. Set stave-version to a release, such as v0.0.5."
fi

asset="stave_${tag}_${os}_${arch}.tar.gz"
url="https://github.com/sufield/stave/releases/download/${tag}"
for file in "$asset" SHA256SUMS; do
  curl -fsSL -o "$dir/$file" "$url/$file" ||
    fail "Can't download $url/$file. Set stave-version to a release listed on https://github.com/sufield/stave/releases, with the v, such as v0.0.5."
done
(cd "$dir" && awk -v name="$asset" '$2 == name' SHA256SUMS > sum && [ -s sum ] && shasum -a 256 -c sum) ||
  fail "The checksum of $asset isn't the one in SHA256SUMS, so the file isn't used. Run the job again; if this stays, report it to the Stave project."
tar -xzf "$dir/$asset" -C "$dir" stave
use "$dir/stave"

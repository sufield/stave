#!/bin/bash
# Run a command (go test, go run, ...) in the app's dev container: Linux,
# cgo, on the emulator's network, with the Steampipe extension mounted.
# Example: demo/dev.sh go test ./...
# The extension is not in the repo; get it with demo/steampipe/fetch.sh.
# The app and Stave are mounted at their host paths, so go.mod's relative
# replace line resolves the same inside; Stave is read-only.
set -euo pipefail
. "$(dirname "$0")/env.sh"
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
ext="${HOME}/.cache/privesc-demo/linux_${arch}"
tty=(); [ -t 0 ] && tty=(-t)
exec docker run --rm -i ${tty[@]+"${tty[@]}"} \
  --network container:stave-emulator \
  -v "$stave:$stave:ro" \
  -v "$lib:$lib" \
  -v "$app:$app" \
  -v "${HOME}/.aws/emulator:/emulator-state:ro" \
  -v "$ext:/ext:ro" \
  -v privesc-gomod:/go/pkg/mod -v privesc-gocache:/root/.cache/go-build \
  -e AWS_CA_BUNDLE=/emulator-state/9297/ca.pem \
  -e AWS_SHARED_CREDENTIALS_FILE=/emulator-state/9297/emulator_credentials \
  -e PRIVESC_EXTENSION=/ext/steampipe_sqlite_aws.so \
  -e PRIVESC_GAAD \
  -e PRIVESC_IAM_LEAN=/ext/iam-lean-transform \
  -w "$app" \
  golang:1.27.5 "$@"

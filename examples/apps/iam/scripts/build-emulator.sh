#!/bin/sh
# Builds the emulator's image from the latest release and prints its version.
# If AWS can't be reached it goes on with the image that is there, if any.
#   build-emulator.sh IMAGE   the emulator's image in lab/compose.yaml
set -eu
image=$1
version() { docker run --rm --network none --entrypoint rpm "$image" -q --qf '%{VERSION}' aws-emulator; }

cd "$(dirname "$0")/../lab"
if out=$(DOCKER_CLI_HINTS=false docker compose --progress plain build emulator 2>&1); then
  echo "AWS emulator $(version)" >&2
  exit 0
fi
# What BuildKit says when a download failed: of the package, or of the base image.
reason=$(printf '%s\n' "$out" | grep -E 'failed to (load|compute) cache key|failed to resolve source metadata' | tail -1)
if [ -z "$reason" ]; then # something else is wrong
  printf '%s\n' "$out" >&2
  exit 2
fi
if docker image inspect "$image" >/dev/null 2>&1; then
  echo "AWS emulator $(version): could not look for a newer one" >&2
  exit 0
fi
echo "Could not download the AWS emulator, and there is no older one here. Check the internet connection and try again." >&2
echo "$reason" >&2
exit 2

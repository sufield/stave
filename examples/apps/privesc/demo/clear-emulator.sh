#!/bin/bash
# Clear the AWS Emulator's memory (it keeps state in memory only) by
# restarting its container, then wait until it is healthy again.
set -euo pipefail
. "$(dirname "$0")/env.sh"
compose="$stave_labs/workshop/emulator/docker-compose.yml"
docker compose -f "$compose" restart emulator >/dev/null 2>&1
for _ in $(seq 60); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' stave-emulator)" = healthy ] && exit 0
  sleep 0.5
done
echo "FAIL: emulator not healthy after restart" >&2
exit 2

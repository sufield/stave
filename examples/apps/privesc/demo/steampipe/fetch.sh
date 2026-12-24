#!/bin/bash
# Download the Steampipe AWS SQLite extension (about 370 MB unpacked) for the
# dev container's architecture into ~/.cache/privesc-demo, outside the repo.
set -euo pipefail
version=v1.38.2
arch=$(docker info --format '{{.Architecture}}' | sed 's/aarch64/arm64/;s/x86_64/amd64/')
dir="${HOME}/.cache/privesc-demo/linux_${arch}"
[ -s "$dir/steampipe_sqlite_aws.so" ] && { echo "have $dir/steampipe_sqlite_aws.so"; exit 0; }
mkdir -p "$dir"
curl -fsSL "https://github.com/turbot/steampipe-plugin-aws/releases/download/${version}/steampipe_sqlite_aws.linux_${arch}.tar.gz" \
  | tar xz -C "$dir" steampipe_sqlite_aws.so
echo "fetched $dir/steampipe_sqlite_aws.so"

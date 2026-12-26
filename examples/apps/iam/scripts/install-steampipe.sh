#!/bin/sh
# Install Steampipe's AWS SQLite extension and verify its checksum. The
# release, checksums and default folder come from pipeline.env.
#   install-steampipe.sh [folder]   default: the folder of IAM_EXTENSION
set -eu
. "$(dirname "$0")/../pipeline.env"
version=$IAM_STEAMPIPE_VERSION
dir=${1:-$(dirname "$IAM_EXTENSION")}
os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
case "${os}_${arch}" in
  linux_amd64)  sum=$IAM_STEAMPIPE_SHA256_LINUX_AMD64 ;;
  linux_arm64)  sum=$IAM_STEAMPIPE_SHA256_LINUX_ARM64 ;;
  darwin_amd64) sum=$IAM_STEAMPIPE_SHA256_DARWIN_AMD64 ;;
  darwin_arm64) sum=$IAM_STEAMPIPE_SHA256_DARWIN_ARM64 ;;
  *) echo "no Steampipe extension for ${os}_${arch}" >&2; exit 1 ;;
esac
lib=$dir/steampipe_sqlite_aws.so
if [ -s "$lib" ] && [ "$(cat "$dir/installed" 2>/dev/null)" = "$sum" ]; then
  echo "Steampipe AWS extension $version is already in $dir"
  exit 0
fi
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/ext.tar.gz" \
  "https://github.com/turbot/steampipe-plugin-aws/releases/download/$version/steampipe_sqlite_aws.${os}_${arch}.tar.gz"
if command -v sha256sum >/dev/null; then got=$(sha256sum "$tmp/ext.tar.gz"); else got=$(shasum -a 256 "$tmp/ext.tar.gz"); fi
[ "${got%% *}" = "$sum" ] || { echo "checksum mismatch: got ${got%% *}, want $sum" >&2; exit 1; }
tar -xzf "$tmp/ext.tar.gz" -C "$tmp" steampipe_sqlite_aws.so
mv "$tmp/steampipe_sqlite_aws.so" "$lib"
echo "$sum" > "$dir/installed"
echo "Steampipe AWS extension $version installed in $dir"

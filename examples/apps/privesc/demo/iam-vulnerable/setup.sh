#!/bin/bash
# Deploy Bishop Fox iam-vulnerable labs into the running AWS Emulator.
#   setup.sh                       every IAM-only lab (the 30, privesc2, fp1-5, fn1-4, sre)
#   setup.sh privesc4-CreateAccessKey.tf ...   only these lab files (labs.sh uses this)
# Run on the host, after `docker compose up -d emulator` in
# stave-labs/workshop/emulator. Lab files come from stave-labs (demo/env.sh).
#
# Terraform runs in its own container on the emulator's network. State lives
# in that container's /tmp and is discarded: the emulator loses its state on
# restart anyway. Only the provider download is cached, in a Docker volume.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
. "$here/../env.sh"
labs="$stave_labs/02-infrastructure/iam-vulnerable"
state="${HOME}/.aws/emulator"

[ -s "$state/9297/emulator_credentials" ] || { echo "FAIL: no emulator credentials in $state/9297; start the emulator first" >&2; exit 2; }

# IAM-only files. Excluded: main.tf (real account), lambda/ec2/glue/sagemaker/
# cloudformation/elasticbeanstalk.tf (non-IAM resources).
if [ $# -gt 0 ]; then
  files="$* variables.tf"
else
  files=$(cd "$labs" && ls privesc*.tf fp*.tf fn*.tf sre.tf service-linked-role-common.tf variables.tf)
fi
# A name is looked up in the vendored labs, then in this app's own fixtures
# (permissions-boundary cases Bishop Fox does not have).
for f in $files; do
  case "$f" in */*|..*) echo "FAIL: $f: give file names only" >&2; exit 2;; esac
  [ -f "$labs/$f" ] || [ -f "$here/fixtures/$f" ] || { echo "FAIL: no $labs/$f or $here/fixtures/$f" >&2; exit 2; }
done

docker run --rm \
  --network container:stave-emulator \
  -v "$labs:/labs:ro" \
  -v "$here:/app:ro" \
  -v "$state:/emulator-state:ro" \
  -v privesc-tf-plugins:/plugins \
  -e TF_PLUGIN_CACHE_DIR=/plugins \
  -e TF_IN_AUTOMATION=1 \
  -e AWS_CA_BUNDLE=/emulator-state/9297/ca.pem \
  -e AWS_SHARED_CREDENTIALS_FILE=/emulator-state/9297/emulator_credentials \
  --entrypoint sh \
  hashicorp/terraform:latest -euc "
    mkdir /tmp/tf && cd /tmp/tf
    for f in $(echo $files); do cp /labs/\$f . 2>/dev/null || cp /app/fixtures/\$f .; done
    cp /app/emulator.tf .
    terraform init -input=false >/dev/null
    terraform apply -auto-approve -input=false -no-color \
      -var aws_assume_role_arn=arn:aws:iam::000000000000:user/emulator \
      -var aws_root_user=arn:aws:iam::000000000000:root \
      | tail -3
  "

#!/bin/bash
# Give a customer policy a second version and set the default back to v1,
# the step the privesc2 lab notes say to do by hand (Terraform cannot make
# policy versions). Emulator only (demo/aws.sh).
#   second-version.sh <policy name> <version document JSON>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
arn="arn:aws:iam::000000000000:policy/$1"
"$here/../aws.sh" iam create-policy-version --policy-arn "$arn" --policy-document "$2" --set-as-default >/dev/null
"$here/../aws.sh" iam set-default-policy-version --policy-arn "$arn" --version-id v1

#!/bin/bash
# Bash with the AWS CLI pointed at the emulator. make shell opens it; without
# a terminal, as in CI, it runs the commands it gets on standard input.
export AWS_ENDPOINT_URL="$IAM_ENDPOINT" AWS_CA_BUNDLE="$IAM_CA_BUNDLE" AWS_REGION="$IAM_REGION" \
  AWS_SHARED_CREDENTIALS_FILE="$IAM_CREDENTIALS_FILE" AWS_CONFIG_FILE=/dev/null AWS_PAGER=
echo "Connected to the lab, not your AWS account."
export PS1='lab$ '
exec bash --norc # Debian's bashrc would replace the prompt

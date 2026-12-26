#!/bin/bash
# Bash with the AWS CLI pointed at the emulator. make shell opens it; without
# a terminal, the lab runs the printed command in it.
export AWS_ENDPOINT_URL="$EC2_ENDPOINT" AWS_CA_BUNDLE="$EC2_CA_BUNDLE" AWS_REGION="$EC2_REGION" \
  AWS_SHARED_CREDENTIALS_FILE="$EC2_CREDENTIALS_FILE" AWS_CONFIG_FILE=/dev/null AWS_PAGER=
exec bash "$@"

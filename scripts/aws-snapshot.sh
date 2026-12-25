#!/usr/bin/env bash
#
# AWS snapshot collector for Stave (collect-only)
#
# Gathers read-only AWS CLI JSON into a raw/ directory, then prints the two
# commands that finish the job: the iam-lean `transform` program
# (github.com/sufield/iam-lean) converts raw/ to obs.v0.1 observations, and
# `stave apply` evaluates them.
#
# Usage:
#   bash scripts/aws-snapshot.sh [output-directory]
#
# Layout produced under <output-directory>/:
#   raw/            raw AWS CLI JSON (collected here)
#   observations/   (written by the printed transform command)
#
# Environment:
#   AWS_PROFILE / AWS_REGION   Standard AWS CLI selectors.
#
# Prerequisites:
#   - AWS CLI v2 with read-only credentials (SecurityAudit is sufficient).
#   - jq on PATH (lists resource names).
#
# Coverage: S3 (policy, ACL, public access block, encryption, versioning,
# logging, ownership, lifecycle, object lock, website, CORS, tags), IAM
# (roles/users/groups/password policy/inline policies), EBS,
# EC2 (instances, security groups), CloudTrail, AWS Config, OpenSearch,
# CloudWatch alarms, KMS, SES.
#
# Exit codes: 0 observations written; 1 missing prerequisite.
# All AWS calls are read-only; nothing leaves the local filesystem.

set -uo pipefail

OUTPUT_DIR="${1:-./my-snapshot}"
RAW_DIR="$OUTPUT_DIR/raw"
OBS_DIR="$OUTPUT_DIR/observations"
mkdir -p "$RAW_DIR" "$OBS_DIR"

need() {
	command -v "$1" >/dev/null 2>&1 || {
		echo "ERROR: required tool '$1' not found on PATH" >&2
		exit 1
	}
}
need aws
need jq

NOW_EPOCH=$(date -u +%s)
NOW=$(date -u -d "@$NOW_EPOCH" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$NOW_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
# transform writes two snapshots an hour apart starting at --now; starting an
# hour back puts the later one at capture time, not in the future.
BEFORE=$(date -u -d "@$((NOW_EPOCH - 3600))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$((NOW_EPOCH - 3600))" +%Y-%m-%dT%H:%M:%SZ)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo "")

# cap <relative-output> <fallback-json> : run the AWS CLI command on stdin,
# writing non-empty output to RAW_DIR/<relative-output>; on failure/empty write
# the fallback (or, if fallback is "-", remove the file so transform skips it).
cap() {
	local out="$RAW_DIR/$1" fb="$2"
	if cat >"$out.tmp" 2>/dev/null && [ -s "$out.tmp" ]; then
		mv "$out.tmp" "$out"
	else
		rm -f "$out.tmp"
		if [ "$fb" = "-" ]; then rm -f "$out"; else printf '%s\n' "$fb" >"$out"; fi
	fi
}

echo "==> Collecting raw AWS snapshots into $RAW_DIR (read-only)"

# ----- IAM -----------------------------------------------------------------
echo "  IAM"
aws iam get-account-authorization-details 2>/dev/null | cap iam-authorization-details.json '-'
aws iam get-account-password-policy 2>/dev/null | cap iam_password_policy.json '-'

# inline_docs <user|group|role> <name>: fetch each inline policy document.
# get-*-policy responses name their principal, so the transform routes them
# by content; the list-*-policies files carry only the names.
inline_docs() {
	local kind=$1 name=$2 pol
	while read -r pol; do
		[ -z "$pol" ] && continue
		aws iam "get-$kind-policy" "--$kind-name" "$name" --policy-name "$pol" 2>/dev/null \
			| cap "inline-$kind-$name-$pol.json" '-'
	done < <(aws iam "list-$kind-policies" "--$kind-name" "$name" 2>/dev/null | jq -r '.PolicyNames[]' 2>/dev/null)
}

aws iam list-roles 2>/dev/null | cap iam_roles.json '{"Roles":[]}'
while IFS=$'\t' read -r role arn; do
	[ -z "$role" ] && continue
	case "$role" in AWSServiceRole*) continue ;; esac
	# role-attached-<role>.json is filename-keyed; the transform builds the
	# role ARN from the name and --account-id.
	aws iam list-attached-role-policies --role-name "$role" 2>/dev/null | cap "role-attached-$role.json" '{"AttachedPolicies":[]}'
	# Role tags: the provided transform does not read this file yet.
	aws iam list-role-tags --role-name "$role" 2>/dev/null \
		| jq --arg arn "$arn" '. + {RoleArn: $arn}' | cap "iam-tags-$role.json" "{\"RoleArn\":\"$arn\",\"Tags\":[]}"
	inline_docs role "$role"
done < <(jq -r '.Roles[] | "\(.RoleName)\t\(.Arn)"' "$RAW_DIR/iam_roles.json" 2>/dev/null)

aws iam list-users 2>/dev/null | cap iam_users.json '{"Users":[]}'
while read -r user; do
	[ -z "$user" ] && continue
	# user-inline-<user>.json is filename-keyed (raw {"PolicyNames":[...]}).
	aws iam list-user-policies --user-name "$user" 2>/dev/null | cap "user-inline-$user.json" '-'
	inline_docs user "$user"
done < <(jq -r '.Users[].UserName' "$RAW_DIR/iam_users.json" 2>/dev/null)

aws iam list-groups 2>/dev/null | cap iam_groups.json '{"Groups":[]}'
while read -r group; do
	[ -z "$group" ] && continue
	aws iam list-group-policies --group-name "$group" 2>/dev/null | cap "group-inline-$group.json" '-'
	inline_docs group "$group"
done < <(jq -r '.Groups[].GroupName' "$RAW_DIR/iam_groups.json" 2>/dev/null)

# ----- S3 ------------------------------------------------------------------
echo "  S3 buckets"
aws s3api list-buckets 2>/dev/null | cap s3_buckets.json '{"Buckets":[]}'
# s3cap <file> <not-configured-json> <get-bucket-* call> <bucket>: S3 reports
# a setting that isn't configured as an error, so read the error code. Not
# configured (NoSuch*, *NotFound*): write the given JSON. AccessDenied: write
# the denial, which the transform turns into "can't prove this bucket is safe".
# Any other failure: no file, so the setting stays unknown.
s3cap() {
	local file=$1 absent=$2 call=$3 bucket=$4 out code
	if out=$(aws s3api "$call" --bucket "$bucket" --output json 2>"$RAW_DIR/.err"); then
		# Versioning and logging answer an unset setting with empty output.
		printf '%s\n' "${out:-$absent}" >"$RAW_DIR/$file"
	else
		code=$(sed -n 's/.*An error occurred (\([A-Za-z]*\)).*/\1/p' "$RAW_DIR/.err" | head -1)
		case "$code" in
		NoSuch* | *NotFound*) printf '%s\n' "$absent" >"$RAW_DIR/$file" ;;
		AccessDenied) printf '%s\n' '{"Error":{"Code":"AccessDenied"}}' >"$RAW_DIR/$file" ;;
		esac
	fi
	rm -f "$RAW_DIR/.err"
}
for bucket in $(jq -r '.Buckets[].Name' "$RAW_DIR/s3_buckets.json" 2>/dev/null); do
	s3cap "s3-public-access-$bucket.json" '{"PublicAccessBlockConfiguration":{}}' get-public-access-block "$bucket"
	s3cap "s3-encryption-$bucket.json" '{"ServerSideEncryptionConfiguration":{}}' get-bucket-encryption "$bucket"
	s3cap "s3-tags-$bucket.json" '{"TagSet":[]}' get-bucket-tagging "$bucket"
	s3cap "s3-policy-$bucket.json" '{}' get-bucket-policy "$bucket"
	s3cap "s3-acl-$bucket.json" '{}' get-bucket-acl "$bucket"
	s3cap "s3-versioning-$bucket.json" '{}' get-bucket-versioning "$bucket"
	s3cap "s3-logging-$bucket.json" '{}' get-bucket-logging "$bucket"
	s3cap "s3-ownership-$bucket.json" '{}' get-bucket-ownership-controls "$bucket"
	s3cap "s3-lifecycle-$bucket.json" '{}' get-bucket-lifecycle-configuration "$bucket"
	s3cap "s3-object-lock-$bucket.json" '{}' get-object-lock-configuration "$bucket"
	s3cap "s3-website-$bucket.json" '{}' get-bucket-website "$bucket"
	s3cap "s3-cors-$bucket.json" '{}' get-bucket-cors "$bucket"
done

# ----- EC2 -----------------------------------------------------------------
echo "  EC2"
aws ec2 describe-volumes 2>/dev/null | cap ebs_volumes.json '{"Volumes":[]}'
aws ec2 describe-security-groups 2>/dev/null | cap ec2_security_groups.json '{"SecurityGroups":[]}'
# For SG is_unused (filter in development): which ENIs reference which SG.
aws ec2 describe-network-interfaces 2>/dev/null | cap ec2_network_interfaces.json '-'
aws ec2 describe-instances 2>/dev/null | cap ec2_instances.json '{"Reservations":[]}'
while read -r instance; do
	[ -z "$instance" ] && continue
	# user-data for has_secrets (filter in development).
	aws ec2 describe-instance-attribute --instance-id "$instance" --attribute userData 2>/dev/null | cap "ec2-user-data-$instance.json" '-'
done < <(jq -r '.Reservations[].Instances[].InstanceId' "$RAW_DIR/ec2_instances.json" 2>/dev/null)

# ----- CloudTrail ----------------------------------------------------------
echo "  CloudTrail"
aws cloudtrail describe-trails 2>/dev/null | cap cloudtrail_trails.json '{"trailList":[]}'
while read -r trail; do
	[ -z "$trail" ] && continue
	# event selectors for data_events_s3 (filter in development).
	aws cloudtrail get-event-selectors --trail-name "$trail" 2>/dev/null | cap "cloudtrail-eventselectors-$trail.json" '-'
done < <(jq -r '.trailList[].Name' "$RAW_DIR/cloudtrail_trails.json" 2>/dev/null)

# ----- AWS Config ----------------------------------------------------------
echo "  AWS Config"
aws configservice describe-configuration-recorders 2>/dev/null | cap config_recorders.json '{"ConfigurationRecorders":[]}'

# ----- OpenSearch ----------------------------------------------------------
echo "  OpenSearch"
aws opensearch list-domain-names 2>/dev/null | cap es_domains.json '{"DomainNames":[]}'
while read -r domain; do
	[ -z "$domain" ] && continue
	aws opensearch describe-domain --domain-name "$domain" 2>/dev/null | cap "es_domain_$domain.json" '-'
done < <(jq -r '.DomainNames[].DomainName' "$RAW_DIR/es_domains.json" 2>/dev/null)

# ----- CloudWatch ----------------------------------------------------------
echo "  CloudWatch alarms"
aws cloudwatch describe-alarms 2>/dev/null | cap cloudwatch_alarms.json '{"MetricAlarms":[]}'

# ----- KMS -----------------------------------------------------------------
# kms-rotation-<keyid>.json and kms-key-<keyid>.json are filename-keyed; the
# transform builds the key ARN from the key ID, --region and --account-id.
echo "  KMS"
aws kms list-keys 2>/dev/null | cap kms_keys.json '{"Keys":[]}'
while IFS=$'\t' read -r keyid _; do
	[ -z "$keyid" ] && continue
	aws kms get-key-rotation-status --key-id "$keyid" 2>/dev/null | cap "kms-rotation-$keyid.json" '-'
	aws kms get-key-policy --key-id "$keyid" --policy-name default 2>/dev/null | cap "kms-key-$keyid.json" '-'
done < <(jq -r '.Keys[] | "\(.KeyId)\t\(.KeyArn)"' "$RAW_DIR/kms_keys.json" 2>/dev/null)

# ----- SES (filters in development) ---------------------------------------
echo "  SES"
aws ses list-identities 2>/dev/null | cap ses_identities.json '{"Identities":[]}'
while read -r ident; do
	[ -z "$ident" ] && continue
	aws ses get-identity-dkim-attributes --identities "$ident" 2>/dev/null | cap "ses-dkim-$ident.json" '-'
	aws ses list-identity-policies --identity "$ident" 2>/dev/null | cap "ses-policies-$ident.json" '-'
done < <(jq -r '.Identities[]' "$RAW_DIR/ses_identities.json" 2>/dev/null)

echo ""
echo "════════════════════════════════════════════════════════════"
echo "Raw snapshots collected in: $RAW_DIR"
echo ""
echo "Next steps (transform is built from github.com/sufield/iam-lean):"
echo "  transform $RAW_DIR $OBS_DIR --account-id ${ACCOUNT:-<account-id>} --now $BEFORE"
echo "  stave apply --observations $OBS_DIR --eval-time $NOW"

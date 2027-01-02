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
# (root user, roles/users/groups/password policy/inline policies), EBS,
# EC2 (instances, security groups), CloudTrail, AWS Config, OpenSearch,
# CloudWatch alarms, KMS, SES.
#
# A call that fails is "not collected": it leaves no file, so that the controls
# that need it are undecided. The end of the output lists these calls.
#
# Files that an earlier run wrote to raw/ are replaced.
#
# Exit codes: 0 raw files written, maybe not all; 1 missing prerequisite, no
# access to AWS, or nothing collected.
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
export AWS_DEFAULT_OUTPUT=json # the profile may say text or yaml
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
# Every identity may make this call, so a failure means no access at all. Stop
# before the files of an earlier run are removed.
ACCOUNT=$(aws sts get-caller-identity --query Account --output text 2>"$TMP/err") || {
	cat "$TMP/err" >&2
	echo "ERROR: no access to AWS (sts get-caller-identity failed), so nothing was collected. Check your credentials and network, then run this again." >&2
	exit 1
}

# A file of an earlier run would look like an answer to a call that fails now.
for old in iam-authorization-details iam_password_policy iam_account_summary iam_roles 'role-attached-*' 'iam-tags-*' \
	iam_users 'user-inline-*' iam_groups 'group-inline-*' 'inline-user-*' 'inline-group-*' 'inline-role-*' \
	s3_buckets 's3-public-access-*' 's3-encryption-*' 's3-tags-*' 's3-policy-*' 's3-acl-*' 's3-versioning-*' \
	's3-logging-*' 's3-ownership-*' 's3-lifecycle-*' 's3-object-lock-*' 's3-website-*' 's3-cors-*' \
	ebs_volumes ec2_security_groups ec2_network_interfaces ec2_instances 'ec2-user-data-*' \
	cloudtrail_trails 'cloudtrail-eventselectors-*' config_recorders es_domains 'es_domain_*' \
	cloudwatch_alarms kms_keys 'kms-rotation-*' 'kms-key-*' ses_identities 'ses-dkim-*' 'ses-policies-*'; do
	find "$RAW_DIR" -maxdepth 1 -type f -name "$old.json" -exec rm -f {} +
done

# missed <service> <operation>: note a failed call, with the error code of AWS.
missed() {
	local code
	code=$(error_code)
	echo "$1 $2: ${code:-$(grep -m1 . "$TMP/err" || echo "no answer")}" >>"$TMP/missed"
}
error_code() { sed -n 's/.*An error occurred (\([A-Za-z.]*\)).*/\1/p' "$TMP/err" | head -1; }

# cap <file> <service> <operation> [arguments]: save the answer of an AWS CLI
# call. A call that fails or answers nothing leaves no file.
cap() {
	local file=$1
	shift
	if aws "$@" >"$TMP/out" 2>"$TMP/err" </dev/null && [ -s "$TMP/out" ]; then
		mv "$TMP/out" "$RAW_DIR/$file"
	else
		missed "$1" "$2"
		return 1
	fi
}

echo "==> Collecting raw AWS snapshots into $RAW_DIR (read-only)"

# ----- IAM -----------------------------------------------------------------
echo "  IAM"
cap iam-authorization-details.json iam get-account-authorization-details
cap iam_password_policy.json iam get-account-password-policy
cap iam_account_summary.json iam get-account-summary

# inline_docs <user|group|role> <name>: fetch each inline policy document.
# get-*-policy responses name their principal, so the transform routes them
# by content; the list-*-policies files carry only the names. All or none: the
# policies that could be read would look like all there are.
inline_docs() {
	local kind=$1 name=$2 pol
	rm -rf "$TMP/inline"
	mkdir "$TMP/inline"
	aws iam "list-$kind-policies" "--$kind-name" "$name" >"$TMP/names" 2>"$TMP/err" </dev/null || {
		missed iam "list-$kind-policies"
		return
	}
	while read -r pol; do
		[ -z "$pol" ] && continue
		aws iam "get-$kind-policy" "--$kind-name" "$name" --policy-name "$pol" \
			>"$TMP/inline/inline-$kind-$name-$pol.json" 2>"$TMP/err" </dev/null || {
			missed iam "get-$kind-policy"
			return
		}
	done < <(jq -r '.PolicyNames[]' "$TMP/names")
	find "$TMP/inline" -type f -exec mv {} "$RAW_DIR/" \;
}

cap iam_roles.json iam list-roles
while IFS=$'\t' read -r role arn; do
	[ -z "$role" ] && continue
	case "$role" in AWSServiceRole*) continue ;; esac
	# role-attached-<role>.json is filename-keyed; the transform builds the
	# role ARN from the name and --account-id.
	cap "role-attached-$role.json" iam list-attached-role-policies --role-name "$role"
	# Role tags: the provided transform does not read this file yet.
	if cap "iam-tags-$role.json" iam list-role-tags --role-name "$role"; then
		jq --arg arn "$arn" '. + {RoleArn: $arn}' "$RAW_DIR/iam-tags-$role.json" >"$TMP/tags" && mv "$TMP/tags" "$RAW_DIR/iam-tags-$role.json"
	fi
	inline_docs role "$role"
done < <(jq -r '.Roles[] | "\(.RoleName)\t\(.Arn)"' "$RAW_DIR/iam_roles.json" 2>/dev/null)

cap iam_users.json iam list-users
while read -r user; do
	[ -z "$user" ] && continue
	# user-inline-<user>.json is filename-keyed (raw {"PolicyNames":[...]}).
	cap "user-inline-$user.json" iam list-user-policies --user-name "$user"
	inline_docs user "$user"
done < <(jq -r '.Users[].UserName' "$RAW_DIR/iam_users.json" 2>/dev/null)

cap iam_groups.json iam list-groups
while read -r group; do
	[ -z "$group" ] && continue
	cap "group-inline-$group.json" iam list-group-policies --group-name "$group"
	inline_docs group "$group"
done < <(jq -r '.Groups[].GroupName' "$RAW_DIR/iam_groups.json" 2>/dev/null)

# ----- S3 ------------------------------------------------------------------
echo "  S3 buckets"
cap s3_buckets.json s3api list-buckets
# s3cap <file> <not-configured-json> <get-bucket-* call> <bucket>: S3 reports
# a setting that isn't configured as an error, so read the error code. Not
# configured (NoSuch*, *NotFound*): write the given JSON. AccessDenied: write
# the denial, which the transform turns into "can't prove this bucket is safe".
# Any other failure, such as a bucket that is gone: no file, so the setting
# stays unknown.
s3cap() {
	local file=$1 absent=$2 call=$3 bucket=$4 out code
	if out=$(aws s3api "$call" --bucket "$bucket" 2>"$TMP/err" </dev/null); then
		# Versioning and logging answer an unset setting with empty output.
		printf '%s\n' "${out:-$absent}" >"$RAW_DIR/$file"
		return
	fi
	code=$(error_code)
	case "$code" in
	NoSuchBucket) missed s3api "$call" ;;
	NoSuch* | *NotFound*) printf '%s\n' "$absent" >"$RAW_DIR/$file" ;;
	AccessDenied)
		printf '%s\n' '{"Error":{"Code":"AccessDenied"}}' >"$RAW_DIR/$file"
		missed s3api "$call"
		;;
	*) missed s3api "$call" ;;
	esac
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
cap ebs_volumes.json ec2 describe-volumes
cap ec2_security_groups.json ec2 describe-security-groups
# For SG is_unused (filter in development): which ENIs reference which SG.
cap ec2_network_interfaces.json ec2 describe-network-interfaces
cap ec2_instances.json ec2 describe-instances
while read -r instance; do
	[ -z "$instance" ] && continue
	# user-data for has_secrets (filter in development).
	cap "ec2-user-data-$instance.json" ec2 describe-instance-attribute --instance-id "$instance" --attribute userData
done < <(jq -r '.Reservations[].Instances[].InstanceId' "$RAW_DIR/ec2_instances.json" 2>/dev/null)

# ----- CloudTrail ----------------------------------------------------------
echo "  CloudTrail"
cap cloudtrail_trails.json cloudtrail describe-trails
while read -r trail; do
	[ -z "$trail" ] && continue
	# event selectors for data_events_s3 (filter in development).
	cap "cloudtrail-eventselectors-$trail.json" cloudtrail get-event-selectors --trail-name "$trail"
done < <(jq -r '.trailList[].Name' "$RAW_DIR/cloudtrail_trails.json" 2>/dev/null)

# ----- AWS Config ----------------------------------------------------------
echo "  AWS Config"
cap config_recorders.json configservice describe-configuration-recorders

# ----- OpenSearch ----------------------------------------------------------
echo "  OpenSearch"
cap es_domains.json opensearch list-domain-names
while read -r domain; do
	[ -z "$domain" ] && continue
	cap "es_domain_$domain.json" opensearch describe-domain --domain-name "$domain"
done < <(jq -r '.DomainNames[].DomainName' "$RAW_DIR/es_domains.json" 2>/dev/null)

# ----- CloudWatch ----------------------------------------------------------
echo "  CloudWatch alarms"
cap cloudwatch_alarms.json cloudwatch describe-alarms

# ----- KMS -----------------------------------------------------------------
# kms-rotation-<keyid>.json and kms-key-<keyid>.json are filename-keyed; the
# transform builds the key ARN from the key ID, --region and --account-id.
echo "  KMS"
cap kms_keys.json kms list-keys
while IFS=$'\t' read -r keyid _; do
	[ -z "$keyid" ] && continue
	cap "kms-rotation-$keyid.json" kms get-key-rotation-status --key-id "$keyid"
	cap "kms-key-$keyid.json" kms get-key-policy --key-id "$keyid" --policy-name default
done < <(jq -r '.Keys[] | "\(.KeyId)\t\(.KeyArn)"' "$RAW_DIR/kms_keys.json" 2>/dev/null)

# ----- SES (filters in development) ---------------------------------------
echo "  SES"
cap ses_identities.json ses list-identities
while read -r ident; do
	[ -z "$ident" ] && continue
	cap "ses-dkim-$ident.json" ses get-identity-dkim-attributes --identities "$ident"
	cap "ses-policies-$ident.json" ses list-identity-policies --identity "$ident"
done < <(jq -r '.Identities[]' "$RAW_DIR/ses_identities.json" 2>/dev/null)

if [ -s "$TMP/missed" ]; then
	{
		echo ""
		echo "Not collected, so the controls that need it will be undecided (number of calls, call, reason):"
		sort "$TMP/missed" | uniq -c
		echo "Allow the denied calls and run this again. NoSuchEntity for the password policy means that the account has none."
	} >&2
fi
if [ -z "$(find "$RAW_DIR" -maxdepth 1 -type f -name '*.json' | head -1)" ]; then
	echo "ERROR: nothing was collected: every call failed. SecurityAudit allows them all." >&2
	exit 1
fi

echo ""
echo "════════════════════════════════════════════════════════════"
echo "Raw snapshots collected in: $RAW_DIR"
echo ""
echo "Next steps (transform is built from github.com/sufield/iam-lean):"
echo "  transform $RAW_DIR $OBS_DIR --account-id $ACCOUNT --now $BEFORE"
echo "  stave apply --observations $OBS_DIR --eval-time $NOW"

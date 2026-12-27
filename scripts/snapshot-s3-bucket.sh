#!/usr/bin/env bash
# Writes a snapshot of one S3 bucket that `stave apply` can read:
#   bash scripts/snapshot-s3-bucket.sh my-bucket    -> my-snapshot/my-bucket.json
#
# Needs AWS CLI v2, jq and read access to the bucket. Every call is read-only.
# What AWS reports as not configured is written as false. What this script
# couldn't read is left out and printed, so Stave can't take it for safe.
# Guide: docs/getting-started/first-s3-snapshot.md
set -euo pipefail

bucket=${1:?usage: snapshot-s3-bucket.sh BUCKET}
for tool in aws jq; do
    command -v "$tool" >/dev/null || { echo "$tool is not installed" >&2; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if ! aws sts get-caller-identity --output json >"$tmp/caller" 2>"$tmp/err"; then
    echo "Can't use your AWS credentials: $(grep -m1 . "$tmp/err")" >&2
    exit 1
fi
account=$(jq -r .Account "$tmp/caller")

# read_setting NAME WHAT NOT_CONFIGURED_CODE CALL...
# Saves the reply as NAME.json: {"none": true} if AWS says that the setting
# isn't configured, null if it couldn't be read.
read_setting() {
    local name=$1 what=$2 none=$3 code
    shift 3
    if aws "$@" --output json >"$tmp/$name.json" 2>"$tmp/err"; then
        # AWS prints nothing for versioning or logging that was never set.
        [ -s "$tmp/$name.json" ] || echo '{}' >"$tmp/$name.json"
        return
    fi
    code=$(sed -n 's/.*An error occurred (\([A-Za-z]*\)).*/\1/p' "$tmp/err" | head -1)
    if [ "$code" = NoSuchBucket ]; then
        echo "The bucket $bucket doesn't exist" >&2
        exit 1
    fi
    if [ -n "$code" ] && [ "$code" = "$none" ]; then
        echo '{"none": true}' >"$tmp/$name.json"
        return
    fi
    echo null >"$tmp/$name.json"
    echo "Not read: $what (${code:-$(grep -m1 . "$tmp/err" || echo unknown error)})"
}

# --expected-bucket-owner: the account-level block below is the caller's, so
# it says nothing about a bucket in another account.
on_bucket=(--bucket "$bucket" --expected-bucket-owner "$account")
read_setting policy "bucket policy" NoSuchBucketPolicy s3api get-bucket-policy "${on_bucket[@]}"
read_setting status "bucket policy status" NoSuchBucketPolicy s3api get-bucket-policy-status "${on_bucket[@]}"
read_setting acl "bucket ACL" "" s3api get-bucket-acl "${on_bucket[@]}"
read_setting pab "Public Access Block of the bucket" NoSuchPublicAccessBlockConfiguration s3api get-public-access-block "${on_bucket[@]}"
read_setting encryption "encryption" ServerSideEncryptionConfigurationNotFoundError s3api get-bucket-encryption "${on_bucket[@]}"
read_setting ownership "object ownership" OwnershipControlsNotFoundError s3api get-bucket-ownership-controls "${on_bucket[@]}"
read_setting versioning "versioning" "" s3api get-bucket-versioning "${on_bucket[@]}"
read_setting logging "access logging" "" s3api get-bucket-logging "${on_bucket[@]}"
read_setting tags "tags" NoSuchTagSet s3api get-bucket-tagging "${on_bucket[@]}"
if jq -es 'all(. == null)' "$tmp"/*.json >/dev/null; then
    echo "Nothing could be read, so there is no snapshot. Is $bucket in account $account, and may you read it?" >&2
    exit 1
fi
read_setting account_pab "Public Access Block of the account" NoSuchPublicAccessBlockConfiguration s3control get-public-access-block --account-id "$account"

# Below, null means "not known". and3, or3 and not3 keep it: false and
# unknown is false, true and unknown is unknown.
jq -n --arg bucket "$bucket" --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --slurpfile policy "$tmp/policy.json" --slurpfile status "$tmp/status.json" \
    --slurpfile acl "$tmp/acl.json" --slurpfile pab "$tmp/pab.json" \
    --slurpfile account_pab "$tmp/account_pab.json" --slurpfile encryption "$tmp/encryption.json" \
    --slurpfile ownership "$tmp/ownership.json" --slurpfile versioning "$tmp/versioning.json" \
    --slurpfile logging "$tmp/logging.json" --slurpfile tags "$tmp/tags.json" '
def and3(a; b): if a == false or b == false then false elif a == null or b == null then null else true end;
def or3(a; b): if a == true or b == true then true elif a == null or b == null then null else false end;
def not3: if . == null then null else not end;
def any3(f): reduce (.[] | [f]) as [$v] (false; or3(.; $v));
def list: if . == null then [] elif type == "array" then . else [.] end;

# IAM wildcards: * is any text, ? is one character.
def matches($pattern): test("^" + ($pattern | gsub("(?<c>[^A-Za-z0-9*?])"; "\\\(.c)") | gsub("\\*"; ".*") | gsub("\\?"; ".")) + "$"; "i");
def does($actions): any(.Action | list[]; . as $p | any($actions[]; matches($p)));
def on_bucket: any(.Resource | list[]; . as $p | $bucket | matches($p | sub("^.*:::"; "")));
def on_objects: any(.Resource | list[] | sub("^.*:::"; ""); . as $p
    | if contains("/") then $bucket | matches($p | split("/")[0]) else $bucket + "/x" | matches($p) end);

def everyone: .Principal == "*" or (.Principal | type == "object" and (.AWS | list | index("*") != null));
def restricted: (.Condition // {}) != {};
def https_only: [.Condition // {} | .[] | keys[] | ascii_downcase] | length > 0 and all(IN("aws:securetransport", "s3:tlsversion"));

# Whether the policy lets everyone do one of these actions.
def policy_allows($actions; on_resource):
    if $policy[0] == null then null
    elif $policy[0].none then false
    else ($policy[0].Policy | try fromjson catch null) as $doc
        | if $doc == null then null else
            [$doc.Statement | list[]] as $all
            | ($all | map(select(.Effect == "Allow")) | any3(
                if .NotPrincipal then null
                elif everyone | not then false
                elif .NotAction or .NotResource then null
                elif (does($actions) and on_resource) | not then false
                elif restricted | not then true
                # AWS decides whether a condition restricts anything.
                elif $status[0].PolicyStatus.IsPublic == false then false
                else null end)) as $allowed
            | ($all | any(.Effect == "Deny" and (everyone or .NotPrincipal)
                and (.NotAction or does($actions)) and (https_only | not))) as $maybe_denied
            | if $allowed and $maybe_denied then null else $allowed end
        end
    end;

# A Public Access Block setting: true, false, or null if it was not read.
def setting($reply; $name):
    if $reply == null then null else $reply.PublicAccessBlockConfiguration[$name] // false end;
def all_on($reply): ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
    | map(setting($reply; .)) | if index(false) != null then false elif index(null) != null then null else true end;
def in_effect($name): or3(setting($pab[0]; $name); setting($account_pab[0]; $name));

(if $acl[0] == null then null else any($acl[0].Grants[]?;
    (.Permission | IN("READ", "FULL_CONTROL"))
    and (.Grantee.URI // "" | test("/groups/global/(AllUsers|AuthenticatedUsers)$"))) end) as $acl_public
| def public($actions; on_resource): or3(
    and3(policy_allows($actions; on_resource); in_effect("RestrictPublicBuckets") | not3);
    and3($acl_public; in_effect("IgnorePublicAcls") | not3));
{
    kind: "bucket",
    name: $bucket,
    access: {
        public_read: public(["s3:GetObject", "s3:GetObjectVersion"]; on_objects),
        public_list: public(["s3:ListBucket", "s3:ListBucketVersions"]; on_bucket)
    },
    controls: {
        public_access_block: {
            block_public_acls: setting($pab[0]; "BlockPublicAcls"),
            ignore_public_acls: setting($pab[0]; "IgnorePublicAcls"),
            block_public_policy: setting($pab[0]; "BlockPublicPolicy"),
            restrict_public_buckets: setting($pab[0]; "RestrictPublicBuckets")
        },
        public_access_fully_blocked: or3(all_on($pab[0]); all_on($account_pab[0])),
        account_public_access_fully_blocked: all_on($account_pab[0])
    },
    encryption: (if $encryption[0] == null then {at_rest_enabled: null}
        else $encryption[0].ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault
            | {at_rest_enabled: (.SSEAlgorithm != null)}
            + (if .SSEAlgorithm then {algorithm: .SSEAlgorithm} else {} end)
            + (if .KMSMasterKeyID then {kms_key_id: .KMSMasterKeyID} else {} end) end),
    versioning: {enabled: (if $versioning[0] == null then null else $versioning[0].Status == "Enabled" end)},
    logging: {enabled: (if $logging[0] == null then null else $logging[0].LoggingEnabled != null end)}
}
+ (if $ownership[0] == null then {object_ownership: {rule: null}}
    elif $ownership[0].none then {}
    else {object_ownership: {rule: $ownership[0].OwnershipControls.Rules[0].ObjectOwnership}} end)
+ (if $tags[0] == null then {tags: null}
    else {tags: ([$tags[0].TagSet[]? | {(.Key): .Value}] | add // {}
        | if .["data-classification"] then .["data-classification"] |= ascii_downcase else . end)} end)
| {left_out: [paths(. == null) | join(".")],
   snapshot: {
    schema_version: "obs.v0.1", captured_at: $now, source: "deployed",
    assets: [{id: "arn:aws:s3:::\($bucket)", type: "aws_s3_bucket", vendor: "aws",
        properties: {storage: walk(if type == "object" then with_entries(select(.value != null and .value != {})) else . end)}}]
   }}' >"$tmp/result"

mkdir -p my-snapshot
jq .snapshot "$tmp/result" >"my-snapshot/$bucket.json"
jq -r '.left_out | if . == [] then empty else "Left out, so Stave can'\''t decide on them: " + (map("storage." + .) | join(", ")) end' "$tmp/result"
# These two controls read a missing field as "not set".
jq -r '.left_out[]
    | if . == "tags" then "Ignore CTL.S3.GOVERNANCE.001 in the result: the tags were not read."
      elif . == "object_ownership.rule" then "Ignore CTL.S3.OWNERSHIP.001 in the result: object ownership was not read."
      else empty end' "$tmp/result"
echo "Wrote my-snapshot/$bucket.json"

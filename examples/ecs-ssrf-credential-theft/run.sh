#!/usr/bin/env bash
# ECS SSRF credential theft — fixture demo for the existing
# chains/ecs_ssrf_credential_theft.yaml chain (3 members,
# threshold=2, severity=high).
#
# Members:
#   CTL.ECS.TASKMETADATA.001         — task role over-privileged
#   CTL.ECS.METADATA.CREDENTIAL.001  — metadata credential scoping disabled
#   CTL.VPC.SG.EGRESS.001            — security group permits unrestricted egress
#
# The chain joins resources by account_id and requires the
# over-privileged role and the open egress. Credential scoping
# adds detail.
set -uo pipefail
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
example_root=$(cd "$script_dir/.." && pwd)
stave_root=$(cd "$example_root/.." && pwd)
stave_bin=${STAVE_BIN:-$stave_root/stave}
# shellcheck source=../lib/format.sh
source "$example_root/lib/format.sh"
# shellcheck source=../lib/raw_flag.sh
source "$example_root/lib/raw_flag.sh"
parse_raw_flag "$@"

writeup="$script_dir/fixtures/writeup-config/observations"
remediated="$script_dir/fixtures/remediated-config/observations"

apply_filtered() {
    local obs=$1
    "$stave_bin" apply \
        --observations "$obs" \
        --eval-time 2026-05-10T12:00:00Z --format json --include-atomic \
      | jq '{
            controls: ([.findings[] | select(.control_id | test("CTL\\.(ECS|VPC)"))] | map(.control_id) | sort | unique),
            chains:   ([(.chain_findings // [])[]] | map(.chain_id // .chain) | sort | unique),
            chain_severities: ([(.chain_findings // [])[]] | map({chain: (.chain_id // .chain), severity}))
          }'
}

fmt_section "Before — writeup-config (SSRF credential-theft set up)"
apply_filtered "$writeup"

fmt_section "After — remediated-config"
apply_filtered "$remediated"

fmt_section "Interpretation"
cat <<'EOF'
The writeup fixture stages the canonical ECS SSRF credential-theft
attack pattern:

  1. ECS task definition has an over-privileged task IAM role
     (TASKMETADATA fires)
  2. The task does NOT scope which containers can reach the
     169.254.170.2 metadata endpoint (METADATA.CREDENTIAL fires)
  3. The task's security group permits unrestricted egress, so a
     stolen credential can be exfiltrated to attacker infrastructure
     (VPC.SG.EGRESS fires)

The chain `ecs_ssrf_credential_theft` (threshold=2, severity=high)
requires the over-privileged role and the open egress in one account,
and fires. Stave can't see whether the task uses that security group,
so the chain is high, not critical.

The remediation set scopes the task role, enables container-level
credential scoping, and locks down egress. Each predicate flips,
all three controls go silent, and the chain does not fire.

Two residual findings on the writeup (CTL.S3.PUBLIC.PREFIX.001 ×
2) come from a catalog-coverage absence-check that fires when no
storage evidence is present. They are outside the chain and the
runner filters them out so the demo focuses on the SSRF chain.
EOF

# chains/

Compound-risk chain definitions. Each YAML file describes a combination of single-resource controls that, when co-failing, produce a risk greater than any individual violation.

634 chains covering AWS, Azure, GCP, Kubernetes, Cisco, and cross-service attack paths.

## How Chains Work

A chain declares a set of controls and an `escalation_threshold`. When enough controls in the set fire simultaneously on evaluated observations, the chain produces a compound finding with its own `compound_severity` (typically higher than any individual control's severity).

```yaml
id: iam_dormant_escalation
description: >
  Switchable policy versions with broader permissions AND a principal
  that can create or switch policy versions.
controls:
  - CTL.IAM.POLICY.VERSIONS.001
  - CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001
escalation_threshold: 2
compound_severity: critical
preconditions:
  - iam_credential_theft
postconditions:
  - shadow_admin_access
```

This chain fires only when *both* controls fail together -- dormant permissive policy versions exist AND a principal can activate them.

## Chain Fields

| Field | Required | Description |
|-------|----------|-------------|
| `id` | yes | Unique chain identifier (snake_case) |
| `description` | yes | What the compound risk is and why the combination matters |
| `controls` | yes | List of control IDs that participate in the chain |
| `escalation_threshold` | yes | Minimum co-failing controls to trigger the chain |
| `required_controls` | no | Controls from `controls` that must all fail, as well as reaching the threshold. Use it for the control that shows what the chain claims, e.g. that the bucket is classified. They count toward the threshold. If one is undecided, the chain goes to `unchecked_chains` |
| `former_ids` | no | IDs that the chain had in older versions. When you rename a chain, add its old ID: a result saved under it is still the same chain in `stave diff` and `stave ci`, neither resolved nor new |
| `scope_field` | no | Property that links the resources, e.g. `properties.network.vpc_id`. The chain combines failures on resources with the same value. A resource without it counts under its own asset ID |
| `linked_by_id` | no | Controls from `controls` whose resource the others name by its asset ID, e.g. a bucket by its ARN. Such a resource never has the `scope_field`. Without this, the chain goes to `unchecked_chains` with the field as missing |
| `compound_severity` | yes | Severity of the compound finding (`critical`, `high`, `medium`, `low`) |
| `preconditions` | no | Attack prerequisites (e.g. `data_access`, `iam_credential_theft`) |
| `postconditions` | no | What the attacker achieves (e.g. `data_destruction`, `shadow_admin_access`) |

A chain whose ID names a claim (public, sensitive data, cross-account, production or
admin) must not fire without a control that shows it. `TestChainClaimsAreShown` in
`architecture/` checks this, and has the list of exceptions with a reason for each.

## File Naming

Files are named `<domain>_<scenario>.yaml`. The domain prefix groups chains by service or attack surface (e.g. `iam_`, `s3_`, `apigw_`, `lambda_`, `azure_`, `gcp_`, `k8s_`).

## Usage

Chains are auto-discovered by `stave apply` from the `./chains` directory alongside the control catalog.

```bash
stave apply --observations obs/
```

The `stave-forge chain` command scaffolds new chain files.

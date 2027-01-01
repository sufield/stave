# Compound Chains

Why compound risk exists and why they are separate from controls.

## Single Misconfigurations are Rarely Catastrophic

A public S3 bucket with no data is a policy violation, not a breach. An unencrypted RDS database behind a VPC with no internet route is a compliance gap, not a data exposure. Individual misconfigurations create *conditions* for compromise.

The catastrophic scenario is the combination: a public S3 bucket *containing PHI* with *no access logging* and *no CloudTrail data event monitoring*. Each individual control fires independently. No single control captures the compound risk that all three conditions together create a complete, undetectable exfiltration path.

Chains capture this compound risk.

## Why Chains are Separate from Controls

A control is a predicate about a single asset property. It answers: "is this one thing configured correctly?" A chain is a relationship between multiple controls. It answers: "do these failures *together* create a risk greater than the sum of the parts?"

Making chains separate from controls preserves the single-responsibility property of controls. A control author does not need to know which chains reference their control. A chain author does not need to modify controls to create new compound risk definitions.

## Escalation Thresholds

A chain with 3 member controls and an `escalation_threshold: 2` activates when *any 2 of the 3* controls fail in the same scope. The scope is one asset by default. A chain definition can widen it: `scope: account` groups failures by account, `scope: global` groups all of them, and `scope_field` groups assets that share a property value. This models real attack paths where the attacker needs most of the conditions to be present.

The threshold also prevents chain activation from noise: a single transient failure in one control does not trigger a critical compound finding.

## Required Controls

Some chains claim something that only one of their controls shows. `classified_data_unprotected_storage` is about classified data, so two storage findings aren't enough: the bucket must also be tagged as classified. Such a chain names that control in `required_controls`:

- The chain fires only when every required control fails and the threshold is reached. Required controls count toward the threshold.
- If a required control is undecided, the chain doesn't fire. It is listed in `unchecked_chains`.
- If a required control holds, the chain doesn't apply.

A required control is often a marker (`type: marker`). A marker records a fact, such as "this bucket is tagged phi". It is never a finding on its own, and Stave doesn't tell you to fix it.

## Chains That Did Not Fire

`stave apply` also reports chains that came close:

- **Near miss** (`near_miss_chains`): one more failing control would complete it. `missing_control_state` says whether the missing control passed (`holding`), found an asset that is unsafe but still inside its time limit (`within_limit`), could not be decided (`undecided`) or had nothing to judge (`not_evaluated`). Only `holding` means a safeguard is known to be in place. A chain that lacks a required marker isn't a near miss: it is about something this asset isn't.
- **Not fully checked** (`unchecked_chains`): at least one control fails, and enough others are undecided that the chain may already be complete.

A chain with `scope: account` combines failures on resources that have the same `account_id`. Without that field, Stave can't tell which account a resource is in, so it never joins the resource to another one. The chain still fires if enough controls fail on that one resource. If it may have fired with the field, it is in `unchecked_chains`, once, with `account_id` in `missing_fields` and no `scope_id`. To check it, add `account_id` to the `properties` of each resource.

**An account-scoped chain never joins facts from two accounts.** It misses a risk whose parts are in different accounts, for example:

- an organization policy, which is a fact of the management account, and a resource in a member account
- an organization trail in the logging account and a bucket in another account
- an image in a shared registry account and the workload that runs it
- a role in a development account and the production role that it can assume

Each control still reports its own finding. Only the chain is missing, and neither `near_miss_chains` nor `unchecked_chains` says that the other part may be in another account.

A chain with `scope_field` works the same way with another field, such as `network.vpc_id`. Some resources never have the field, because the others name them by ID: a knowledge base has `target_bucket_arn`, and the bucket is found by its own ARN. The chain lists the controls for such resources in `linked_by_id`, and they aren't missing anything.

A chain that fired may include an asset that is missing from the newest snapshot. `unseen_assets` names it and says when it was last seen. See [what "not seen" means](../evaluation-semantics.md#assets-missing-from-the-newest-snapshot).

With `--include-atomic`, `chain_rules` saves when each chain fires, so that a later comparison can tell a fixed chain from one whose rule changed. A chain that was renamed names its old IDs in `former_ids`. See [Saved chain rules](../contract/output.md#saved-chain-rules).

## Capabilities and Attack Path Edges

Chains carry `preconditions` and `postconditions` from a closed capability vocabulary. If chain A's postcondition matches chain B's precondition, there is a directed edge from A to B in the attack path graph.

Stave does not build this graph. The capabilities are data in the chain YAML files; external tools (NetworkX, Neo4j) can read them to derive the edges and perform path finding, centrality analysis, and visualization.

The capability vocabulary is closed (78 terms) because open vocabularies produce unmaintainable, inconsistent annotations. Every capability string is validated at chain load time.

## Browsing Chains

The catalog groups chains by family: the service prefix of the chain ID (e.g. `iam_`, `s3_`, `apigw_`). Each chain shows its compound severity and a one-line description.

```bash
# Which chains can fire on your observations, and what blocks the rest
stave plan --observations ./observations --format json | jq '.chains[]'
```

Chain definitions are YAML files in `internal/chains/`, one per chain; the
file holds the chain's severity and description.

## Rendering Chain Documentation

To publish the chain catalog in your own format, render those YAML files with
any template tool you already use, such as `jq` or a static-site generator.
Keeping the data in Stave's output and the presentation in your tool means a
new chain needs no documentation change.

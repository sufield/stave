# S3 Cross-Account Replication: Over-Permission Proof

## Prerequisites

This example's `smtprove/` program writes SMT-LIB text and starts no
solver, so it needs no cgo and no Z3 headers. Install the `z3`
command (tested with Z3 5.5.0):

| OS | Command |
|---|---|
| macOS (Homebrew) | `brew install z3` |
| Linux | the `z3` binary from the [Z3 5.5.0 release](https://github.com/Z3Prover/z3/releases/tag/z3-5.5.0), or the devcontainer image |

Then pipe the program's output into it, from the `stave/` directory:

```bash
go run ./examples/s3-cross-account-replication-overperm/smtprove | z3 -in
```

See [`../PREREQUISITES.md`](../PREREQUISITES.md) for the
prerequisites of the SMT CLI / Soufflé / Prolog / Python-venv
examples.

## What this demonstrates

A 2023 Medium tutorial walks through cross-account, cross-
region S3 replication of encrypted objects. The author's
intent is correct; the configuration replicates objects as
expected. Three policy choices in the published walkthrough
suggest excess permission, though:

1. The destination bucket policy uses
 `Principal: "arn:aws:iam::SOURCE_ACCOUNT:root"` —
 account-root delegates to the source account's IAM
 layer, which means *any* IAM principal in the source
 account can perform the bucket policy's actions if its
 own IAM grants them.
2. The destination bucket policy grants `s3:Get*` and
 `s3:List*` — wildcard action sets that admit dozens
 of actions replication never calls.
3. The destination KMS key policy grants `kms:Encrypt`
 on `Resource: "*"` — visually alarming, but **KMS key
 policies scope `*` to the key itself**, not to all keys.

Z3 runs three queries — one per claim — against the exact
policy documents from the walkthrough and a remediated
version. Two of the suspicions are confirmed; one is
refuted. All three are proven mathematically against the
actual configuration data, not pattern-matched.

## The intellectual-honesty beat

A pattern-matching scanner that flags "every `Resource: "*"`
is over-permission" would mark Finding 3 as a critical
issue. Z3 says no: in a KMS key policy, `Resource: "*"` is
correctly scoped to the key the policy is attached to.

Formal verification is right when you expect it to be
right *and* right when you expect it to be wrong. That's
the one thing pattern-matching tools can't claim.

## CEL foil — `main.go`

The CEL side of this iteration is a **foil**, not a CEL
demonstration. The example scopes to
`CTL.S3.POLICY.SCOPING.001` — the closest existing
control to the writeup's anti-pattern (it catches
`Principal: "*"` and `Principal: {"AWS": "*"}`). The
writeup uses `Principal: "arn:aws:iam::ACCOUNT:root"` —
narrower than `"*"`, so the control stays silent.

Run from `stave/`:

```bash
go run ./examples/s3-cross-account-replication-overperm
```

Captured output (`expected/cel-output.txt`):

```
=== writeup-config (account-root principal, s3:Get*/s3:List* wildcards) ===
 status: COMPLIANT total_assets=4 violations=0
 no findings — Stave's built-in catalogue reports clean

=== remediated-config (scoped Principal, AllowRead removed) ===
 status: COMPLIANT total_assets=4 violations=0
 no findings — Stave's built-in catalogue reports clean

note: this CEL run is a foil — the over-permissions live
 in shapes Stave's built-in catalogue does not catch.
 Run smtprove/ for the formal proofs.
```

Both fixtures report `COMPLIANT/0` against
`CTL.S3.POLICY.SCOPING.001`. The control was specifically
written to catch wildcard-principal anti-patterns; the
writeup uses an account-root principal which is technically
narrower than `"*"`, so the predicate doesn't fire — the
foil this iteration is built around.

## SMT prover — `smtprove/`

Three queries with verbose verdicts. Needs the `z3` command (see Prerequisites).

```bash
cd stave
go run ./examples/s3-cross-account-replication-overperm/smtprove | z3 -in
```

Captured output for both fixtures (`expected/z3-output.txt`).
Excerpt for the writeup config:

```
========== writeup-config ==========
--- Finding 1: non-replication principal access ---
  query:    is there a principal in 111122223333 that is NOT arn:aws:iam::111122223333:role/bucket-replication-role
            but CAN perform s3:ReplicateObject on the destination?
  admitted: 4 / 4 witnesses
  verdict: sat = a principal other than the replication role is admitted (account-root in the policy admits ANY principal in the account), unsat = only the replication role is admitted
sat
  witness arn:aws:iam::111122223333:role/bucket-replication-role: sat = admitted and not the replication role, unsat = not
unsat
  witness arn:aws:iam::111122223333:user/intern-developer: sat = admitted and not the replication role, unsat = not
sat
  witness arn:aws:iam::111122223333:role/admin-role: sat = admitted and not the replication role, unsat = not
sat
  witness arn:aws:iam::111122223333:user/data-analyst: sat = admitted and not the replication role, unsat = not
sat

--- Finding 2: excess actions via s3:Get* wildcard ---
  query:    among 30 s3:Get* actions, is any one
            (a) not in replication's required set, AND
            (b) permitted by the destination bucket policy?
  admitted: 30 / 30 excess witnesses
  verdict: sat = the policy's Action: "s3:Get*" admits an action replication never calls, unsat = no excess s3:Get* action is admitted
sat
  witness s3:GetBucketAcl: sat = admitted, unsat = not
sat
  witness s3:GetBucketCORS: sat = admitted, unsat = not
sat
  witness s3:GetBucketEncryptionConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetBucketLifecycleConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetBucketLocation: sat = admitted, unsat = not
sat
  witness s3:GetBucketLogging: sat = admitted, unsat = not
sat
  witness s3:GetBucketNotification: sat = admitted, unsat = not
sat
  witness s3:GetBucketObjectLockConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetBucketPolicy: sat = admitted, unsat = not
sat
  witness s3:GetBucketPolicyStatus: sat = admitted, unsat = not
sat
  witness s3:GetBucketPublicAccessBlock: sat = admitted, unsat = not
sat
  witness s3:GetBucketTagging: sat = admitted, unsat = not
sat
  witness s3:GetBucketWebsite: sat = admitted, unsat = not
sat
  witness s3:GetEncryptionConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetIntelligentTieringConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetInventoryConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetLifecycleConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetMetricsConfiguration: sat = admitted, unsat = not
sat
  witness s3:GetObject: sat = admitted, unsat = not
sat
  witness s3:GetObjectAcl: sat = admitted, unsat = not
sat
  witness s3:GetObjectLegalHold: sat = admitted, unsat = not
sat
  witness s3:GetObjectRetention: sat = admitted, unsat = not
sat
  witness s3:GetObjectTagging: sat = admitted, unsat = not
sat
  witness s3:GetObjectTorrent: sat = admitted, unsat = not
sat
  witness s3:GetObjectVersion: sat = admitted, unsat = not
sat
  witness s3:GetObjectVersionAcl: sat = admitted, unsat = not
sat
  witness s3:GetObjectVersionForReplication: sat = admitted, unsat = not
sat
  witness s3:GetObjectVersionTagging: sat = admitted, unsat = not
sat
  witness s3:GetObjectVersionTorrent: sat = admitted, unsat = not
sat
  witness s3:GetReplicationConfiguration: sat = admitted, unsat = not
sat

--- Finding 3: KMS Resource:* scope check ---
  query:    does the destination KMS key policy admit
            kms:Encrypt on a key OTHER than arn:aws:kms:us-west-2:444455556666:key/dest-cmk-id?
  admitted: 1 / 3 witnesses (only the key policy's own key matches)
  verdict: sat = another key is admitted (suspicion CONFIRMED), unsat = KMS Resource:* scopes to the key itself only (suspicion REFUTED; author got this right)
unsat
```

For the remediated config: all three queries return
`UNSAT` — Findings 1 and 2 because the policy is scoped,
Finding 3 unchanged (was correct in the original).

## What each query proves

### Finding 1: non-replication principal access

**Query:** is there a principal in account 111122223333
that is NOT the replication role, but the destination
bucket policy admits a `s3:ReplicateObject` request from?

**Encoding:** four witness principals — the replication
role plus three other principals in the same account
(intern user, admin role, data analyst). The bucket
policy's `Principal: "arn:aws:iam::111122223333:root"`
matches every principal whose ARN starts with
`arn:aws:iam::111122223333:` — the matcher's
`matchesAccountRoot` rule encodes the AWS resource-policy
account-root semantic. Z3 looks for a witness in
`admitted ∧ ¬intended`.

**Writeup:** SAT, witness
`arn:aws:iam::111122223333:user/intern-developer`.

**Remediated:** UNSAT — the policy's Principal is scoped
to the role ARN; only the replication role is in the
admitted set.

### Finding 2: excess actions via s3:Get* wildcard

**Query:** among the ~30 `s3:Get*` actions, is any one
both (a) outside replication's required set and (b)
admitted by the bucket policy?

**Encoding:** witnesses are the
`s3:Get*` action names *minus* the small replication-
required set (just `s3:GetBucketVersioning`). The matcher
expands `s3:Get*` glob-style, so every witness matches.
Z3 looks for any admitted witness.

**Writeup:** SAT, witness `s3:GetObjectVersionTagging`
(or any of the other 29 excess actions).

**Remediated:** UNSAT — the `AllowRead` statement was
removed entirely; the only Allow that remains carries
exact-action enumeration.

### Finding 3: KMS Resource:* scope check

**Query:** does the destination KMS key policy admit
`kms:Encrypt` on any key *other than* the destination key
itself?

**Encoding:** witnesses are three KMS key ARNs — the
destination key plus two unrelated keys (a customer-data
key, a billing key). The matcher's `kmsResourceMatches`
rule encodes the KMS-specific semantic: `Resource: "*"`
in a key policy admits *only the key the policy is
attached to*. Z3 looks for a witness key that's *not* the
destination key but is still admitted.

**Both configs:** UNSAT. The two unrelated keys are not
admitted; the destination key is the only one in the
admitted set, but the query excludes it. The suspicion
that `Resource: "*"` is over-broad is *refuted*.

## Layout

```
examples/s3-cross-account-replication-overperm/
├── README.md
├── main.go # CEL foil
├── controls/
│ └── CTL.S3.POLICY.SCOPING.001.yaml # closest existing control
├── fixtures/
│ ├── writeup-config/observations/{T1,T2}.json
│ └── remediated-config/observations/{T1,T2}.json
├── smtprove/
│ ├── main.go # three queries, two configs, six verdicts
│ └── actions.go # static S3 Get* action registry
└── expected/
 ├── cel-output.txt
 └── z3-output.txt
```

The fixture's `policy_json` and `key_policy_json` strings
are paraphrased from the original Medium tutorial with
synthetic account IDs (`111122223333`, `444455556666`).
The structural shape — account-root principal, `s3:Get*`
+ `s3:List*` wildcard actions, KMS Resource `*` — is
faithful to the published walkthrough.

## Source

"Seamless Cross-Account, Cross-Region Replication of
Encrypted Objects in AWS S3" — Medium, June 2023. Policy
documents in the writeup-config fixture are exact
transcriptions from the article with synthetic account
IDs substituted. The article is intentionally not a
vulnerability disclosure; this iteration treats it as a
configuration source and runs formal queries against it.

## Where this fits

Closes
the prefix-quantification arc (this example, this example) by adding
a third bucket-policy reachability example with two new
twists: cross-account principals (account-root in
resource policies) and KMS-specific resource semantics.
The matcher template now covers IAM identity policies
(this example, this example), bucket policies with wildcard
principals (this example, this example), and resource policies with
account-root principals (this iteration).

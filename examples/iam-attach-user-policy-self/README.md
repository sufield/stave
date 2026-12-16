# Example — IAM Self-Attach (Rhino Technique #1)

Demonstrates the `iam-attach-user-policy-self` pattern using
both **CEL** (`pkg/stave`) and **Z3** (the
SMT-LIB piped into `z3`), grounded in
**Rhino Security Labs' 2018 IAM privilege-escalation
catalogue** (Spencer Gietzen) — technique #1, "IAM — Attach
to user".

The bug: an IAM user has `iam:AttachUserPolicy` whose
Resource includes the user's own ARN. One API call —

```bash
aws iam attach-user-policy \
 --user-name self \
 --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

— makes the user admin. No other permission, no exploit, no
social step. This is the cleanest one-step privesc in
Rhino's catalogue and remains the simplest IAM bug to ship
to production by mistake.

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
go run ./examples/iam-attach-user-policy-self/smtprove | z3 -in
```

See [`../PREREQUISITES.md`](../PREREQUISITES.md) for the
prerequisites of the SMT CLI / Soufflé / Prolog / Python-venv
examples.

## Two binaries, two questions

```
examples/iam-attach-user-policy-self/
├── README.md
├── main.go # CEL: does the unsafe predicate hold?
├── controls/
│ └── CTL.IAM.ESCALATE.ATTACHUSERPOLICY.001.yaml
├── fixtures/
│ ├── before/observations/{T1,T2}.json # iam:AttachUserPolicy on self
│ └── after/observations/{T1,T2}.json # AttachUserPolicy removed
├── smtprove/
│ └── main.go # Z3: which managed policy makes the user admin?
└── expected/
 ├── before-output.txt
 ├── after-output.txt
 ├── z3-before-output.txt
 └── z3-after-output.txt
```

`smtprove/` writes SMT-LIB text and starts no solver, so it is part
of Stave's Go module and builds with `CGO_ENABLED=0`; the solver runs
only on the other end of the pipe.

## CEL side

From `stave/`:

```bash
go run ./examples/iam-attach-user-policy-self # both phases
go run ./examples/iam-attach-user-policy-self before # vulnerable only
go run ./examples/iam-attach-user-policy-self after # remediated only
```

Captured output:

```
=== before (self-attach allowed) ===
 status: NON_COMPLIANT total_assets=1 violations=1
 CTL.IAM.ESCALATE.ATTACHUSERPOLICY.001 fired on 1 asset(s):
 - arn:aws:iam::111122223333:user/eve severity=critical exposure_score=100.00
 assertion: fires=true (expected) ✓

=== after (self-attach removed) ===
 status: COMPLIANT total_assets=1 violations=0
 CTL.IAM.ESCALATE.ATTACHUSERPOLICY.001: no findings
 assertion: fires=false (expected) ✓
```

Severity is `critical`, exposure score 100 — this is the
highest the engine can produce on a single control, because
the unsafe state is *one API call away from full account
admin*. There is no graduated risk; either the user can
self-attach an admin policy or it cannot.

## Z3 side

Needs the `z3` command (see Prerequisites).

```bash
cd stave
go run ./examples/iam-attach-user-policy-self/smtprove before | z3 -in
go run ./examples/iam-attach-user-policy-self/smtprove after | z3 -in
```

Captured output for `before`:

```
=== before (self-attach allowed) ===
  user: arn:aws:iam::111122223333:user/eve
  policy statements: 2
    [0] Effect=Allow Action=[iam:GetUser iam:ListAttachedUserPolicies] Resource=arn:aws:iam::111122223333:user/eve
    [1] Effect=Allow Action=iam:AttachUserPolicy Resource=arn:aws:iam::111122223333:user/eve
  iam:AttachUserPolicy on self admitted: true
  dangerous witnesses: [arn:aws:iam::aws:policy/AdministratorAccess arn:aws:iam::aws:policy/IAMFullAccess arn:aws:iam::aws:policy/PowerUserAccess]
  verdict: sat = an admin-granting policy is attachable, unsat = no admin-granting policy is attachable
sat
```

Z3 answers sat, and the per-candidate queries name the managed
policy whose attachment makes the user admin —
`arn:aws:iam::aws:policy/AdministratorAccess`. The article
quotes this verbatim as the demonstrated breach.

For `after`:

```
=== after  (self-attach removed) ===
  user: arn:aws:iam::111122223333:user/eve
  policy statements: 1
    [0] Effect=Allow Action=[iam:GetUser iam:ListAttachedUserPolicies iam:ChangePassword] Resource=arn:aws:iam::111122223333:user/eve
  iam:AttachUserPolicy on self admitted: false
  dangerous witnesses: [arn:aws:iam::aws:policy/AdministratorAccess arn:aws:iam::aws:policy/IAMFullAccess arn:aws:iam::aws:policy/PowerUserAccess]
  verdict: sat = an admin-granting policy is attachable, unsat = no admin-granting policy is attachable
unsat
```

UNSAT — `iam:AttachUserPolicy` is gone, so no managed
policy can be attached, so no admin-granting policy is
reachable.

## What the Z3 program does

The fixture observation carries the user's attached policy
statements under
`properties.identity.policies.attached_policies`. The Z3
program:

1. Reads each statement's Action and Resource.
2. Decides whether `iam:AttachUserPolicy` with the user's
 own ARN is admitted (`*` action, `iam:*`, or exact
 action match; `*`, `arn/*`, or exact resource match).
3. Encodes a finite witness set of AWS-managed policies:
 ```
 0 = ReadOnlyAccess intended (no privesc)
 1 = AdministratorAccess DANGEROUS
 2 = IAMFullAccess DANGEROUS
 3 = PowerUserAccess DANGEROUS
 ```
4. Asks Z3 to find a policy that is admittable AND
 dangerous AND not intended.

The clever part: when self-attach is admitted, *every*
managed policy is admittable (the user can attach
anything). Z3's contribution is finding the specific
dangerous one that was hiding in the catalogue.

## Modelling note: scope of the witness set

This program models a small finite catalogue of
admin-granting AWS managed policies. A production analyser
would parse the actual managed-policy documents and check
which grant admin (any policy with `Action: *` /
`Resource: *`, or any policy that grants
`iam:CreatePolicyVersion` / `iam:AttachRolePolicy`, etc.).

The catalogue here is the demonstration surface. The
*encoding pattern* — admit set parameterised on a Go-side
matcher, dangerous set hard-coded, intended set named —
generalises to any IAM privesc technique without changing
the Z3 mechanics.

## Reusing the matcher

The `actionMatches` and `resourceMatches` functions in this
program are byte-identical to the ones in
`iam-overpermission-wildcard/smtprove/main.go`. Both
implement the same minimal IAM matcher; future IAM
examples (`iam-non-effective-privilege`,
`iam-passrole-createfunction`) can copy them unchanged.

A future refactor could lift this matcher into a shared
helper module, but at six controls per matcher and
two IAM examples shipped, copy-paste is cheaper than
introducing a new module dependency.

## Where this fits

Phase C is the article in `channels/devto/`, which uses the
SAT model output as the demonstrated breach path: "the
specific managed policy whose attachment makes Eve admin
is `AdministratorAccess`."

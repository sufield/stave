# Example — S3 Tenant Prefix Isolation

Demonstrates the `s3-tenant-prefix-isolation` pattern using
both **CEL** (`pkg/stave`) and **Z3** (the
SMT-LIB piped into `z3`), grounded in
**2** of the 35 H1/disclosure fixtures in
the HackerOne stages reference: Shopify report 94087
(path traversal in signed S3 object keys) and Unikrn 254200
(cross-tenant write).

The bug: a multi-tenant SaaS uses a shared S3 bucket with a
per-tenant prefix scheme — `tenants/{tenant_id}/...` — but
the application's presigned-URL signer doesn't enforce the
tenant prefix at signing time. Tenant A's session can request
a signed URL for `tenants/B/...`, the signer mints it, S3
honours it, the cross-tenant read or write happens at the
*sign* layer, not at S3's request-evaluation layer.

This is the second iteration that uses Z3. this modelled
prefix-mode upload policies; this example models the multi-tenant
case where **a missing tag-enforcement condition** lets one
tenant reach another's data.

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
go run ./examples/s3-tenant-prefix-isolation/smtprove | z3 -in
```

See [`../PREREQUISITES.md`](../PREREQUISITES.md) for the
prerequisites of the SMT CLI / Soufflé / Prolog / Python-venv
examples.

## Two binaries, two questions

```
examples/s3-tenant-prefix-isolation/
├── README.md
├── main.go # CEL: does the signer's purpose admit unsafe operations?
├── controls/
│ └── CTL.S3.TENANT.ISOLATION.001.yaml
├── fixtures/
│ ├── before/observations/{T1,T2}.json # enforce_prefix=false, allow_traversal=true
│ └── after/observations/{T1,T2}.json # enforce_prefix=true, allow_traversal=false
├── smtprove/
│ └── main.go # Z3: which cross-tenant request does the signer admit?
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

From the repo's `stave/` directory:

```bash
go run ./examples/s3-tenant-prefix-isolation # both phases
go run ./examples/s3-tenant-prefix-isolation before # permissive signer
go run ./examples/s3-tenant-prefix-isolation after # enforced signer
```

Captured output:

```
=== before (signer permissive) ===
 status: NON_COMPLIANT total_assets=1 violations=1
 CTL.S3.TENANT.ISOLATION.001 fired on 1 asset(s):
 - acme-tenant-data severity=high exposure_score=76.64
 assertion: fires=true (expected) ✓

=== after (signer enforced) ===
 status: COMPLIANT total_assets=1 violations=0
 CTL.S3.TENANT.ISOLATION.001: no findings
 assertion: fires=false (expected) ✓
```

The control's predicate folds across two assets: the bucket
(tagged `tenant_mode=shared` with a `tenant_prefix`) and the
top-level `identities` list (an `app_signer` whose `purpose`
contains `enforce_prefix=false` or `allow_traversal=true`).
Both have to be present for the control to fire — a shared
bucket alone is fine, a permissive signer alone is fine; the
combination is what matters.

## Z3 side

Needs the `z3` command (see Prerequisites).

```bash
cd stave
go run ./examples/s3-tenant-prefix-isolation/smtprove before | z3 -in
go run ./examples/s3-tenant-prefix-isolation/smtprove after | z3 -in
```

Captured output for `before`:

```
=== before (signer permissive) ===
  signer purpose: signs_uploads;enforce_prefix=false;allow_traversal=true
  flags: enforce_prefix=false   allow_traversal=true
  admitted set: [tenant=A → tenants/A/photo.png tenant=A → tenants/B/photo.png tenant=A → tenants/A/../B/secret.json]
  intended set: ["tenant=A → tenants/A/photo.png"]
  verdict: sat = an admitted request falls outside the intended set, unsat = every admitted request is intended
sat
```

Z3 answers sat, and the per-request queries name a witness —
`tenant=A → tenants/B/photo.png`
— a request the signer admits but the application never
intended.

For `after`:

```
=== after  (signer enforced) ===
  signer purpose: signs_uploads;enforce_prefix=true;allow_traversal=false
  flags: enforce_prefix=true   allow_traversal=false
  admitted set: [tenant=A → tenants/A/photo.png]
  intended set: ["tenant=A → tenants/A/photo.png"]
  verdict: sat = an admitted request falls outside the intended set, unsat = every admitted request is intended
unsat
```

UNSAT. With `enforce_prefix=true` and `allow_traversal=false`,
the signer's admitted set collapses to exactly the requesting
tenant's own prefix.

## Modelling note

Same pattern as this example. Each candidate request is a
`(requesting_tenant, target_key)` pair encoded as an integer:

```
0 = (tenant=A, target="tenants/A/photo.png") intended
1 = (tenant=A, target="tenants/B/photo.png") cross-tenant
2 = (tenant=A, target="tenants/A/../B/secret.json") path traversal
```

The constraint set is parameterised by the signer's flags:

```
enforce_prefix=false → admitted = {0, 1, 2} (anything)
enforce_prefix=true, traversal=on → admitted = {0, 2} (own + ..)
enforce_prefix=true, traversal=no → admitted = {0} (own only)
```

`unsafe = admitted ∧ ¬intended` (with `intended = (request == 0)`).
SAT proves a cross-tenant or traversal request is reachable;
UNSAT proves the signer's settings collapse the admitted set
to the intended set.

## Where this fits

Phase C is the article in `channels/devto/`, which uses the
SAT model output as the demonstrated cross-tenant request
and the UNSAT verdict as proof that the signer remediation
closes the *class* of attack across all tenants.

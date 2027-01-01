# compliance-evidence

Converts the output of `stave apply` into compliance evidence packets
mapped to regulatory controls. The auditor doesn't read findings JSON;
they read this.

## What this answers

Which requirements of SOC 2 or HIPAA does this configuration fail,
which can't be decided because data is missing, and which did nothing
check?

| File | Audience | Content |
|---|---|---|
| `evidence-packet.md` | external auditor | per-control evidence chain (status, findings, number of failed, undecided, passed and not evaluated Stave controls) |
| `control-matrix.csv` | GRC / spreadsheet workflows | one row per regulatory control, ready for import into ServiceNow GRC, AuditBoard, etc. |
| `executive-summary.md` | board / CISO | compliance posture percentage + the requirements that aren't met, and why + methodology paragraph |

## How the mapping is derived

Each Stave control already declares its compliance metadata:

```yaml
# controls/cognito/idpool/CTL.COGNITO.IDPOOL.UNAUTH.S3.001.yaml
compliance:
 cis_aws_v3.0: "1.16"
 soc2: "CC6.1, CC6.3, CC6.6"
 nist_800_53_r5: "AC-3, AC-4, AC-6, IA-2"
 pci_dss_v4.0: "7.1, 7.2"
 hipaa: "164.308(a)(4)(ii)(B), 164.312(a)(1)"
 iso_27001_2022: "A.5.15, A.8.2"
 ...
```

The generator scans the entire control catalog at run time,
splits each comma-separated metadata string, and builds an
inverted index: `regulatory_control_id → [stave_control_id, ...]`.
A new Stave control that declares `compliance.soc2: "CC6.1"`
**automatically** contributes to CC6.1's evidence stream — no
manual update to this directory is required.

The framework YAMLs in `frameworks/` only carry the regulatory
control titles + descriptions. They do **not** hand-curate
which Stave controls map to which regulatory ID — that would
duplicate the metadata that already lives in the catalog.

## Run

```bash
cd stave
make build
bash examples/compliance-evidence/run.sh
```

The generator needs PyYAML. If `python3` doesn't have it, `run.sh` uses
`uv` to provide it. The script fails if a verdict differs from `expected/`.

`stave apply` needs two options here:

- `--include-atomic`: without it, the output leaves findings out, and the
 generator stops with an error.
- `--trace FILE`: the list of the controls that were evaluated. Without it, a
 control that applies to nothing would look like a passed one.

## How a requirement gets its verdict

| Verdict | When |
|---|---|
| `non_compliant` | at least one mapped Stave control failed |
| `undecided` | none failed, but at least one lacks data in the snapshot |
| `within_limit` | none failed or is undecided, but a resource is unsafe and still inside a control's time limit |
| `compliant` | at least one passed, and none failed, is undecided or is within its time limit |
| `not_evaluated` | no mapped control applies to a resource in the snapshot |
| `no_control` | no Stave control maps to the requirement |

Only `compliant` counts as met. Marker controls record facts about a
resource, so they don't count as evidence.

## Verdicts (in `expected/`)

| Snapshot | Framework | Compliant | Non-compliant | Undecided | Not evaluated | No control |
|---|---|---:|---:|---:|---:|---:|
| Cognito writeup | SOC 2 | 0 | 1 | 10 | 11 | 0 |
| Cognito remediated | SOC 2 | 0 | 0 | 11 | 11 | 0 |
| Cognito writeup | HIPAA | 0 | 1 | 3 | 5 | 3 |
| Cognito remediated | HIPAA | 0 | 0 | 4 | 5 | 3 |
| HIPAA bucket | HIPAA | 0 | 5 | 1 | 3 | 3 |
| The same bucket, only name and kind collected | HIPAA | 0 | 0 | 6 | 3 | 3 |

- **Cognito writeup → remediated**: CC6.1 and 164.312(d) no longer
 fail. They are undecided, not compliant: the snapshots hold only the fields
 that the attack needs, and other mapped controls lack theirs.
- **HIPAA bucket**: a real failing account. Access control, encryption at
 rest and in transit, audit logging and integrity all fail.
- **Only name and kind**: missing data never makes a requirement compliant.

`run.sh` compares the verdicts only. The number of mapped controls in the
packets changes with the catalog.

## Adding a regulatory framework

1. Drop a new YAML at `frameworks/<basename>.yaml` with
 `framework`, `version`, `metadata_field`, and a `controls:`
 map of regulatory IDs → titles + descriptions,
 and a `scope` line that says what the report covers.
2. The `metadata_field` value is the key under each Stave
 control's `compliance:` block (e.g. `soc2`, `hipaa`,
 `nist_800_53_r5`, `pci_dss_v4.0`).
3. Re-run `bash run.sh` — the inverted index rebuilds
 automatically. To check its verdicts, add a `run_one` line and an
 `expected/` folder.

For the supplied frameworks, mappings depend purely on what
Stave controls declare. To improve coverage:

- Add the regulatory metadata to controls that lack it (the
 `compliance:` block is freely extensible).
- Add new controls under `stave/controls/...` — they enter
 the index at the next run.

## What this is not

- **Not a replacement for the auditor.** The evidence
 *supports* the audit — it provides the reasoning chain the
 auditor would otherwise verify manually. The auditor still
 signs off, still asks questions, still validates that the
 evidence presented is consistent with the actual deployment.

- **Not a complete framework mapping.** The HIPAA list has every
 paragraph of 45 CFR 164.312, the technical safeguards, and nothing
 else of HIPAA. The SOC 2 list has the criteria that a Stave control
 maps to. A test fails if a control maps to one that a list lacks.

- **Not a new analysis.** The generator translates the output of
 `stave apply` into a regulatory-control vocabulary.

- **Not a fact-of-record system.** Treat the output as audit
 *evidence*, not audit *truth*. The findings are the truth; this
 translator chooses one regulatory-control vocabulary to render them in.

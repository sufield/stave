# Use Assessment Templates

Templates bundle controls, chains, and parameters into a ready-to-run
assessment. Instead of assembling flags manually, pick a template.

## Find the right template

```bash
# See which templates fit your snapshot, ranked
stave recommend --snapshot examples/s3-public-read-policy/fixtures/before/observations/
```

The table below lists the built-in templates.

## Built-in templates

| Template | Job |
|----------|-----|
| `critical-findings` | Surface critical/high findings for whatever services appear |
| `independent-audit` | Broad-scope audit across all services |
| `m-and-a-diligence` | Due-diligence posture snapshot for acquisitions |
| `breach-reconstruction` | Timeline reconstruction after a security incident |
| `bucket-hijacking-assessment` | Router-to-S3 destination binding evaluation |

## Run a template

`stave template init <template>` writes the template's parameters to
`./stave-values.yaml`. `critical-findings` needs no parameters
(`severity_threshold` defaults to `high`); the other four require
`target_accounts`:

```bash
# doctest:skip — creates stave-values.yaml in working tree
stave template init critical-findings

# Override a parameter
stave template init critical-findings --param severity_threshold=critical

# Templates with a required parameter
stave template init independent-audit --param target_accounts=123456789012
```

No command runs an assessment from `stave-values.yaml` yet: `stave apply`
has no `--values` flag, although `template init` prints one.

## Custom templates

```bash
# doctest:skip — creates files in working tree
# Scaffold a new template
stave template new my-org-assessment

# Fork a built-in for customization
stave template eject critical-findings
```

```bash
# doctest:skip — requires template fixture files
# Verify a template
stave template verify my-org-assessment
```

See [`templates/README.md`](../../internal/templates/README.md) for template structure.

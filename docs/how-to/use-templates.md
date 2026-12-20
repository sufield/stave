# Use Assessment Templates

Templates bundle controls, chains, and parameters into a ready-to-run
assessment. Instead of assembling flags manually, pick a template.

## Find the right template

```bash
# See which templates fit your snapshot, ranked
stave-author recommend --snapshot examples/s3-public-read-policy/fixtures/before/observations/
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

## Use a template

No command runs an assessment from a template yet: `stave apply` has no
template flag. `stave-author recommend` suggests a template for a snapshot, and
`stave-author template eject <template>` copies one to `./stave-templates/<name>`
so you can read or change it:

```bash
# doctest:skip — creates files in working tree
stave-author template eject critical-findings
```

`eject` refuses to write into a directory that already exists, so it
never overwrites an earlier copy you edited.

## Custom templates

```bash
# doctest:skip — creates files in working tree
# Scaffold a new template
stave-author template new my-org-assessment

# Fork a built-in for customization
stave-author template eject critical-findings
```

```bash
# doctest:skip — requires template fixture files
# Verify a template
stave-author template verify my-org-assessment
```

See [`templates/README.md`](../../internal/templates/README.md) for template structure.

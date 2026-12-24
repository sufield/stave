# Use Packs

Packs are scoped control bundles — a subset of the catalog grouped by
service, standard, or use case. Use them to evaluate just what matters.

## List available packs

```bash
stave plan --packs
stave plan --pack entropy   # the data the pack needs
```

## Run with a pack

```bash
stave apply --pack entropy --observations testdata/e2e/e2e-h1-dod-2083771/observations
stave apply --pack quick --observations testdata/e2e/e2e-h1-aws-3022516/observations
```

A pack only checks the asset types its controls cover. If no control in the
pack reads an asset's configuration, `stave apply` lists the asset under
`unevaluated_assets` and exits 5 instead of 0, because a clean result would
say nothing about it.

Use `stave plan --packs` to see all available packs.

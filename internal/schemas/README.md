# Schemas

JSON Schema definitions for Stave's data formats. Each schema is
embedded into the binary at build time and used for runtime validation.

## Schema Registry

| Schema | Path | Purpose | When Used |
|--------|------|---------|-----------|
| `control.v1` | `control/v1/control.schema.json` | Control definition YAML structure | `stave lint --type control`, control loading |
| `observation.v1` | `observation/v1/observation.schema.json` | Observation snapshot structure (`obs.v0.1`) | `stave lint --type observation`, snapshot ingest |
| Asset-type sub-schemas | `observation/v1/asset-types/*.json` | Per-asset-type property validation (109 types) | Referenced via `$ref` from the observation schema during ingest |
| `finding.v1` | `finding/v1/finding.schema.json` | Individual finding structure | Each entry of `findings` and `marker_findings` in `out.v0.1`, by `$ref: urn:stave:schema:finding:v1` |
| `output.v1` | `output/v1/output.schema.json` | Evaluation output envelope (`out.v0.1`); see [docs/contract/output.md](../../docs/contract/output.md) | `stave apply` JSON output validation, assessment/attestation payloads, `stave ci` input checks |
| `diagnose.v1` | `diagnose/v1/diagnose.schema.json` | Diagnostic report structure | `stave diagnose --format json` output validation |

## How Schemas Are Used

1. **Source of truth**: this directory (`internal/schemas/`) holds the canonical definitions.
2. **Embed**: `embed.go` here compiles them into the binary with `//go:embed`;
   `internal/contracts/schema` serves them under `embedded/<kind>/<version>/`.
3. **Validate**: The schema registry (`internal/contracts/schema/load.go`) resolves
   kind + version to the embedded file; the validator runs JSON Schema validation
   against it at runtime. A schema that `$ref`s another kind by `$id` lists it in
   `referencedKinds` in `internal/contracts/validator/schema.go`.
4. **Contract test**: `internal/adapters/output/dto/schema_contract_test.go`
   fails when the output DTO emits a field the output schema does not declare.
   `dispatch_test.go` here fails when an `asset-types/` schema is not listed in
   the observation schema's `allOf` dispatch, so every shipped schema applies.
   The published schemas accept unknown fields, so readers do not break on
   newer documents.

## Versioning

All schemas currently use `v1` (mapped to `kernel.RegistryLayoutStandard`
internally). Adding a new version requires a new directory
(`<kind>/v2/`) and a registry entry in `load.go`.

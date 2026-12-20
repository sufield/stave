package stave

import "github.com/sufield/stave/internal/core/kernel"

// ObservationSchemaVersion is the schema_version string that observation
// snapshot files carry (obs.v0.1). Re-exported from the kernel so code
// that writes snapshots can reference the canonical value without
// importing internal/.
const ObservationSchemaVersion = string(kernel.SchemaObservation)

// ControlSchemaVersion is the dsl_version string that control YAML files
// declare ("ctrl.v1").
//
// Callers: outside this repository, in controls-lint.
// Used by: stave-utils.
const ControlSchemaVersion = string(kernel.SchemaControl)

// ContractSchemaEntry names one wire-format schema and its version.
// Used by: stave-collect.
type ContractSchemaEntry struct {
	Name   string `json:"name"`
	Schema string `json:"schema"`
}

// ContractSchemaGroup is one category of schemas.
type ContractSchemaGroup struct {
	Name    string                `json:"name"`
	Entries []ContractSchemaEntry `json:"entries"`
}

// ContractSchemas lists every wire-format contract schema this version
// of Stave reads or writes, grouped by category.
// Used by: stave-collect.
func ContractSchemas() []ContractSchemaGroup {
	e := func(name string, v kernel.Schema) ContractSchemaEntry {
		return ContractSchemaEntry{Name: name, Schema: v.String()}
	}
	return []ContractSchemaGroup{
		{"Data Contracts", []ContractSchemaEntry{
			e("control", kernel.SchemaControl),
			e("observation", kernel.SchemaObservation),
			e("output", kernel.SchemaOutput),
		}},
		{"Diagnostic Contracts", []ContractSchemaEntry{
			e("diagnose", kernel.SchemaDiagnose),
			e("diff", kernel.SchemaDiff),
		}},
		{"Command Output Contracts", []ContractSchemaEntry{
			e("baseline", kernel.SchemaBaseline),
			e("ci_diff", kernel.SchemaCIDiff),
			e("fix_loop", kernel.SchemaFixLoop),
			e("gate", kernel.SchemaGate),
			e("snapshot_archive", kernel.SchemaSnapshotArchive),
			e("snapshot_plan", kernel.SchemaSnapshotPlan),
			e("snapshot_quality", kernel.SchemaSnapshotQuality),
			e("lint", kernel.SchemaLint),
		}},
		{"Artifact Contracts", []ContractSchemaEntry{
			e("bug_report", kernel.SchemaBugReport),
			e("control_crosswalk_resolution", kernel.SchemaCrosswalkResolution),
			e("security_audit", kernel.SchemaSecurityAudit),
			e("security_audit_artifacts", kernel.SchemaSecurityAuditArtifacts),
			e("security_audit_run_manifest", kernel.SchemaSecurityAuditRunManifest),
		}},
	}
}

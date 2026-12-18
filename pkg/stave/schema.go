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
const ControlSchemaVersion = string(kernel.SchemaControl)

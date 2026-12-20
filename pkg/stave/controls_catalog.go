package stave

import (
	"fmt"
	"io/fs"

	"github.com/sufield/stave/internal/collectorcontract"
	"github.com/sufield/stave/internal/controldata"
	policy "github.com/sufield/stave/internal/core/controldef"
)

// ControlDefinition is one control from a catalog: its ID, metadata and
// unsafe predicate.
// Used by: stave-author, stave-utils.
type ControlDefinition = policy.ControlDefinition

// UnsafePredicate is a control's predicate: rules combined with any/all.
// Used by: stave-utils.
type UnsafePredicate = policy.UnsafePredicate

// PredicateRule is one rule of an unsafe predicate: a field check, or a
// nested any/all group.
// Used by: stave-utils.
type PredicateRule = policy.PredicateRule

// BuiltinControls returns every control in the catalog embedded in the
// binary, with predicate aliases resolved.
//
// Callers: outside this repository, in compliance-diff, genassetschemas, proofclass, quarterly, triage.
// Used by: stave-author, stave-utils.
func BuiltinControls() ([]ControlDefinition, error) {
	return builtinControls()
}

// BuiltinControlsFS returns the control YAML files embedded in the
// binary. Paths start with "embedded/", then the service folder, for
// example embedded/s3/encrypt/CTL.S3.ENCRYPT.001.yaml.
//
// Callers: outside this repository, in csl, quarterly.
// Used by: stave-utils.
func BuiltinControlsFS() fs.FS {
	return controldata.FS
}

// CollectorContract is the collector contract: every observation field
// a control may read, with its type and postcondition.
type CollectorContract = collectorcontract.Contract

// CollectorContractEntry is one field of the collector contract.
type CollectorContractEntry = collectorcontract.Entry

// LoadCollectorContract parses the collector contract embedded in the
// binary.
//
// Callers: outside this repository, in csl.
// Used by: stave-utils.
func LoadCollectorContract() (*CollectorContract, error) {
	c, err := collectorcontract.Load()
	if err != nil {
		return nil, fmt.Errorf("load collector contract: %w", err)
	}
	return c, nil
}

package validation

import (
	"slices"
	"strings"
	"time"

	schemas "github.com/sufield/stave/internal/contracts/schema"
	"github.com/sufield/stave/internal/core/kernel"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
)

// Input holds loaded models and runtime options for validation processing.
type Input struct {
	Controls          []policy.ControlDefinition
	Snapshots         []asset.Snapshot
	MaxUnsafeDuration time.Duration
	EvalTimeRaw       time.Time
	PredicateParser   policy.PredicateParser
	PredicateEval     policy.PredicateEval
	// BuiltinControls marks Controls as the embedded catalog. The
	// never-matches check is skipped for it: that check helps an author
	// spot a wrong predicate path, and against a real snapshot most
	// built-in controls correctly match nothing.
	BuiltinControls bool
	// IsBuiltin, when set, marks the built-in controls of a merged set;
	// the never-matches check skips them for the same reason.
	IsBuiltin func(kernel.ControlID) bool
}

// Summary provides counts over loaded models.
type Summary struct {
	ControlsLoaded             int
	SnapshotsLoaded            int
	AssetObservationsLoaded    int
	IdentityObservationsLoaded int
	ControlsOnly               bool // observations were not checked (lint --in DIR)
}

// Report contains validation issues plus computed summary counts.
type Report struct {
	Diagnostics *diag.Assessment
	Summary     Summary
}

// Valid returns true if there are no error diagnostics.
func (r *Report) Valid() bool {
	return !r.ensureDiagnostics().Failed()
}

// HasWarnings returns true if there are warning diagnostics.
func (r *Report) HasWarnings() bool {
	return r.ensureDiagnostics().HasWarnings()
}

// ExitError returns the sentinel error a CLI handler should bubble
// up given this report and the strict flag: errors fail; warnings fail
// only with strict, as --strict's help promises. Returns nil for a clean
// report or one with only warnings.
//
// nil receiver is treated as "no report yet" → ErrValidationFailed
// so a degenerate caller surfaces the misuse instead of silently
// reporting success.
func (r *Report) ExitError(strict bool) error {
	if r == nil || !r.Valid() {
		return contracts.ErrValidationFailed
	}
	if r.HasWarnings() && strict {
		return contracts.ErrValidationFailed
	}
	return nil
}

func (r *Report) ensureDiagnostics() *diag.Assessment {
	if r == nil {
		return diag.NewAssessment()
	}
	if r.Diagnostics == nil {
		r.Diagnostics = diag.NewAssessment()
	}
	return r.Diagnostics
}

// ValidateLoaded runs domain validation over already-loaded inputs.
func ValidateLoaded(input Input) Report {
	summary := Summary{
		ControlsLoaded:  len(input.Controls),
		SnapshotsLoaded: len(input.Snapshots),
	}
	for _, snap := range input.Snapshots {
		summary.AssetObservationsLoaded += len(snap.Assets)
		summary.IdentityObservationsLoaded += len(snap.Identities)
	}

	issues := diag.NewAssessment()

	// 1. Validate controls.
	if len(input.Controls) == 0 {
		issues.Record(diag.NewFinding(diag.RuleNoControls).
			Warning().
			Remediation("Add control YAML files to the directory").
			Build())
	} else {
		for i := range input.Controls {
			issues.RecordAll(input.Controls[i].Validate())
		}
	}

	// 2. Validate snapshots.
	issues.RecordAll(asset.Snapshots(input.Snapshots).ValidateAll(input.EvalTimeRaw, input.MaxUnsafeDuration))

	issues.RecordAll(unlistedKinds(input.Snapshots))

	// 3. Cross-model consistency checks.
	if len(input.Controls) > 0 && len(input.Snapshots) > 0 && !input.BuiltinControls {
		checked := input.Controls
		if input.IsBuiltin != nil {
			checked = slices.DeleteFunc(slices.Clone(checked), func(c policy.ControlDefinition) bool { return input.IsBuiltin(c.ID) })
		}
		issues.RecordAll(policy.CheckEffectiveness(checked, input.Snapshots, input.PredicateEval))
	}

	if len(input.Controls) > 0 {
		byKind := policy.AssetTypesByKind(input.Controls, input.Snapshots)
		for _, t := range policy.UnknownAssetTypes(input.Controls, input.Snapshots) {
			fix := "Correct the asset type in the snapshot, or add a control for this type"
			if hint := schemas.AssetTypeHint(string(t), byKind[t]); hint != "" {
				fix = hint + " " + fix
			}
			issues.Record(diag.NewFinding(diag.RuleUnknownAssetType).
				Warning().
				Message("No control applies to this asset type, so its assets are not evaluated").
				Remediation(fix).
				Attribute("asset_type", string(t)).
				Build())
		}
	}

	return Report{
		Diagnostics: issues,
		Summary:     summary,
	}
}

// unlistedKinds warns, once for each asset, about a kind that the list of asset
// types doesn't allow.
func unlistedKinds(snapshots []asset.Snapshot) []diag.Finding {
	var out []diag.Finding
	seen := map[[3]string]bool{}
	for i := range snapshots {
		for j := range snapshots[i].Assets {
			a := &snapshots[i].Assets[j]
			for _, k := range a.UnlistedKinds {
				key := [3]string{string(a.ID), k.Field, k.Value}
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, diag.NewFinding(diag.RuleUnlistedAssetKind).
					Warning().
					Message("No control asks for this kind, so the controls that depend on it are undecided for this asset").
					Remediation("Write "+strings.Join(k.Expected, " or ")+" in "+k.Field+", or correct the asset type").
					Attribute("asset_id", string(a.ID)).
					Attribute("asset_type", string(a.Type)).
					Attribute("field", k.Field).
					Attribute("value", k.Value).
					Build())
			}
		}
	}
	return out
}

package validatecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	appeval "github.com/sufield/stave/internal/app/eval"
	appvalidation "github.com/sufield/stave/internal/app/validation"
	"github.com/sufield/stave/internal/collectorcontract"
	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/controlcheck"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/evaluation/derive"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/platform/crypto"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/platform/providers/aws/iam"
	"github.com/sufield/stave/internal/schemas"
)

// checkLookups wires the control checks to the collector contract, the
// asset-type schemas and the engine. LintControl adds the built-in control.
var checkLookups = sync.OnceValues(func() (controlcheck.Lookups, error) {
	contractType, err := ctlyaml.ContractFieldType()
	if err != nil {
		return controlcheck.Lookups{}, fmt.Errorf("control checks: %w", err)
	}
	eval, err := stavecel.NewPredicateEval()
	if err != nil {
		return controlcheck.Lookups{}, fmt.Errorf("init CEL evaluator: %w", err)
	}
	return controlcheck.Lookups{
		ContractType: contractType,
		AssetField:   schemas.AssetField,
		FieldPaths:   schemas.AssetFieldPaths,
		Verdict:      testVerdict(eval),
	}, nil
})

// testVerdict evaluates one embedded test case the way stave apply does:
// the fixture goes through the observation loader (schema check, and the
// "true"/"false" string coercion), the IAM chain enricher, the derived
// fields and the engine, over two snapshots an hour apart.
func testVerdict(eval policy.PredicateEval) func(*policy.ControlDefinition, policy.ControlTest) (string, error) {
	loader := observations.NewObservationLoader()
	return func(ctl *policy.ControlDefinition, tc policy.ControlTest) (string, error) {
		t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		id := tc.Asset.AssetID
		if id == "" {
			id = "test-asset"
		}
		snaps := make([]asset.Snapshot, 0, 2)
		for i := range 2 {
			doc, err := json.Marshal(map[string]any{
				"schema_version": kernel.SchemaObservation,
				"captured_at":    t0.Add(time.Duration(i) * time.Hour).Format(time.RFC3339),
				"assets": []any{map[string]any{
					"id": id, "type": tc.Asset.AssetType, "vendor": tc.Asset.Vendor, "properties": tc.Asset.Properties,
				}},
			})
			if err != nil {
				return "", fmt.Errorf("encode fixture: %w", err)
			}
			s, err := loader.LoadSnapshotFromReader(context.Background(), bytes.NewReader(doc), "test fixture")
			if err != nil {
				return "", err //nolint:wrapcheck // reported as the verdict
			}
			iam.NewChainPropertyEnricher().EnrichSnapshot(&s)
			snaps = append(snaps, s)
		}
		if ctl.Type == policy.TypeMarker {
			// A marker control records a fact and never yields a violation
			// on its own, so its VIOLATION test means "the predicate
			// matched": check the predicate for this type only.
			last := derive.Pipeline(snaps)[1]
			matched, err := eval(ctl, last.Assets[0], last.Identities)
			switch {
			case err != nil:
				return controlcheck.Inconclusive, nil //nolint:nilerr // an unevaluable predicate is the INCONCLUSIVE verdict
			case matched:
				return controlcheck.Violation, nil
			}
			return controlcheck.Pass, nil
		}
		rep, err := appeval.EvaluateLoaded(context.Background(), appeval.EvaluationRequest{
			Controls:        []policy.ControlDefinition{*ctl},
			Snapshots:       snaps,
			Clock:           ports.FixedClock(t0.Add(time.Hour)),
			Hasher:          crypto.NewHasher(),
			PredicateParser: ctlyaml.ParsePredicate,
			CELEvaluator:    eval,
		})
		if err != nil {
			return "", fmt.Errorf("evaluate: %w", err)
		}
		fired := slices.Concat(rep.Findings, rep.MarkerFindings)
		for i := range fired {
			if fired[i].ControlID == ctl.ID {
				return controlcheck.Violation, nil
			}
		}
		for i := range rep.IndeterminateFindings {
			if rep.IndeterminateFindings[i].ControlID == ctl.ID {
				return controlcheck.Inconclusive, nil
			}
		}
		return controlcheck.Pass, nil
	}
}

// errBuiltinControl means that a control inside the program can't be read. It
// stops the run: it is never the user's control that is wrong.
var errBuiltinControl = errors.New("read built-in control")

// LintControl runs every control check that needs no observations on one
// control file. Each finding carries file, line and control_id.
func LintControl(data []byte, file string) ([]diag.Finding, error) {
	lk, err := checkLookups()
	if err != nil {
		return nil, err
	}
	ctl, err := ctlyaml.UnmarshalControlDefinition(data)
	if err != nil {
		f := diag.NewFinding(diag.RuleControlLoadFailed).Error().
			Message(err.Error()).Remediation("Fix the YAML syntax, then rerun").Build()
		return ctlyaml.Locate(data, file, []diag.Finding{f}), nil
	}
	findings := ctlyaml.PrepareControl(&ctl, builtinpredicate.ResolverFunc())
	if !hasRule(findings, diag.RuleControlLoadFailed) {
		builtin, err := builtinStore().ByID(ctl.ID)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errBuiltinControl, err)
		}
		lk.Builtin = func(kernel.ControlID) (*policy.ControlDefinition, bool) { return builtin, builtin != nil }
		findings = append(findings, controlcheck.Check(&ctl, controlcheck.Lint, lk)...)
	}
	return ctlyaml.Locate(data, file, findings), nil
}

// lintControlsDir lints every control file LoadControls would read from
// dir, collecting findings from all of them instead of stopping at the
// first bad file.
func lintControlsDir(ctx context.Context, dir string) ([]diag.Finding, error) {
	paths, err := ctlyaml.ControlPaths(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("list controls: %w", err)
	}
	v := contractvalidator.New()
	var out []diag.Finding
	firstFile := map[kernel.ControlID]string{}
	for _, path := range paths {
		data, err := fsutil.ReadFileLimited(path)
		if err != nil {
			return nil, fmt.Errorf("read control file %s: %w", path, err)
		}
		issues, err := v.ValidateControlYAML(data, contractvalidator.WithPrefix(path))
		if err != nil {
			return nil, fmt.Errorf("schema validation: %w", err)
		}
		if issues != nil && issues.Failed() {
			out = append(out, ctlyaml.Locate(data, path, issues.Findings)...)
			continue
		}
		fs, err := LintControl(data, path)
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
		if ctl, err := ctlyaml.UnmarshalControlDefinition(data); err == nil && ctl.ID != "" {
			if first, dup := firstFile[ctl.ID]; dup {
				f := diag.NewFinding(diag.RuleControlDuplicateID).Error().
					Message(fmt.Sprintf("control ID %s is also used by %s", ctl.ID, first)).
					Remediation("Give each control its own ID").Build()
				out = append(out, ctlyaml.Locate(data, path, []diag.Finding{f})...)
			} else {
				firstFile[ctl.ID] = path
			}
		}
	}
	return out, nil
}

// ValidateControlsDir lints every control file in dir without observations
// (stave lint --in DIR --kind control).
func ValidateControlsDir(ctx context.Context, dir string, strict bool, format, template string, fixHints, showAll bool, label LabelFunc, tmpl TemplateFunc) (Result, error) {
	paths, err := ctlyaml.ControlPaths(ctx, dir)
	if err != nil {
		return Result{}, fmt.Errorf("list controls: %w", err)
	}
	if len(paths) == 0 {
		return Result{}, fmt.Errorf("no control files (*.yaml, *.yml) in %s", dir)
	}
	findings, err := lintControlsDir(ctx, dir)
	if err != nil {
		return Result{}, err
	}
	result := &appvalidation.Report{
		Diagnostics: &diag.Assessment{Findings: findings},
		Summary:     appvalidation.Summary{ControlsLoaded: len(paths), ControlsOnly: true},
	}
	var buf bytes.Buffer
	rep := &Reporter{Writer: &buf, Format: renderFormatStr(format, template), Strict: strict, FixHints: fixHints, ShowAll: showAll, Label: label, Template: tmpl}
	if err := rep.Write(result, hintContext{ControlsDir: dir}); err != nil {
		return Result{}, err
	}
	return Result{Output: buf.Bytes(), ExitErr: rep.ExitStatus(result)}, nil
}

func hasRule(fs []diag.Finding, rule diag.RuleID) bool {
	for _, f := range fs {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

// CatalogFindings runs the gate's rules on the built-in catalog: each
// control's checks, then the collector contract's type conflicts.
func CatalogFindings() ([]diag.Finding, error) {
	lk, err := checkLookups()
	if err != nil {
		return nil, err
	}
	ctls, err := builtinCatalog()
	if err != nil {
		return nil, err
	}
	var out []diag.Finding
	for i := range ctls {
		out = append(out, controlcheck.Check(&ctls[i], controlcheck.Gate, lk)...)
	}
	return append(out, controlcheck.ContractConflicts(ctls, lk.ContractType)...), nil
}

// contractLookups wires the collector contract check: a field applies to
// an asset when its type's schema declares it, and a field's type is
// disputed when the catalog gate reports a CONTRACT_TYPE_CONFLICT for it.
func contractLookups() collectorcontract.Lookups {
	return collectorcontract.Lookups{
		Applies: func(assetType, field string) bool {
			_, declared, _ := schemas.AssetField(assetType, field)
			return declared
		},
		Disputed: func(field string) bool { return disputedFields()[field] },
	}
}

var disputedFields = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	lk, err := checkLookups()
	if err != nil {
		return out
	}
	ctls, err := builtinCatalog()
	if err != nil {
		return out
	}
	for _, f := range controlcheck.ContractConflicts(ctls, lk.ContractType) {
		if field, ok := f.Resource.Get(controlcheck.AttrSubject); ok {
			out[field] = true
		}
	}
	return out
})

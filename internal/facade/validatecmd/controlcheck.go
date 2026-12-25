package validatecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	stavecel "github.com/sufield/stave/internal/adapters/cel"
	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/observations"
	builtinpredicate "github.com/sufield/stave/internal/adapters/predicate"
	appeval "github.com/sufield/stave/internal/app/eval"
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
// asset-type schemas, the built-in catalog and the engine.
var checkLookups = sync.OnceValues(func() (controlcheck.Lookups, error) {
	contract, err := collectorcontract.Load()
	if err != nil {
		return controlcheck.Lookups{}, fmt.Errorf("load collector contract: %w", err)
	}
	idx := contract.FieldIndex()
	eval, err := stavecel.NewPredicateEval()
	if err != nil {
		return controlcheck.Lookups{}, fmt.Errorf("init CEL evaluator: %w", err)
	}
	return controlcheck.Lookups{
		ContractType: func(field string) string {
			if e := idx[field]; e != nil {
				return e.Type
			}
			return ""
		},
		AssetField: schemas.AssetField,
		FieldPaths: schemas.AssetFieldPaths,
		Builtin:    builtinByID,
		Verdict:    testVerdict(eval),
	}, nil
})

var builtinIndex = sync.OnceValue(func() map[kernel.ControlID]*policy.ControlDefinition {
	ctls, err := builtinCatalog()
	if err != nil {
		return nil
	}
	idx := make(map[kernel.ControlID]*policy.ControlDefinition, len(ctls))
	for i := range ctls {
		idx[ctls[i].ID] = &ctls[i]
	}
	return idx
})

func builtinByID(id kernel.ControlID) (*policy.ControlDefinition, bool) {
	c, ok := builtinIndex()[id]
	return c, ok
}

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
		return locate(data, file, []diag.Finding{f}), nil
	}
	findings := ctlyaml.PrepareControl(&ctl, builtinpredicate.ResolverFunc())
	if !hasRule(findings, diag.RuleControlLoadFailed) {
		findings = append(findings, controlcheck.Check(&ctl, controlcheck.Lint, lk)...)
	}
	return locate(data, file, findings), nil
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
			out = append(out, locate(data, path, issues.Findings)...)
			continue
		}
		fs, err := LintControl(data, path)
		if err != nil {
			return nil, err
		}
		out = append(out, fs...)
	}
	return out, nil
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

// locate adds file, line and control_id to each finding. The line comes
// from re-reading the file as a yaml.Node and following the finding's path.
func locate(data []byte, file string, findings []diag.Finding) []diag.Finding {
	var doc yaml.Node
	_ = yaml.Unmarshal(data, &doc) // an unparsable file leaves every line at 1
	var id string
	if root := docRoot(&doc); root != nil {
		if n := child(root, "id"); n != nil {
			id = n.Value
		}
	}
	for i := range findings {
		f := &findings[i]
		path, ok := f.Resource.Get(controlcheck.AttrPath)
		if !ok {
			path = defaultPath[f.RuleID]
		}
		f.Resource.Set("file", file)
		f.Resource.Set("line", strconv.Itoa(lineOf(&doc, path)))
		if _, ok := f.Resource.Get(controlcheck.AttrControlID); !ok && id != "" {
			f.Resource.Set(controlcheck.AttrControlID, id)
		}
	}
	return findings
}

// defaultPath locates findings that carry no path of their own.
var defaultPath = map[diag.RuleID]string{
	diag.RuleControlEmptyPredicate:   "unsafe_predicate",
	diag.RuleControlUndefinedParam:   "params",
	diag.RuleControlBadDurationParam: "params",
	diag.RuleControlMissingName:      "name",
	diag.RuleControlMissingDesc:      "description",
	diag.RuleControlBadSeverity:      "severity",
	diag.RuleControlBadType:          "type",
	diag.RuleControlBadIDFormat:      "id",
}

func docRoot(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		return doc.Content[0]
	}
	return nil
}

func child(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func keyOf(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i]
		}
	}
	return m
}

// lineOf follows a path such as "unsafe_predicate.all[1].any[0]" and
// returns the line of the deepest node it reaches (1 for an empty path).
func lineOf(doc *yaml.Node, path string) int {
	cur := docRoot(doc)
	if cur == nil {
		return 1
	}
	line := cur.Line
	for part := range strings.SplitSeq(path, ".") {
		if part == "" {
			break
		}
		key, rest, _ := strings.Cut(part, "[")
		next := child(cur, key)
		keyLine := 0
		if next != nil && rest == "" {
			keyLine = keyOf(cur, key).Line
		}
		for next != nil && rest != "" {
			idx, after, _ := strings.Cut(rest, "]")
			n, err := strconv.Atoi(idx)
			if err != nil || next.Kind != yaml.SequenceNode || n >= len(next.Content) {
				break
			}
			next = next.Content[n]
			rest = strings.TrimPrefix(after, "[")
		}
		if next == nil {
			break
		}
		cur, line = next, next.Line
		if keyLine > 0 {
			line = keyLine // a mapping key: point at the key, not its value
		}
	}
	return line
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

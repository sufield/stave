// Package yaml provides YAML-based loading functionality for control definitions.
// It handles parsing and validation of control YAML files used in safety evaluations,
// using JSON Schema validation for contract enforcement.
package yaml

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sufield/stave/internal/adapters/controls/archetype"
	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/taxonomy"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// ControlLoader loads control definitions from YAML files.
type ControlLoader struct {
	validator     contractvalidator.ControlYAMLValidator
	aliasResolver policy.AliasResolver
	onProgress    func(processed, total int)
	warnings      io.Writer
}

// Ensure ControlLoader satisfies the ControlRepository interface at compile time.
var _ appcontracts.ControlRepository = (*ControlLoader)(nil)

// LoaderOption configures a ControlLoader.
type LoaderOption func(*ControlLoader)

// WithAliasResolver sets the predicate alias resolver used during control loading.
func WithAliasResolver(r policy.AliasResolver) LoaderOption {
	return func(l *ControlLoader) { l.aliasResolver = r }
}

// NewControlLoader creates a new YAML control loader.
// It initializes with a default validator unless overridden by options.
// The returned loader is ready to use immediately — no lazy initialization.
//
// The signature does not return an error: contractvalidator.New() and
// every existing LoaderOption are total, so no failure mode exists.
// The earlier shape returned (*ControlLoader, error) anyway and every
// caller checked for an error that never fired. Reduced to the
// natural signature so call sites are simpler. If a future option
// needs to fail at construction, return an error from that option
// itself and surface it from a constructor variant.
func NewControlLoader(opts ...LoaderOption) *ControlLoader {
	l := &ControlLoader{
		validator: contractvalidator.New(),
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// LoadControls loads all YAML control definitions from the given directory,
// recursively traversing subdirectories. Directories prefixed with "_" are skipped.
// It supports an optional _registry/controls.index.json fast-path for large sets.
// Results are sorted by control ID for deterministic output.
func (l *ControlLoader) LoadControls(ctx context.Context, dir string) ([]policy.ControlDefinition, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("load controls: %w", err)
	}
	// Empty dir, ".", "./", or any other cwd-equivalent value means
	// the caller forgot to set --controls or passed through a zero
	// string. resolveControlPaths would walk the working directory
	// and return whatever YAML happened to be sitting there — a
	// silent surprise that produced phantom controls without a
	// clear cause. Reject every form that resolves to "the current
	// working directory" so the failure mode is the same regardless
	// of how the caller spelled the cwd.
	trimmed := strings.TrimSpace(dir)
	if isCwdEquivalent(trimmed) {
		return nil, fmt.Errorf("controls/yaml.LoadControls: %q resolves to the current working directory; set --controls or pass an explicit non-cwd path", dir)
	}

	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, noControls(dir, "does not exist")
	}
	paths, err := resolveControlPaths(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("resolving control paths in %q: %w", dir, err)
	}

	if len(paths) == 0 {
		return nil, noControls(dir, "has no controls")
	}

	total := len(paths)
	controls := make([]policy.ControlDefinition, 0, total)
	idSources := make(map[kernel.ControlID]string, total)

	for i, path := range paths {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("load controls: %w", err)
		}

		data, err := fsutil.ReadFileLimited(path)
		if err != nil {
			return nil, appcontracts.NewFileError("read control file", path, err)
		}
		ctl, err := l.loadOne(path, data)
		if err != nil {
			return nil, fmt.Errorf("control %q: %w", path, err)
		}

		if existing, ok := idSources[ctl.ID]; ok {
			return nil, fmt.Errorf("duplicate control ID %q found in %q and %q", ctl.ID, existing, path)
		}
		idSources[ctl.ID] = path
		controls = append(controls, ctl)

		if l.onProgress != nil {
			l.onProgress(i+1, total)
		}
	}

	slices.SortFunc(controls, func(a, b policy.ControlDefinition) int {
		return cmp.Compare(a.ID, b.ID)
	})

	autoClassify(controls)

	triageIdx, triageErr := LoadTriageIndex(dir)
	if triageErr != nil {
		return nil, fmt.Errorf("loading triage from %q: %w", dir, triageErr)
	}
	if triageIdx != nil {
		ApplyTriage(controls, triageIdx)
	}

	return controls, nil
}

// ExpectedControls says what Stave reads from a control folder.
const ExpectedControls = "expected .yaml files with dsl_version: ctrl.v1"

func noControls(dir, problem string) error {
	return &appcontracts.FixableError{
		Err:    fmt.Errorf("%w: control folder %s %s; %s", appcontracts.ErrNoControls, dir, problem, ExpectedControls),
		Fix:    "Correct the path, put your controls in the folder, or leave the folder out.",
		Reason: "Without this folder's controls, a clean result would say nothing about what they check.",
	}
}

// ControlPaths lists the control files LoadControls would read from dir.
func ControlPaths(ctx context.Context, dir string) ([]string, error) {
	if isCwdEquivalent(strings.TrimSpace(dir)) {
		return nil, fmt.Errorf("%q resolves to the current working directory; set --controls or pass an explicit non-cwd path", dir)
	}
	return resolveControlPaths(ctx, dir)
}

// isCwdEquivalent reports whether the trimmed input would resolve to
// the current working directory if passed to filepath.Walk. The set
// covers the empty string, ".", "./", and the canonical form
// returned by filepath.Clean for any of those — every spelling of
// "the directory I'm running from". Surfacing this as a single
// predicate keeps the LoadControls guard readable and gives a
// future caller exactly one place to extend if a new cwd alias
// surfaces.
func isCwdEquivalent(p string) bool {
	if p == "" {
		return true
	}
	cleaned := filepath.Clean(p)
	return cleaned == "." || cleaned == "./"
}

// loadOne performs schema validation, unmarshal, and semantic enrichment
// for a single control file.
func (l *ControlLoader) loadOne(path string, data []byte) (policy.ControlDefinition, error) {
	issues, err := l.validator.ValidateControlYAML(data, contractvalidator.WithPrefix(path))
	if err != nil {
		return policy.ControlDefinition{}, fmt.Errorf("schema validation error: %w", err)
	}
	if issues.Failed() {
		return policy.ControlDefinition{}, &appcontracts.FixableError{
			Err:    fmt.Errorf("%w: %w", contractvalidator.ErrSchemaValidationFailed, issues),
			Fix:    "Add, correct or remove the fields listed above in " + path + ", then rerun.",
			Reason: "Stave loads only controls that match the ctrl.v1 schema, so a malformed control would be evaluated wrongly or not at all.",
		}
	}
	// Schema warnings are advisory: surface them via slog so the
	// authoring problem is visible without losing the control. Mirrors
	// the SeverityWarn handling in enrichAndPrepare below — the
	// previous shape collapsed warnings into hard failures, so a
	// non-fatal schema annotation could silently drop an entire
	// control.
	if issues.HasWarnings() {
		slog.Warn("control schema validation warning",
			"path", path, "issues", issues.Error())
	}

	ctl, unmarshalErr := UnmarshalControlDefinition(data)
	if unmarshalErr != nil {
		return policy.ControlDefinition{}, fmt.Errorf("yaml parse error: %w", unmarshalErr)
	}

	if err := l.enrichAndPrepare(&ctl); err != nil {
		return policy.ControlDefinition{}, err
	}
	if err := l.evalCheck(data, path, &ctl); err != nil {
		return policy.ControlDefinition{}, err
	}

	return ctl, nil
}

// enrichAndPrepare runs PrepareControl and turns its first error into a
// load error. Warnings are logged at debug level: they fire on shipped
// controls the user did not author, so apply does not print them.
func (l *ControlLoader) enrichAndPrepare(ctl *policy.ControlDefinition) error {
	return FirstError(ctl, PrepareControl(ctl, l.aliasResolver))
}

// PrepareControl runs the checks every control gets after the schema, in
// both the directory loader and the built-in catalog: alias expansion,
// lifecycle, archetype, compound attribution, Prepare and Validate. It
// stops at the first failing step; error findings mean the control must
// not be loaded.
func PrepareControl(ctl *policy.ControlDefinition, resolve policy.AliasResolver) []diag.Finding {
	steps := []func(*policy.ControlDefinition) error{
		func(c *policy.ControlDefinition) error { return resolveAlias(c, resolve) },
		validateLifecycle,
		validateArchetype,
		validateScopeCorpus,
		func(c *policy.ControlDefinition) error { return c.Prepare() },
	}
	for _, step := range steps {
		if err := step(ctl); err != nil {
			return []diag.Finding{diag.NewFinding(diag.RuleControlLoadFailed).Error().
				Message(err.Error()).
				Remediation("Correct the control definition, then rerun").
				Attribute("control_id", ctl.ID.String()).
				Build()}
		}
	}
	var out []diag.Finding
	for _, issue := range ctl.Validate() {
		switch issue.Severity {
		case diag.SeverityError:
			out = append(out, issue)
		case diag.SeverityWarn:
			slog.Debug("control validation warning",
				"control_id", ctl.ID,
				"rule", string(issue.RuleID),
				"message", issue.Message,
				"remediation", issue.Remediation)
		default:
			slog.Warn("control validation: unknown severity level",
				"control_id", ctl.ID,
				"severity", string(issue.Severity),
				"message", issue.Message)
		}
	}
	return out
}

// FirstError returns the first error finding as a load error.
func FirstError(ctl *policy.ControlDefinition, findings []diag.Finding) error {
	for _, f := range findings {
		if !f.IsError() {
			continue
		}
		msg := f.Message
		if msg == "" {
			msg = f.Remediation
		}
		if f.RuleID == diag.RuleControlLoadFailed {
			return errors.New(msg)
		}
		return fmt.Errorf("control %s: %s: %s", ctl.ID, f.RuleID, msg)
	}
	return nil
}

// validateArchetype rejects any control whose archetype field references
// an ID that the catalog does not know about. Control authors typo
// archetype IDs frequently (silent_failure vs silent-failure, etc.);
// without load-time validation those typos either disappear into a
// generic "no archetype" branch downstream or surface as broken expand
// outputs, depending on the consumer. Surface the error here so the
// failing control file is named in the diagnostic.
func validateArchetype(ctl *policy.ControlDefinition) error {
	if ctl.Archetype.IsEmpty() {
		return nil
	}
	if _, ok := archetype.Lookup(ctl.Archetype.String()); !ok {
		ids := make([]string, len(archetype.Catalog))
		for i, a := range archetype.Catalog {
			ids[i] = string(a.ID)
		}
		return fmt.Errorf("control %s: unknown archetype %q (valid: %s)", ctl.ID, ctl.Archetype, strings.Join(ids, ", "))
	}
	return nil
}

// validateScopeCorpus enforces the I0 contract from the
// AWS compound control authoring plan: any control with
// scope == "compound" must carry an attribution — either
// corpus_reference (external citation) or archetype (the
// catalog's own structural taxonomy entry). The Goodhart guard:
// without this, "compound count" as a metric invites synthetic
// compounds that pass the classifier's structural heuristic
// without representing a real attack pattern.
//
// Why archetype counts. The shipped catalog uses archetype to
// classify structural defect families (ghost-reference,
// confused-deputy, etc.). An archetype-tagged control IS
// referencing a documented pattern — it's just the catalog's own
// codification rather than an external one. Requiring an
// external citation in addition would force a synthetic
// "archetype:ghost-reference" citation prefix that re-states what
// the archetype field already says. The rule treats either
// attribution mechanism as sufficient.
//
// Scope values other than "atomic" / "compound" / empty are
// rejected upstream by the JSON Schema validator that runs
// before the YAML loader; this function only handles the
// conditional attribution rule.
func validateScopeCorpus(ctl *policy.ControlDefinition) error {
	if strings.TrimSpace(ctl.Scope) != "compound" {
		return nil
	}
	hasCorpus := strings.TrimSpace(ctl.CorpusReference) != ""
	hasArchetype := !ctl.Archetype.IsEmpty()
	if hasCorpus || hasArchetype {
		return nil
	}
	return fmt.Errorf(
		"control %s: scope=compound requires either corpus_reference "+
			"(MITRE:<id>, incident:<slug-year>, stratus:<technique>, "+
			"rhino:<technique>, csa:<doc>:<section>, hackerone:<id>, "+
			"snyk:<slug>, triz:<id>) or archetype (the catalog's own "+
			"structural taxonomy) — see docs/taxonomies/iam-compound.md "+
			"for the canonical schema",
		ctl.ID,
	)
}

func validateLifecycle(ctl *policy.ControlDefinition) error {
	if ctl.Lifecycle.IsZero() {
		return nil
	}
	if !ctl.Lifecycle.Status.IsValid() {
		return fmt.Errorf("control %s: invalid lifecycle status %q (must be active, maintenance, sunset, or eol)", ctl.ID, ctl.Lifecycle.Status)
	}
	return nil
}

// autoClassify runs the taxonomy classifier on controls that have no
// explicit taxonomy tags. Explicit YAML tags take precedence.
func autoClassify(controls []policy.ControlDefinition) {
	cl := taxonomy.NewClassifier()
	for i := range controls {
		if len(controls[i].Taxonomy) > 0 {
			continue
		}
		controls[i].Taxonomy = cl.ClassifyFields(
			string(controls[i].ID),
			controls[i].Name,
			controls[i].Description,
			nil,
		)
	}
}

// resolveAlias expands a predicate alias if set on the control definition.
func resolveAlias(ctl *policy.ControlDefinition, resolver policy.AliasResolver) error {
	alias := strings.TrimSpace(ctl.UnsafePredicateAlias)
	if alias == "" {
		return nil
	}
	if resolver == nil {
		return fmt.Errorf("unsafe_predicate_alias %q requires an alias resolver", alias)
	}
	if len(ctl.UnsafePredicate.Any) > 0 || len(ctl.UnsafePredicate.All) > 0 {
		return errors.New("cannot set both unsafe_predicate and unsafe_predicate_alias")
	}
	expanded, ok := resolver(alias)
	if !ok {
		return fmt.Errorf("unknown unsafe_predicate_alias %q", alias)
	}
	ctl.UnsafePredicate = expanded
	return nil
}

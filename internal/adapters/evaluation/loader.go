package evaluation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sufield/stave/internal/contracts/schema"
	"github.com/sufield/stave/internal/contracts/validator"
	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/platform/fsutil"
)

// ErrNoFindings is returned when input JSON does not contain evaluation findings.
var ErrNoFindings = errors.New("input JSON does not contain evaluation findings")

// The fixes for a file that isn't what the command needs.
const (
	reportFix   = "Give it the report that `stave apply --format json --include-atomic` writes."
	baselineFix = "Give it the file that `stave ci baseline save` writes."
)

// notReport is the error for a file of the user that is no evaluation report.
func notReport(source string, err error) error {
	return appcontracts.NewFixableError(fmt.Errorf("%s is not an evaluation report: %w", source, err), reportFix, "")
}

// Loader reads evaluation result artifacts from JSON.
//
// Schema validation is opt-in via WithStrictSchema. Trust-boundary
// callers (gating, enforcement generation) should opt in so a forged
// `{"kind":"ASSESSMENT","findings":[]}` cannot drive a "clean"
// verdict — schema rejection catches missing required fields before
// any consumer reads .Findings. Looser callers (diff display,
// historical baselines) can keep the default lax behavior to stay
// compatible with stub fixtures.
type Loader struct {
	validator     validator.RequestValidator
	validatorOnce sync.Once
	// strictSchema is read on every parseResult / LoadEnvelopeFromFile
	// call from any goroutine; WithStrictSchema is the only writer.
	// atomic.Bool removes the need to coordinate the
	// validatorOnce mutex with these reads — the previous bool field
	// was a textbook data race even though writers and readers
	// happened to be sequential in practice today.
	strictSchema atomic.Bool
}

// NewLoader returns a Loader with a default schema validator.
// The Loader is safe for concurrent use.
func NewLoader() *Loader {
	l := &Loader{}
	// Eagerly initialize through the once gate so subsequent
	// schemaValidator() calls take the fast path without entering
	// the once.Do machinery.
	l.validatorOnce.Do(func() { l.validator = validator.New() })
	return l
}

// WithStrictSchema enables JSON-schema validation on
// LoadEnvelopeFromFile against the embedded out.v0.1 schema. Required
// for trust-boundary inputs (gating, enforcement-config generation).
func (l *Loader) WithStrictSchema() *Loader {
	l.strictSchema.Store(true)
	l.validatorOnce.Do(func() { l.validator = validator.New() })
	return l
}

// schemaValidator returns the loader's validator, lazily initializing
// when the zero value Loader{} is used. Init goes through sync.Once so
// concurrent first-use callers cannot race to construct two validators
// (the cost is small, but the previous unsynchronized double-check
// pattern was a textbook race that a future heavier validator init
// — schema compilation, embedded read — would amplify into corruption).
func (l *Loader) schemaValidator() validator.RequestValidator {
	l.validatorOnce.Do(func() { l.validator = validator.New() })
	return l.validator
}

// LoadFromFile loads an evaluation result from a JSON file.
func (l *Loader) LoadFromFile(path string) (*evaluation.ComplianceReport, error) {
	path = fsutil.CleanUserPath(path)
	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, appcontracts.NewFileError("read evaluation file", path, err)
	}
	return l.parseResult(data, path)
}

// LoadFromReader loads an evaluation result from an io.Reader.
func (l *Loader) LoadFromReader(r io.Reader, sourceName string) (*evaluation.ComplianceReport, error) {
	data, err := fsutil.LimitedReadAll(r, sourceName)
	if err != nil {
		return nil, fmt.Errorf("reading evaluation from %s: %w", sourceName, err)
	}
	return l.parseResult(data, sourceName)
}

// validateIfStrict runs the out.v0.1 schema check against data when
// strict mode is enabled, and returns nil otherwise. Centralises the
// (l.strictSchema.Load() ? Validate : skip) gate so parseResult and
// any future loader entry point share the same validation contract.
func (l *Loader) validateIfStrict(data []byte, source string) error {
	if !l.strictSchema.Load() {
		return nil
	}
	if err := json.Unmarshal(data, new(any)); err != nil {
		return notReport(source, fmt.Errorf("invalid JSON: %w", err))
	}
	diags, valErr := l.schemaValidator().Validate(validator.Request{
		Kind: schema.KindOutput,
		Data: data,
	})
	if valErr != nil {
		return fmt.Errorf("validating evaluation %q: %w", source, valErr)
	}
	if len(diags) > 0 {
		var b strings.Builder
		for i, d := range diags {
			if i >= 5 {
				b.WriteString("\n  ... (+")
				b.WriteString(strconv.Itoa(len(diags) - 5))
				b.WriteString(" more)")
				break
			}
			b.WriteString("\n  ")
			b.WriteString(d.Path)
			b.WriteString(": ")
			b.WriteString(d.Message)
		}
		return notReport(source, fmt.Errorf("%w:%s", validator.ErrSchemaValidationFailed, b.String()))
	}
	return nil
}

// parseResult is the shared unmarshaling path for both file and reader loading.
//
// Honours WithStrictSchema by validating the bytes against the
// out.v0.1 schema before unmarshaling. The earlier shape skipped
// validation here entirely — only LoadEnvelopeFromFile checked the
// schema — so a strict-mode caller using LoadFromFile / LoadFromReader
// got the laxness of the non-strict path silently. Mirrors the
// validation logic in LoadEnvelopeFromFile.
func (l *Loader) parseResult(data []byte, source string) (*evaluation.ComplianceReport, error) {
	if err := l.validateIfStrict(data, source); err != nil {
		return nil, err
	}
	// Another kind of document would read as a report without findings.
	var document struct {
		Kind     report.Kind     `json:"kind"`
		Findings json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, notReport(source, fmt.Errorf("invalid JSON: %w", err))
	}
	if document.Findings == nil {
		return nil, notReport(source, ErrNoFindings)
	}
	if document.Kind != "" && document.Kind != report.KindAssessment {
		return nil, notReport(source, fmt.Errorf("its kind is %q", document.Kind))
	}
	var result evaluation.ComplianceReport
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, notReport(source, fmt.Errorf("invalid JSON: %w", err))
	}
	// stave apply writes the undecided checks under another key than this type has.
	var output struct {
		Indeterminate []struct {
			ControlID     kernel.ControlID `json:"control_id"`
			AssetID       asset.ID         `json:"asset_id"`
			MissingFields []string         `json:"missing_fields"`
			Reason        string           `json:"reason"`
		} `json:"indeterminate"`
	}
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, notReport(source, fmt.Errorf("invalid JSON: %w", err))
	}
	for _, u := range output.Indeterminate {
		result.IndeterminateFindings = append(result.IndeterminateFindings, evaluation.Finding{
			ControlID: u.ControlID, AssetID: u.AssetID, ListedMissingFields: u.MissingFields, InconclusiveReason: u.Reason,
		})
	}
	// Post-unmarshal sanity check — strict mode only.
	// ComplianceReport doesn't carry an explicit Kind field (that's
	// on report.Assessment, validated in LoadEnvelopeFromFile), so
	// strict callers (gating, enforcement-config generation) require
	// both Run.StaveVersion and Run.EvalTime to be set — either alone is
	// insufficient provenance to drive a trust-boundary decision.
	// The previous AND check accepted a half-populated Run block
	// (e.g. version present but timestamp missing) as valid, which
	// silently weakened the strict-mode contract. Non-strict callers
	// (test fixtures, partial diffs) still accept partial reports.
	if l.strictSchema.Load() && !result.Run.IsValid() {
		return nil, notReport(source, errors.New("missing required Run fields (stave_version and now are both required)"))
	}
	return &result, nil
}

// LoadEnvelopeFromFile loads and validates a JSON safety envelope
// containing evaluation results. The artifact is validated against
// the embedded out.v0.1 JSON schema (kind=output) BEFORE any
// downstream code reads .Findings, so a hand-crafted JSON like
// `{"kind":"ASSESSMENT","findings":[]}` cannot drive remediation /
// gating into a "clean" verdict — it fails schema validation on
// missing required fields (schema_version, run, summary, status).
func (l *Loader) LoadEnvelopeFromFile(ctx context.Context, path string) (*report.Assessment, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("load evaluation: %w", err)
	}
	path = fsutil.CleanUserPath(path)

	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, appcontracts.NewFileError("read evaluation file", path, err)
	}
	return l.LoadEnvelopeFromBytes(ctx, data, path)
}

// LoadEnvelopeFromBytes parses and validates an evaluation envelope already
// read into memory (stdin, or a caller's buffer). source names it in errors.
func (l *Loader) LoadEnvelopeFromBytes(ctx context.Context, data []byte, path string) (*report.Assessment, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("load evaluation: %w", err)
	}

	if err := l.validateIfStrict(data, path); err != nil {
		return nil, err
	}

	var eval report.Assessment
	if err := json.Unmarshal(data, &eval); err != nil {
		return nil, notReport(path, fmt.Errorf("invalid JSON: %w", err))
	}

	if err := eval.ValidateKind(report.KindAssessment, path); err != nil {
		return nil, appcontracts.NewFixableError(err, reportFix, "")
	}

	return &eval, nil
}

// LoadBaselineFromFile loads a baseline finding file and ensures findings are sorted deterministically.
func (l *Loader) LoadBaselineFromFile(ctx context.Context, path string, expectedKind kernel.OutputKind) (*evaluation.Baseline, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("load baseline: %w", err)
	}
	path = fsutil.CleanUserPath(path)

	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, appcontracts.NewFileError("read baseline file", path, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("load baseline: %w", err)
	}

	var base evaluation.Baseline
	if err := json.Unmarshal(data, &base); err != nil {
		return nil, appcontracts.NewFixableError(fmt.Errorf("%s is not a baseline: invalid JSON: %w", path, err), baselineFix, "")
	}

	if err := PrepareBaseline(&base, expectedKind, path); err != nil {
		return nil, err
	}
	return &base, nil
}

// PrepareBaseline validates and normalizes a deserialized baseline for use.
// It checks the kind field, initializes nil slices, and sorts findings deterministically.
func PrepareBaseline(base *evaluation.Baseline, expectedKind kernel.OutputKind, source string) error {
	if err := base.ValidateKind(expectedKind, source); err != nil {
		return appcontracts.NewFixableError(err, baselineFix, "")
	}
	if base.Findings == nil {
		base.Findings = []evaluation.BaselineEntry{}
	}
	evaluation.SortBaselineEntries(base.Findings)
	return nil
}

// ParseFindings extracts findings from various JSON envelope formats.
// It probes the top-level keys to identify the format before performing
// a full unmarshal, avoiding trial-and-error deserialization.
//
// Supported formats:
//   - API wrapped envelope: {"ok": true, "data": {"findings": [...]}}
//   - Safety envelope:      {"kind": "evaluation", "findings": [...]}
//   - Direct result:        {"findings": [...]}
func ParseFindings(raw []byte) ([]remediation.Finding, error) {
	return parseFindings(raw, 0)
}

// maxFindingsEnvelopeDepth bounds the recursion through nested
// `{"ok":..., "data":{...}}` API envelopes. Real producers wrap at
// most once; deeper nesting is either a malformed file or an
// adversarial input designed to consume stack via unbounded recursion.
const maxFindingsEnvelopeDepth = 3

func parseFindings(raw []byte, depth int) ([]remediation.Finding, error) {
	// >= matches the documented bound: with maxFindingsEnvelopeDepth
	// = 3, we accept depths 0, 1, 2 and reject at depth 3. The
	// earlier > shape accepted depth 3 too and only rejected at
	// depth 4, so the constant under-reported the actual cap by
	// one level.
	if depth >= maxFindingsEnvelopeDepth {
		return nil, fmt.Errorf("findings envelope nested deeper than %d levels", maxFindingsEnvelopeDepth)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}

	// Format 1: API wrapped envelope ({"ok": ..., "data": {...}})
	// An envelope that announces itself with `ok` but omits `data` is
	// a structurally invalid response — typically a truncated payload
	// or a producer bug. The earlier shape silently fell through to
	// the safety/direct-result probes, where an empty document either
	// hit ErrNoFindings or — worse — matched the bare-findings shape
	// with zero entries and produced a "clean run" result. Surface
	// the malformed envelope explicitly so operators can diagnose
	// truncated CI artefacts instead of seeing a passing run.
	if _, hasOK := probe["ok"]; hasOK {
		data, hasData := probe["data"]
		if !hasData {
			return nil, errors.New("malformed API envelope: 'ok' present but 'data' missing")
		}
		return parseFindings(data, depth+1)
	}

	// Format 2: Safety envelope ({"kind": ..., "findings": [...]})
	// Format 3: Direct result ({"findings": [...]})
	// We try each shape in turn and capture the first real unmarshal
	// error so that a malformed-but-recognizable input surfaces a
	// specific JSON error instead of the generic ErrNoFindings.
	// ErrNoFindings is reserved for "no recognizable shape at all" —
	// the previous behavior conflated parse failures with structural
	// misses, hiding malformed envelopes from operators.
	var lastUnmarshalErr error

	// Format 2 takes precedence: if the document declares its kind,
	// only that shape applies. The previous structure used two
	// independent ifs and fell through to Format 3 when Format 2's
	// unmarshal failed, which masked malformed safety envelopes by
	// trying to re-parse them as a bare findings array.
	//
	// Empty findings arrays are accepted as a valid result: a clean
	// evaluation with zero violations is structurally well-formed.
	// ErrNoFindings remains reserved for "no recognizable shape at
	// all" — strict callers that want to reject empty results should
	// check len(findings) on the returned slice.
	if _, hasKind := probe["kind"]; hasKind {
		var env report.Assessment
		if err := json.Unmarshal(raw, &env); err != nil {
			lastUnmarshalErr = err
		} else {
			// EnsureFindings centralises the nil → []Finding{}
			// normalisation on the type so this branch matches the
			// shape PrepareBaseline / BuildAssessmentFromEnriched
			// already produce.
			return env.EnsureFindings(), nil
		}
	} else if rawFindings, hasFindings := probe["findings"]; hasFindings {
		var list []remediation.Finding
		if err := json.Unmarshal(rawFindings, &list); err != nil {
			lastUnmarshalErr = err
		} else {
			if list == nil {
				list = []remediation.Finding{}
			}
			return list, nil
		}
	}

	if lastUnmarshalErr != nil {
		return nil, fmt.Errorf("failed to parse findings: %w", lastUnmarshalErr)
	}
	return nil, ErrNoFindings
}

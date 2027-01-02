package validation

import (
	"bytes"
	"fmt"

	schemas "github.com/sufield/stave/internal/contracts/schema"
	contractvalidator "github.com/sufield/stave/internal/contracts/validator"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/diag"
)

// ContentValidator defines the behavior of a validatable piece of content.
// Each concrete type encapsulates its own validation strategy.
type ContentValidator interface {
	Validate(v contractvalidator.SchemaValidator) (*Report, error)
}

// ExplicitRequest validates content against a named schema kind.
type ExplicitRequest struct {
	Data          []byte
	Kind          schemas.Kind
	SchemaVersion string
	Strict        bool
}

// Validate resolves the schema for the given kind and validates the data against it.
func (r ExplicitRequest) Validate(v contractvalidator.SchemaValidator) (*Report, error) {
	if r.Kind == schemas.KindControl {
		// The schema checks only the dsl_version shape; the supported-version gate is in ValidateControlYAML.
		if issues, err := v.ValidateControlYAML(r.Data); err == nil && issues != nil && issues.Failed() &&
			issues.Findings[0].RuleID == diag.RuleUnsupportedSchemaVersion {
			return &Report{Diagnostics: issues}, nil
		}
	}
	version, err := schemas.ResolveVersion(r.Kind, r.SchemaVersion)
	if err != nil {
		return nil, appcontracts.NewFixableError(err, "Use one of the available versions, or leave --schema-version out.", "")
	}
	diags, err := v.Validate(contractvalidator.Request{
		Kind:          r.Kind,
		ActualVersion: version,
		Data:          r.Data,
		IsYAML:        contractvalidator.IsLikelyYAML(r.Data),
	})
	if err != nil {
		return nil, fmt.Errorf("validate: %w", err)
	}
	return &Report{
		Diagnostics: contractvalidator.DiagnosticsResult(diags, "Fix input to match selected contract schema", r.Strict),
	}, nil
}

// AutoRequest validates content by auto-detecting its format.
type AutoRequest struct {
	Data []byte
}

// Validate detects the content format and validates accordingly.
func (r AutoRequest) Validate(v contractvalidator.SchemaValidator) (*Report, error) {
	if isLikelyJSONContent(r.Data) {
		return validateObservationContent(v, r.Data)
	}
	return validateControlContent(v, r.Data)
}

// ContentService validates one content payload using a ContentValidator strategy.
type ContentService struct {
	newValidator func() contractvalidator.SchemaValidator
}

// NewContentService constructs a content validation service with an
// injectable validator factory. Callers provide the concrete constructor.
func NewContentService(factory func() contractvalidator.SchemaValidator) *ContentService {
	return &ContentService{
		newValidator: factory,
	}
}

// Validate creates a validator and delegates to the request's validation strategy.
func (s *ContentService) Validate(req ContentValidator) (*Report, error) {
	r, err := req.Validate(s.newValidator())
	if err != nil {
		return nil, fmt.Errorf("validate content: %w", err)
	}
	return r, nil
}

func isLikelyJSONContent(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

func validateObservationContent(v contractvalidator.SchemaValidator, data []byte) (*Report, error) {
	issues, err := v.ValidateObservationJSON(data)
	if err != nil {
		return nil, fmt.Errorf("validate observation j s o n: %w", err)
	}
	validationReport := &Report{Diagnostics: issues}
	if issues.HasNoIssues() {
		validationReport.Summary.SnapshotsLoaded = 1
	}
	return validationReport, nil
}

func validateControlContent(v contractvalidator.SchemaValidator, data []byte) (*Report, error) {
	issues, err := v.ValidateControlYAML(data)
	if err != nil {
		return nil, fmt.Errorf("validate control y a m l: %w", err)
	}
	if issues == nil {
		issues = diag.NewAssessment()
	}
	validationReport := &Report{Diagnostics: issues}
	if issues.HasNoIssues() {
		validationReport.Summary.ControlsLoaded = 1
	}
	return validationReport, nil
}

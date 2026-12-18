package ui

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestEvaluateErrorWithHint_MissingObservations(t *testing.T) {
	err := EvaluateErrorWithHint(errors.New("--observations not accessible: ./observations"))
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "Next: stave lint --controls ./controls --observations ./observations") {
		t.Fatalf("expected validate hint, got: %v", err)
	}
	// metadata.DocsRef now returns a GitHub URL by default (the old
	// "run 'stave docs search …'" hint pointed at a stave subcommand
	// that never existed). When STAVE_DOCS_URL is unset, the More info
	// line should be the public docs URL.
	if !strings.Contains(err.Error(), "More info: https://www.systeminvariant.dev/docs") {
		t.Fatalf("expected GitHub docs URL, got: %v", err)
	}
}

func TestEvaluateErrorWithHint_SchemaValidation(t *testing.T) {
	err := EvaluateErrorWithHint(errors.New("failed to load observations: schema validation failed for observations/one.json"))
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "Next: stave lint --controls ./controls --observations ./observations") {
		t.Fatalf("expected validate hint, got: %v", err)
	}
}

func TestEvaluateErrorWithHint_NoControls(t *testing.T) {
	err := EvaluateErrorWithHint(errors.New("no controls in ./controls (expected .yaml files with dsl_version: ctrl.v1)"))
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "Next: stave apply --observations ./observations") {
		t.Fatalf("expected apply hint, got: %v", err)
	}
}

func TestEvaluateErrorWithHint_ControlSourceConflict(t *testing.T) {
	err := EvaluateErrorWithHint(errors.New("cannot combine explicit --controls with enabled_control_packs; remove one source to keep selection deterministic"))
	if err == nil {
		t.Fatal("expected error")
	}
	// No command shows the selected control source, so the error is
	// returned without a Next: suggestion.
	if strings.Contains(err.Error(), "Next:") {
		t.Fatalf("expected no Next: hint, got: %v", err)
	}
}

type typedHintTestError struct {
	msg string
}

func (e *typedHintTestError) Error() string { return e.msg }

func TestWithHint_PreservesSentinelAndOriginal(t *testing.T) {
	base := fmt.Errorf("wrapped: %w", &typedHintTestError{msg: "boom"})
	err := WithHint(base, ErrHintNoControls)

	if !errors.Is(err, ErrHintNoControls) {
		t.Fatalf("expected sentinel match, got: %v", err)
	}
	if _, ok := errors.AsType[*typedHintTestError](err); !ok {
		t.Fatalf("expected typed error match, got: %v", err)
	}
}

func TestSuggestForError_UsesSentinelLookup(t *testing.T) {
	err := WithHint(errors.New("irrelevant message"), ErrHintNoSnapshots)
	hint := SuggestForError(err)
	if hint.NextCommand == "" {
		t.Fatalf("expected sentinel hint, got: %+v", hint)
	}
	if !strings.Contains(hint.NextCommand, "stave lint") {
		t.Fatalf("expected validate command, got: %q", hint.NextCommand)
	}
}

func TestBuildSearchQueryFromError_LimitsTokenCount(t *testing.T) {
	query := buildSearchQueryFromError("one two three four five six seven")
	if query != "one two three four five" {
		t.Fatalf("expected limited query, got %q", query)
	}
}

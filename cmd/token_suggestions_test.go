package cmd

import (
	"strings"
	"testing"

	"github.com/sufield/stave/internal/cli/ui"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

func TestParseOutputFormat_IsCaseInsensitive(t *testing.T) {
	got, err := ui.ParseOutputFormat("JSON")
	if err != nil {
		t.Fatalf("ParseOutputFormat returned error: %v", err)
	}
	if got != appcontracts.FormatJSON {
		t.Fatalf("ParseOutputFormat(JSON)=%q, want %q", got, appcontracts.FormatJSON)
	}
}

func TestParseOutputFormat_SuggestsClosestValue(t *testing.T) {
	_, err := ui.ParseOutputFormat("jsn")
	if err == nil {
		t.Fatal("expected error for invalid format")
	}
	if !strings.Contains(err.Error(), `Did you mean "json"?`) {
		t.Fatalf("expected suggestion, got: %v", err)
	}
}

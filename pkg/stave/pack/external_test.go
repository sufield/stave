package pack

import (
	"slices"
	"strings"
	"testing"
)

// Load and ServicesForPack are only called outside this repository.
func TestLoadAndServicesForPack(t *testing.T) {
	p, err := Load("entropy")
	if err != nil {
		t.Fatal(err)
	}
	if got := ServicesForPack(p, cat); !slices.Contains(got, "iam") || slices.Contains(got, "other") {
		t.Errorf("services of entropy = %v, want iam and not other", got)
	}
	if _, err := Load("nope"); err == nil || !strings.Contains(err.Error(), "entropy, quick") {
		t.Errorf("unknown pack: %v, want an error that names the packs", err)
	}
}

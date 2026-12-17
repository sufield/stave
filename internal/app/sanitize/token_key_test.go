package sanitize

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
)

// Every hash token, including account IDs in property values, must come
// from the caller's keyed token function, never from an unkeyed hash.
func TestSanitize_UsesCallerToken(t *testing.T) {
	snaps := []asset.Snapshot{{Assets: []asset.Asset{{
		ID:         "a1",
		Properties: map[string]any{"principal": "arn:aws:iam::111122223333:root"},
	}}}}
	Sanitize(snaps, testConfig())
	if got := string(snaps[0].Assets[0].ID); got != "tok(a1)" {
		t.Errorf("asset ID = %q, want tok(a1)", got)
	}
	if got := snaps[0].Assets[0].Properties["principal"]; got != "arn:aws:iam::tok(111122223333):root" {
		t.Errorf("principal = %q, want the account ID replaced by the caller's token", got)
	}
}

func TestSanitize_RequiresToken(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Sanitize with no Token must panic, not fall back to an unkeyed hash")
		}
	}()
	Sanitize([]asset.Snapshot{{Assets: []asset.Asset{{ID: "a1"}}}}, DefaultConfig())
}

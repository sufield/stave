package ci

import (
	"strings"
	"testing"
)

// A baseline finding whose asset is missing is no longer counted as resolved,
// but --warn-on-resolved must still warn about it.
func TestBaselineWarnResolvedNamesNotSeen(t *testing.T) {
	var b strings.Builder
	BaselineWarnResolved(&b, []byte(`{"summary":{"resolved_findings":0,"not_seen_findings":2}}`))
	if !strings.Contains(b.String(), "2 baseline finding(s) not seen") {
		t.Errorf("got %q", b.String())
	}
}

package compliancemapping

import (
	"strings"
	"testing"
)

// SupportedFrameworks must list exactly the frameworks in frameworkFiles,
// so adding a mapping file cannot leave the help text and the
// "unknown framework" error out of date.
func TestSupportedFrameworks_MatchesFrameworkFiles(t *testing.T) {
	saved := frameworkFiles
	t.Cleanup(func() { frameworkFiles = saved })
	frameworkFiles = map[string]string{"zz-v1": "zz.json", "aicm-v1.1": "aicm-v1.1.json"}

	if got, want := SupportedFrameworks(), "aicm-v1.1, zz-v1"; got != want {
		t.Errorf("SupportedFrameworks() = %q, want %q", got, want)
	}
	if !strings.Contains(SupportedFrameworks(), "zz-v1") {
		t.Error("new framework missing")
	}
}

package cmd

import (
	"strings"
	"testing"
)

// A panic before the sanitizer exists uses the fallback patterns.
func TestFallbackScrubMessage_EveryPartition(t *testing.T) {
	for _, arn := range []string{"arn:aws:s3:::acme-pii", "arn:aws-us-gov:s3:::acme-pii", "arn:aws-cn:iam::111122223333:role/acme-pii"} {
		if got := fallbackScrubMessage("load " + arn + " failed"); strings.Contains(got, "acme") {
			t.Errorf("%s: %q", arn, got)
		}
	}
}

package sanitize

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
)

// Sanitized snapshots must not carry the names of other resources, IP
// addresses or emails found in property values, but must keep the
// values controls evaluate on (public CIDRs, wildcards, ARN structure).
func TestSnapshot_ScrubsReferencesInPropertyValues(t *testing.T) {
	s := New(WithIDSanitization(true), WithTokenKey([]byte("k")))
	snap := asset.Snapshot{Assets: []asset.Asset{{
		ID:   "arn:aws:s3:::acme-data",
		Type: "aws_s3_bucket",
		Properties: map[string]any{
			"logging":     map[string]any{"target_bucket": "acme-logs-777"},
			"kms_key":     "arn:aws:kms:us-east-1:123456789012:key/abcd-1234",
			"allowed_ips": []any{"203.0.113.7", "10.1.2.3/32", "2001:db8::1"},
			"replication": map[string]any{"dest": "arn:aws-cn:s3:::cn-bucket"},
			"description": "owned by bob@example.com",
			"owner":       map[string]any{"display_name": "Alice Smith"},
			// Must survive: evaluation depends on these.
			"open_cidrs":   []any{"0.0.0.0/0", "::/0"},
			"any_resource": "arn:aws:s3:::*",
			"public":       true,
		},
	}}}

	out := s.Snapshot(snap)
	raw, err := json.Marshal(out.Assets[0].Properties)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)

	for _, leak := range []string{
		"acme-logs-777", "abcd-1234", "123456789012", "203.0.113.7", "10.1.2.3",
		"2001:db8::1", "cn-bucket", "bob@example.com", "Alice Smith",
	} {
		if strings.Contains(got, leak) {
			t.Errorf("sanitized properties still contain %q:\n%s", leak, got)
		}
	}
	for _, keep := range []string{
		`"0.0.0.0/0"`, `"::/0"`, `"arn:aws:s3:::*"`, `"public":true`,
		"arn:aws:kms:us-east-1:", ":key/", "/32", "arn:aws-cn:s3:::",
	} {
		if !strings.Contains(got, keep) {
			t.Errorf("sanitized properties lost %q needed for evaluation:\n%s", keep, got)
		}
	}
}

// The same value gets the same token everywhere, so references still match.
func TestSnapshot_ValueTokensAreConsistent(t *testing.T) {
	s := New(WithIDSanitization(true), WithTokenKey([]byte("k")))
	snap := asset.Snapshot{Assets: []asset.Asset{{
		ID: "arn:aws:s3:::a", Type: "aws_s3_bucket",
		Properties: map[string]any{"x": "203.0.113.7", "y": "203.0.113.7"},
	}}}
	p := s.Snapshot(snap).Assets[0].Properties
	if p["x"] != p["y"] {
		t.Errorf("same IP tokenized differently: %v vs %v", p["x"], p["y"])
	}
}

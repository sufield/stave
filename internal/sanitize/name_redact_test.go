package sanitize

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sufield/stave/internal/core/asset"
)

// Properties outside the fixed key profile (storage.name, a log target on
// another asset, an IAM user name) still carry resource names. Snapshot
// must replace every occurrence of a known asset or identity name, using
// the same token the ID scrub uses, so the output names nothing.
func TestSnapshot_RedactsKnownNamesInAllProperties(t *testing.T) {
	snap := asset.Snapshot{
		Assets: []asset.Asset{
			{
				ID:   "arn:aws:s3:::acme-customer-uploads",
				Type: "aws_s3_bucket",
				Properties: map[string]any{"storage": map[string]any{
					"kind": "bucket",
					"name": "acme-customer-uploads",
				}},
			},
			{
				ID:   "arn:aws:s3:::acme-logs",
				Type: "aws_s3_bucket",
				Properties: map[string]any{"storage": map[string]any{
					"kind":    "bucket",
					"logging": map[string]any{"targets": []any{"arn:aws:s3:::acme-customer-uploads/logs/"}},
					"by_name": map[string]any{"acme-customer-uploads": true},
				}},
			},
		},
		Identities: []asset.CloudIdentity{{
			ID:         "arn:aws:iam::111122223333:user/jane.doe",
			Type:       "aws_iam_user",
			Properties: map[string]any{"user_name": "jane.doe"},
		}},
	}

	san := New(WithIDSanitization(true))
	out := san.Snapshot(snap)
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, leaked := range []string{"acme-customer-uploads", "acme-logs", "jane.doe"} {
		if strings.Contains(text, leaked) {
			t.Errorf("sanitized snapshot still contains %q:\n%s", leaked, text)
		}
	}
	if want := san.token("acme-customer-uploads"); !strings.Contains(text, want) {
		t.Errorf("want the ID scrub's token %s in place of the name:\n%s", want, text)
	}
	if got := out.Assets[0].Properties["storage"].(map[string]any)["kind"]; got != "bucket" {
		t.Errorf("storage.kind = %v, want bucket kept so controls still evaluate", got)
	}
}

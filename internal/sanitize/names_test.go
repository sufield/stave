package sanitize

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
)

func TestAddNames(t *testing.T) {
	s := New(WithIDSanitization(true))
	s.AddNames(asset.Snapshot{
		Assets: []asset.Asset{
			{ID: "arn:aws-us-gov:s3:::mybucket"},
			{ID: "sg-0001", Properties: map[string]any{"network": map[string]any{"name": "webgroup", "open": true}}},
		},
		Identities: []asset.CloudIdentity{{ID: "arn:aws:iam::111122223333:user/jane"}},
	})
	for _, name := range []string{"arn:aws-us-gov:s3:::mybucket", "mybucket", "sg-0001", "webgroup", "jane"} {
		if !s.IsName(name) {
			t.Errorf("IsName(%q) = false", name)
		}
	}
	for _, field := range []string{"network", "name", "open", "public_read", ""} {
		if s.IsName(field) {
			t.Errorf("IsName(%q) = true for a field name", field)
		}
	}
}

func TestResourceID_ARNOfOtherPartitions(t *testing.T) {
	s := New(WithIDSanitization(true))
	for _, prefix := range []string{"arn:aws-us-gov:s3:::", "arn:aws-cn:s3:::"} {
		if got, want := s.ID(prefix+"mybucket"), prefix+s.token("mybucket"); got != want {
			t.Errorf("ID = %q, want %q", got, want)
		}
	}
}

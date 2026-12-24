package plan

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestPrepareModes(t *testing.T) {
	cases := []struct {
		name string
		opts options
		want string // empty: valid
	}{
		{"services", options{services: []string{"s3"}, format: "text"}, ""},
		{"pack", options{pack: "entropy", format: "text"}, ""},
		{"observations", options{observations: "obs", format: "json"}, ""},
		{"packs", options{packs: true, format: "text"}, ""},
		{"none", options{format: "text"}, "provide --services"},
		{"two modes", options{packs: true, services: []string{"s3"}, format: "text"}, "only one of"},
		{"three modes", options{pack: "x", observations: "o", packs: true, format: "text"}, "only one of"},
		{"bad format", options{packs: true, format: "yaml"}, "yaml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.opts
			err := o.Prepare(&cobra.Command{})
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Prepare: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("Prepare error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

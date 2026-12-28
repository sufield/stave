package diff

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
)

func driftCmd(t *testing.T, flags ...string) (*cobra.Command, *options) {
	t.Helper()
	opts := newOptions()
	cmd := &cobra.Command{}
	opts.BindFlags(cmd)
	if err := cmd.Flags().Parse(flags); err != nil {
		t.Fatal(err)
	}
	return cmd, opts
}

func TestResolveDrift(t *testing.T) {
	cases := []struct {
		name     string
		flags    []string
		args     []string
		wantMode mode
		wantFmt  string
		wantErr  string
	}{
		{"latest two", []string{"--drift"}, nil, modeDriftLatest, "text", ""},
		{"two files", []string{"--drift"}, []string{"a.json", "b.json"}, modeDriftFiles, "text", ""},
		{"json", []string{"--drift", "--format", "json"}, nil, modeDriftLatest, "json", ""},
		{"one arg", []string{"--drift"}, []string{"a.json"}, 0, "", "two snapshot files"},
		{"eval flag", []string{"--drift", "--controls", "c"}, nil, 0, "", "--controls"},
		{"filter on files", []string{"--drift", "--asset-id", "x"}, []string{"a.json", "b.json"}, 0, "", "--asset-id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.Mkdir("observations", 0o750); err != nil {
				t.Fatal(err)
			}
			cmd, opts := driftCmd(t, tc.flags...)
			err := opts.resolveDrift(cmd, tc.args)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveDrift error = %v, want it to mention %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveDrift: %v", err)
			}
			if opts.mode != tc.wantMode || opts.Format != tc.wantFmt {
				t.Fatalf("mode=%v format=%q, want mode=%v format=%q", opts.mode, opts.Format, tc.wantMode, tc.wantFmt)
			}
		})
	}
}

func TestDriftOnlyFlagsRejectedForFindings(t *testing.T) {
	cmd, _ := driftCmd(t, "--change-type", "PROVISIONED")
	err := cliflags.RequireWith(cmd, "drift", driftOnly...)
	if err == nil || !strings.Contains(err.Error(), "--change-type") {
		t.Fatalf("RequireWith error = %v, want --change-type", err)
	}
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A typing mistake is refused, with the reason, and doesn't change the file.
func TestExemptChecksWhatItSaves(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "own"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "own", "CTL.OWN.BUCKET.001.yaml"), []byte(strings.ReplaceAll(actionTestControl, "CTL.TEST.PUBLIC.001", "CTL.OWN.BUCKET.001")))
	const before = "schema_version: \"1\"\n"
	in := func(days int) string {
		return "review_by: \"" + time.Now().UTC().AddDate(0, 0, days).Format("2006-01-02") + "\""
	}
	acknowledge := []string{"exempt", "acknowledge", "--file", "a.yaml", "--asset-id", "b", "--reason", "r", "--approver", "a", "--expires", "2099-01-01"}
	except := []string{"exempt", "except", "--file", "a.yaml", "--asset-id", "b"}
	known := []string{"--control-id", "CTL.S3.PUBLIC.001"}
	for name, tc := range map[string]struct {
		command, args []string
		code          int
		want          []string // in the file, or in the message when code is 2
	}{
		"space after the comma": {acknowledge, append([]string{"--compensating", "CTL.S3.PUBLIC.002, CTL.S3.ACCESS.001,"}, known...), 0, []string{"- CTL.S3.PUBLIC.002\n", "- CTL.S3.ACCESS.001\n"}},
		"unknown compensating":  {acknowledge, append([]string{"--compensating", "CTL.S3.PUBLIC.0002"}, known...), 2, []string{"--compensating", "CTL.S3.PUBLIC.0002", "--controls"}},
		"cadence in days":       {acknowledge, append([]string{"--review-cadence", "90d"}, known...), 0, []string{in(90)}},
		"cadence with a typo":   {acknowledge, append([]string{"--review-cadence", "quartely"}, known...), 2, []string{"--review-cadence", "quartely", "quarterly", "90d"}},
		"cadence of zero":       {acknowledge, append([]string{"--review-cadence", "0d"}, known...), 2, []string{"--review-cadence"}},
		"cadence under a day":   {acknowledge, append([]string{"--review-cadence", "90m"}, known...), 2, []string{"--review-cadence"}},
		"unknown control":       {acknowledge, []string{"--control-id", "CTL.S3.PUBLIC.0001"}, 2, []string{"--control-id", "CTL.S3.PUBLIC.0001", "--controls"}},
		"own control":           {acknowledge, []string{"--control-id", "CTL.OWN.BUCKET.001", "--controls", "own"}, 0, []string{"control_id: CTL.OWN.BUCKET.001\n"}},
		"except, unknown":       {except, []string{"--control-id", "CTL.S3.PUBLIC.0001"}, 2, []string{"--control-id", "CTL.S3.PUBLIC.0001"}},
		"except, own control":   {except, []string{"--control-id", "CTL.OWN.BUCKET.001", "--controls", "own"}, 0, []string{"control_id: CTL.OWN.BUCKET.001\n"}},
	} {
		file := filepath.Join(dir, "a.yaml")
		writeFile(t, file, []byte(before))
		code, out := staveOut(t, dir, nil, append(append([]string{}, tc.command...), tc.args...)...)
		if code != tc.code {
			t.Errorf("%s: exit %d, want %d\n%s", name, code, tc.code, out)
			continue
		}
		saved := readFile(t, file)
		if code == 2 {
			if saved != before {
				t.Errorf("%s: refused, but the file changed:\n%s", name, saved)
			}
			saved = out
		} else if code, out := staveOut(t, dir, nil, "exempt", "list", "--file", "a.yaml"); code != 0 {
			t.Errorf("%s: saved, but the file can't be read: %s", name, out)
		}
		for _, want := range tc.want {
			if !strings.Contains(saved, want) {
				t.Errorf("%s: no %q in:\n%s", name, want, saved)
			}
		}
	}
}

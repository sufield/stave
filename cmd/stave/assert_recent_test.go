package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// In a folder that several teams share, one fresh file must not hide that
// another team's collector stopped.
func TestAssertRecentChecksEveryCollector(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary many times")
	}
	file := func(day, generatedBy string) string {
		if generatedBy != "" {
			generatedBy = `"generated_by":` + generatedBy + `,`
		}
		return fmt.Sprintf(`{"schema_version":"obs.v0.1","captured_at":"2026-01-%sT00:00:00Z","source":"deployed",%s
			"assets":[{"id":"b%s","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"}}}]}`, day, generatedBy, day)
	}
	const (
		teamA  = `{"source_type":"aws","tool":"scan","tool_version":"1","collected_by":"team-a"}`
		teamA2 = `{"source_type":"aws","tool":"scan","tool_version":"2","collected_by":"team-a"}`
		teamB  = `{"source_type":"aws","tool":"scan","collected_by":"team-b"}`
	)
	for name, tc := range map[string]struct {
		files    []string
		sanitize bool
		want     []string // in the error; none: not too old
		not      []string
	}{
		"one team stopped":     {files: []string{file("10", teamA), file("05", teamB)}, want: []string{"collected_by=team-b", "2026-01-05T00:00:00Z", "120 hours ago"}, not: []string{"team-a"}},
		"both stopped":         {files: []string{file("06", teamA), file("05", teamB)}, want: []string{"team-a", "96 hours ago", "team-b", "120 hours ago"}},
		"both fresh":           {files: []string{file("09", teamA), file("10", teamB)}},
		"newest of a group":    {files: []string{file("01", teamA), file("10", teamA)}},
		"a new tool version":   {files: []string{file("01", teamA), file("10", teamA2)}},
		"no generated_by":      {files: []string{file("10", teamA), file("04", ""), file("05", "")}, want: []string{"files without generated_by", "120 hours ago"}, not: []string{"team-a", "144"}},
		"names stay out of it": {files: []string{file("10", teamA), file("05", teamB)}, sanitize: true, want: []string{"collected_by=SANITIZED_", "120 hours ago"}, not: []string{"team-b"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for i, data := range tc.files {
				writeFile(t, filepath.Join(dir, fmt.Sprintf("%d.json", i)), []byte(data))
			}
			for _, command := range []string{"apply", "lint"} {
				args := []string{command, "--observations", dir, "--eval-time", "2026-01-10T00:00:00Z", "--assert-recent", "48h"}
				if tc.sanitize {
					args = append(args, "--sanitize")
				}
				c := exec.CommandContext(t.Context(), "stave", args...)
				var stderr strings.Builder
				c.Stderr = &stderr
				_ = c.Run() // the exit code is checked below
				if stale := c.ProcessState.ExitCode() == 2; stale != (tc.want != nil) {
					t.Errorf("%s: exit %d, too old: want %t\n%s", command, c.ProcessState.ExitCode(), tc.want != nil, stderr.String())
				}
				for _, part := range tc.want {
					if !strings.Contains(stderr.String(), part) {
						t.Errorf("%s: error does not say %q:\n%s", command, part, stderr.String())
					}
				}
				for _, part := range tc.not {
					if strings.Contains(stderr.String(), part) {
						t.Errorf("%s: error says %q:\n%s", command, part, stderr.String())
					}
				}
			}
		})
	}
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Teams choose their own file names in a shared folder, so a name must never
// decide a result.
func TestRenamingFilesChangesNothing(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary many times")
	}
	file := func(at, collectedBy, assets string) string {
		return fmt.Sprintf(`{"schema_version":"obs.v0.1","captured_at":"2026-01-0%sT00:00:00Z","source":"deployed",
			"generated_by":{"source_type":"test","collected_by":%q},"assets":[%s]}`, at, collectedBy, assets)
	}
	// The bucket is indexed by the knowledge base on day 1 and not on day 2.
	bucket := func(name string, public bool) string {
		return fmt.Sprintf(`{"id":%[1]q,"type":"aws_s3_bucket","vendor":"aws","properties":{
			"ai":{"knowledge_base":{"target_bucket_arn":"arn:aws:s3:::one"}},
			"storage":{"kind":"bucket","tags":{"data-classification":"phi"},"access":{"public_read":%[2]t}}}}`, name, public)
	}
	base := func(target string) string {
		return fmt.Sprintf(`{"id":"kb","type":"aws_bedrock_knowledge_base","vendor":"aws","properties":{"ai":{"knowledge_base":{"target_bucket_arn":"arn:aws:s3:::%s"}}}}`, target)
	}
	unread := func(name string) string {
		return fmt.Sprintf(`{"id":%q,"type":"test_thing","vendor":"aws","properties":{"n":1}}`, name)
	}
	eval := []string{"--eval-time", "2026-01-05T00:00:00Z", "-f", "json"}

	for name, tc := range map[string]struct {
		files []string
		exit  int // of apply; 2: lint fails too
	}{
		"disjoint files of one time": {[]string{file("2", "a", bucket("a", true)+","+unread("a1")), file("2", "b", bucket("b", true)+","+unread("b1"))}, 3},
		"identical copies":           {[]string{file("2", "a", bucket("a", true)), file("2", "a", bucket("a", true))}, 3},
		"newest wins":                {[]string{file("1", "a", bucket("a", true)+","+base("one")), file("2", "a", bucket("a", true)+","+base("two"))}, 3},
		"conflict at one time":       {[]string{file("2", "a", bucket("a", true)), file("2", "b", bucket("a", false))}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			run := func(names []string, args ...string) (string, int) {
				dir := filepath.Join(t.TempDir(), "obs") // the report names the folder
				if err := os.Mkdir(dir, 0o750); err != nil {
					t.Fatal(err)
				}
				for i, data := range tc.files {
					writeFile(t, filepath.Join(dir, names[i]), []byte(data))
				}
				c := exec.CommandContext(t.Context(), "stave", append(args, "--observations", dir)...)
				out, err := c.Output()
				var exit *exec.ExitError
				if err != nil && !errors.As(err, &exit) {
					t.Fatal(err)
				}
				var report map[string]any
				if json.Unmarshal(out, &report) == nil {
					if r, ok := report["run"].(map[string]any); ok {
						delete(r, "input_hashes") // lists the files by name
					}
					out, _ = json.Marshal(report)
				}
				return strings.ReplaceAll(string(out), dir, "DIR"), c.ProcessState.ExitCode()
			}
			for _, args := range [][]string{
				append([]string{"apply", "--include-atomic", "--max-unsafe", "12h"}, eval...),
				append([]string{"lint"}, eval...),
				{"plan", "-f", "json"},
			} {
				out, exit := run([]string{"1.json", "2.json"}, args...)
				renamed, renamedExit := run([]string{"2.json", "1.json"}, args...)
				if out != renamed || exit != renamedExit {
					t.Errorf("%s: renaming the files changed the result (exit %d, then %d):\n%s\n%s", args[0], exit, renamedExit, out, renamed)
				}
				if (args[0] == "apply" || tc.exit == 2) && exit != tc.exit {
					t.Errorf("%s: exit %d, want %d", args[0], exit, tc.exit)
				}
			}
		})
	}
}

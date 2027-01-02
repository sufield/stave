package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/cmd"
	"github.com/sufield/stave/cmd/cmdutil"
	"github.com/sufield/stave/internal/adapters/output/dto"
)

// The fixture in testdata/sanitize fills the whole report. Every name in it
// contains "canary", so a leaked name is found even when it is not an asset ID.
const sanitizeFixture = "testdata/sanitize"

var (
	arnRe     = regexp.MustCompile(`arn:aws[a-z-]*:[^\s"]+`)
	accountRe = regexp.MustCompile(`\b\d{12}\b`)
)

// TestSanitizeLeaksNothing runs every command of the command tree that can
// print a name, in every format, and fails if an asset ID, ARN, account ID or
// name from the input is anywhere in stdout, stderr or the trace file. It does
// so with the ARNs of each AWS partition, and with STAVE_SANITIZE too.
func TestSanitizeLeaksNothing(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary many times")
	}
	for _, partition := range []string{"aws", "aws-us-gov", "aws-cn"} {
		t.Run(partition, func(t *testing.T) {
			t.Parallel()
			testLeaks(t, partition)
		})
	}
}

// copyFixture copies the fixture and moves its ARNs to partition.
func copyFixture(t *testing.T, partition string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(sanitizeFixture)); err != nil {
		t.Fatal(err)
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		writeFile(t, path, []byte(strings.ReplaceAll(readFile(t, path), "arn:aws:", "arn:"+partition+":")))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func testLeaks(t *testing.T, partition string) {
	t.Helper()
	fixture := copyFixture(t, partition)
	runStave := func(t *testing.T, args ...string) (stdout, stderr []byte) {
		t.Helper()
		return runStaveIn(t, fixture, args...)
	}
	secrets := append(inputIdentifiers(t, fixture), fixture) // its path: a home folder holds a user name

	eval := []string{"--observations", "obs", "--controls", "builtin,./controls", "--eval-time", "2026-01-15T00:00:00Z", "--max-unsafe", "12h"}
	apply := slices.Concat([]string{"apply", "--acknowledgment-file", "acceptance.yaml"}, eval)
	with := func(base []string, extra ...string) []string { return slices.Concat(base, extra) }

	// Raw evaluation files, for the commands that read them.
	dir := t.TempDir()
	after := filepath.Join(dir, "after.json")
	raw, _ := runStave(t, with(apply, "--include-atomic", "-f", "json")...)
	writeFile(t, after, raw)
	beforeObs := filepath.Join(dir, "before-obs")
	if err := os.Mkdir(beforeObs, 0o750); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(fixture, "obs", "2026-01-09T000000Z.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(beforeObs, "a.json"), first)
	before := filepath.Join(dir, "before.json")
	b, _ := runStave(t, "apply", "--observations", beforeObs, "--eval-time", "2026-01-15T00:00:00Z", "--max-unsafe", "12h", "--include-atomic", "-f", "json")
	writeFile(t, before, b)

	if partition == "aws" { // the other partitions fill the same fields
		requireFilled(t, raw)
	}
	// Finding, issue and fact IDs are plain hashes of the asset ID: anyone
	// can use one to check a guessed name.
	secrets = append(secrets, hashedIDs(t, raw)...)

	diffDirs := []string{"diff", beforeObs, "obs", "--controls", "builtin,./controls", "--eval-time", "2026-01-15T00:00:00Z", "--max-unsafe", "12h"}
	finding := with([]string{"diagnose", "finding", "--control-id", "CTL.TEST.SHAPES.001", "--asset-id", "arn:" + partition + ":s3:::canary-phi-bucket"}, eval...)
	drift := []string{"diff", "--drift", "--observations", "obs"}
	driftFiles := []string{"diff", "--drift", "obs/2026-01-09T000000Z.json", "obs/2026-01-11T000000Z.json"}
	lint := []string{"lint", "--observations", "obs", "--controls", "builtin,./controls", "--eval-time", "2026-01-15T00:00:00Z", "--all"}

	trace := []string{"diagnose", "trace", "--controls", "./controls", "--control", "CTL.TEST.SHAPES.001",
		"--observation", "obs/2026-01-11T000000Z.json", "--asset-id", "arn:" + partition + ":s3:::canary-phi-bucket"}
	traceNames := slices.Clone(trace)
	traceNames[slices.Index(trace, "CTL.TEST.SHAPES.001")] = "CTL.TEST.NAMES.001"
	bisect := []string{"diagnose", "bisect", "--observations", "obs", "--controls", "./controls", "--control-id", "CTL.TEST.SHAPES.001",
		"--resource", "arn:" + partition + ":s3:::canary-phi-bucket", "--eval-time", "2026-01-15T00:00:00Z"}
	baseline := filepath.Join(dir, "baseline.json")
	runStave(t, "ci", "baseline", "save", "--in", before, "--out", baseline)

	runs := map[string][]string{
		"apply json":                with(apply, "--include-atomic", "-f", "json"),
		"apply json compound only":  with(apply, "-f", "json"),
		"apply sarif":               with(apply, "--include-atomic", "-f", "sarif"),
		"apply text":                apply,
		"apply text atomic":         with(apply, "--include-atomic"),
		"apply text verbose":        with(apply, "--include-atomic", "-v"),
		"apply text findings":       with(apply, "--findings-only"),
		"apply text indeterminate":  with(apply, "--indeterminate-only"),
		"apply all":                 with(apply, "--all"),
		"apply debug log":           with(apply, "--log-level", "debug"),
		"diagnose text":             with([]string{"diagnose"}, eval...),
		"diagnose json":             with([]string{"diagnose", "-f", "json"}, eval...),
		"diagnose previous output":  with([]string{"diagnose", "-f", "json", "-p", after}, eval...),
		"diagnose finding text":     with(finding, "-f", "text"),
		"diagnose finding json":     with(finding, "-f", "json"),
		"diff directories json":     diffDirs,
		"diff evaluations json":     {"diff", before, after},
		"diff evaluations text":     {"diff", before, after, "-f", "text"},
		"diff drift text":           drift,
		"diff drift json":           with(drift, "-f", "json"),
		"diff drift files text":     with(driftFiles, "-f", "text"),
		"diff drift files json":     with(driftFiles, "-f", "json"),
		"lint text":                 with(lint, "-f", "text"),
		"lint json":                 with(lint, "-f", "json"),
		"lint sarif":                with(lint, "-f", "sarif"),
		"lint contract check":       with(lint, "--check", "collector-contract"),
		"lint one observation file": {"lint", "--kind", "observation", "--in", "obs/2026-01-11T000000Z.json"},
		"trace text":                trace,
		"trace json":                with(trace, "-f", "json"),
		"trace names text":          traceNames,
		"trace names json":          with(traceNames, "-f", "json"),
		"bisect text":               bisect,
		"bisect json":               with(bisect, "-f", "json"),
		"bisect scan text":          with(bisect, "--mode", "scan"),
		"bisect scan json":          with(bisect, "--mode", "scan", "-f", "json"),
		"baseline check":            {"ci", "baseline", "check", "--in", after, "--baseline", baseline},
		"gate any":                  {"ci", "gate", "--policy", "fail_on_any_violation", "--in", after},
		"gate new":                  {"ci", "gate", "--policy", "fail_on_new_violation", "--in", after, "--baseline", baseline},
		"gate overdue":              with([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming"}, eval...),
		"gate any json":             {"ci", "gate", "--policy", "fail_on_any_violation", "--in", after, "-f", "json"},
		"gate new json":             {"ci", "gate", "--policy", "fail_on_new_violation", "--in", after, "--baseline", baseline, "-f", "json"},
		"gate overdue json":         with([]string{"ci", "gate", "--policy", "fail_on_overdue_upcoming", "-f", "json"}, eval...),
		"plan observations text":    {"plan", "--observations", "obs", "--controls", "./controls"},
		"plan observations json":    {"plan", "--observations", "obs", "--controls", "./controls", "-f", "json"},
	}
	for name, args := range runs {
		check := func(t *testing.T, stdout, stderr []byte) {
			t.Helper()
			if len(stdout)+len(stderr) == 0 {
				t.Fatal("no output to check")
			}
			reportLeaks(t, "stdout", stdout, secrets)
			reportLeaks(t, "stderr", stderr, secrets)
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stdout, stderr := runStave(t, with(args, "--sanitize")...)
			check(t, stdout, stderr)
		})
		if partition != "aws" || !slices.Contains([]string{"apply text", "lint text", "diagnose text", "diagnose finding text", "diff directories json", "trace text", "trace json", "bisect text", "baseline check", "gate overdue", "plan observations text"}, name) {
			continue // the variable sets the same flag: one run for each command is enough
		}
		t.Run(name+" by variable", func(t *testing.T) {
			t.Parallel()
			stdout, stderr := runStaveEnv(t, fixture, []string{"STAVE_SANITIZE=1"}, args...)
			check(t, stdout, stderr)
		})
	}
	if partition == "aws" {
		requireEveryCommand(t, runs)
	}

	t.Run("apply trace file", func(t *testing.T) {
		t.Parallel()
		file := filepath.Join(t.TempDir(), "trace.json")
		runStave(t, with(apply, "--trace", file, "--sanitize")...)
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		reportLeaks(t, "trace", data, secrets)
	})
}

// refusesSanitize are the commands that keep names: they write them to a file
// that must hold the real ones, or list that file. Under --sanitize and
// STAVE_SANITIZE they stop before they print or write anything.
var refusesSanitize = map[string][]string{
	"stave ci baseline save":   {"--in", "canary.json", "--out", "canary-out.json"},
	"stave exempt acknowledge": {"--control-id", "CTL.A.B.001", "--asset-id", "canary", "--reason", "r", "--approver", "a", "--expires", "2099-01-01", "--file", "canary-out.json"},
	"stave exempt except":      {"--control-id", "CTL.A.B.001", "--asset-id", "canary", "--file", "canary-out.json"},
	"stave exempt asset":       {"--pattern", "canary", "--file", "canary-out.json"},
	"stave exempt list":        {"--file", "acceptance.yaml"},
	"stave exempt remove":      {"--id", "CTL.A.B.001@canary", "--file", "acceptance.yaml"},
}

// readsNoNames are the commands that read no snapshot and no file made from one.
var readsNoNames = map[string][]string{
	"stave version":              nil,
	"stave completion":           {"bash"},
	"stave gen-man":              {"."},
	"stave diagnose control":     {"CTL.S3.PUBLIC.001"},
	"stave diagnose fingerprint": {"--controls", "./controls"},
}

// requireEveryCommand fails when a command of the tree is in none of the lists.
func requireEveryCommand(t *testing.T, runs map[string][]string) {
	t.Helper()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]bool{}
	for _, args := range runs {
		c, _, err := app.Root.Find(args)
		if err != nil {
			t.Fatal(err)
		}
		checked[c.CommandPath()] = true
	}
	walkRunnable(app.Root, func(c *cobra.Command) {
		p := c.CommandPath()
		_, refuses := refusesSanitize[p]
		_, nameless := readsNoNames[p]
		if !checked[p] && !refuses && !nameless {
			t.Errorf("%s is not checked for leaks: add a run to testLeaks, or an entry to refusesSanitize or readsNoNames", p)
		}
	})
}

func walkRunnable(c *cobra.Command, visit func(*cobra.Command)) {
	if c.Runnable() && c.Annotations[cmdutil.AnnotationGroup] == "" {
		visit(c)
	}
	for _, sub := range c.Commands() {
		walkRunnable(sub, visit)
	}
}

// staveCmd returns the program with args, in dir, with extra variables.
func staveCmd(t *testing.T, dir string, vars []string, args ...string) *exec.Cmd {
	t.Helper()
	c := exec.CommandContext(t.Context(), "stave", args...)
	c.Dir = dir
	c.Env = slices.Concat(os.Environ(), []string{"STAVE_ASSESSMENT_CACHE="}, vars)
	return c
}

func TestSanitizeRefusedWhereNamesAreKept(t *testing.T) {
	t.Parallel()
	for path, flags := range refusesSanitize {
		args := append(strings.Fields(path)[1:], flags...)
		for source, c := range map[string]func(string) *exec.Cmd{
			"--sanitize":     func(dir string) *exec.Cmd { return staveCmd(t, dir, nil, append(slices.Clone(args), "--sanitize")...) },
			"STAVE_SANITIZE": func(dir string) *exec.Cmd { return staveCmd(t, dir, []string{"STAVE_SANITIZE=1"}, args...) },
		} {
			t.Run(path+" "+source, func(t *testing.T) {
				t.Parallel()
				dir := copyFixture(t, "aws")
				run := c(dir)
				out, _ := run.CombinedOutput()
				if code := run.ProcessState.ExitCode(); code != 2 || !strings.Contains(string(out), source) {
					t.Errorf("exit %d, want 2 and %s in the message:\n%s", code, source, out)
				}
				reportLeaks(t, "output", out, []string{"canary"})
				if _, err := os.Stat(filepath.Join(dir, "canary-out.json")); err == nil {
					t.Error("wrote a file")
				}
			})
		}
	}
}

func TestSanitizeVariableWhereNoNamesAreRead(t *testing.T) {
	t.Parallel()
	for path, flags := range readsNoNames {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			c := staveCmd(t, copyFixture(t, "aws"), []string{"STAVE_SANITIZE=1"}, append(strings.Fields(path)[1:], flags...)...)
			if out, err := c.CombinedOutput(); err != nil {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
}

// TestSanitizeLeaksNothingInErrors does the same for commands that fail.
func TestSanitizeLeaksNothingInErrors(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary many times")
	}
	const asset = `{"id":"canarybucket","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":{"kind":"bucket"}}}`
	snapshot := func(assets string) string {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a.json"), []byte(
			`{"schema_version":"obs.v0.1","captured_at":"2026-01-01T00:00:00Z","source":"deployed","assets":[`+assets+`]}`))
		return dir
	}
	// Two files that disagree about one asset, under a key that is its name.
	conflicting := func() string {
		dir := snapshot(strings.Replace(asset, `"properties":{`, `"properties":{"canarybucket":1,`, 1))
		data := readFile(t, filepath.Join(dir, "a.json"))
		writeFile(t, filepath.Join(dir, "b.json"), []byte(strings.Replace(data, `"canarybucket":1`, `"canarybucket":2`, 1)))
		return dir
	}
	finding := func(id string) []string {
		return []string{"diagnose", "finding", "--observations", "obs", "--controls", "./controls", "--control-id", "CTL.TEST.REGION.001", "--asset-id", id}
	}
	for name, args := range map[string][]string{
		"GovCloud ARN":   finding("arn:aws-us-gov:s3:::canary-none"),
		"China ARN":      finding("arn:aws-cn:s3:::canary-none"),
		"isolated ARN":   finding("arn:aws-iso-b:iam::424242424242:role/canary-none"),
		"bucket name":    finding("canary-accepted-bucket"),
		"one word name":  finding("canarybucket"),
		"missing folder": {"apply", "--observations", "/home/canary-user/424242424242/obs"},
		"asset twice":    {"apply", "--observations", snapshot(asset + "," + asset)},
		"two versions":   {"apply", "--observations", snapshot(asset + "," + strings.Replace(asset, "bucket\"}", "table\"}", 1))},
		"apply conflict": {"apply", "--observations", conflicting()},
		"lint conflict":  {"lint", "--observations", conflicting()},
		"wrong type":     {"apply", "--observations", snapshot(strings.Replace(asset, `"properties":{`, `"properties":"canary","x":{`, 1))},
		"trace unknown":  {"diagnose", "trace", "--controls", "./controls", "--control", "CTL.TEST.SHAPES.001", "--observation", "obs/2026-01-11T000000Z.json", "--asset-id", "canary-none"},
		"gate conflict":  {"ci", "gate", "--policy", "fail_on_overdue_upcoming", "--observations", conflicting()},
		"plan conflict":  {"plan", "--observations", conflicting()},
		"extra word":     {"apply", "arn:aws:s3:::canary-none"},
		"no vendor":      {"apply", "--observations", snapshot(strings.Replace(asset, `"vendor":"aws",`, "", 1))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, extra := range [][]string{nil, {"--log-level", "debug"}} {
				c := exec.CommandContext(t.Context(), "stave", slices.Concat(args, []string{"--sanitize"}, extra)...)
				c.Dir = sanitizeFixture
				out, err := c.CombinedOutput()
				if err == nil {
					t.Fatalf("no error:\n%s", out)
				}
				reportLeaks(t, "error", out, []string{"canary", "424242424242"})
			}
		})
	}
}

// notInFixture lists the report fields that the fixture leaves empty. A new
// field must be filled in the fixture, or added here with the reason.
var notInFixture = map[string]string{
	"atomic_findings_omitted":               "only set without --include-atomic, which is checked too",
	"violations_omitted":                    "a number",
	"indeterminate_omitted":                 "a number, only with --findings-only",
	"unchecked_chains_omitted":              "a number, only with --findings-only",
	"scope.packs":                           "flag values and control IDs, which findings show too",
	"scope.services":                        "flag values and control IDs, which findings show too",
	"scope.excluded_controls":               "flag values and control IDs, which findings show too",
	"scope.excluded_lifecycles":             "flag values and control IDs, which findings show too",
	"scope.control_id_prefix":               "flag values and control IDs, which findings show too",
	"scope.not_run":                         "flag values and control IDs, which findings show too",
	"chain_findings.dependency_diagnostics": "fixed text from the chain definition",
	"chain_findings.member_evidence.misconfigurations.field_absent": "a boolean",
	"chain_rules.former_ids":                                     "copied from the chain definition",
	"extensions.pack_registry_hash":                              "about the control pack, not the snapshot",
	"extensions.pack_registry_version":                           "about the control pack, not the snapshot",
	"extensions.resolved_control_ids":                            "about the control pack, not the snapshot",
	"findings.archetype":                                         "copied from the control",
	"findings.control_scope":                                     "copied from the control",
	"findings.corpus_reference":                                  "copied from the control",
	"findings.evidence.exposure_window_count":                    "a number",
	"findings.evidence.first_exposure_window_at":                 "a time",
	"findings.evidence.last_exposure_window_at":                  "a time",
	"findings.evidence.recurrence_threshold":                     "a number",
	"findings.evidence.threshold_hours":                          "a number",
	"findings.evidence.window_days":                              "a number",
	"findings.remediation_context.changes.required_value_prompt": "copied from the control",
	"findings.suppression.invalid_reason":                        "one of two fixed words",
	"skipped_controls":                                           "about controls, not assets",
	"skipped_controls.control_id":                                "as above",
	"skipped_controls.control_name":                              "as above",
	"skipped_controls.reason":                                    "as above",
}

// requireFilled fails when a field of the JSON report is empty in the
// unsanitized run: a leak in it would go unnoticed.
func requireFilled(t *testing.T, report []byte) {
	t.Helper()
	var doc any
	if err := json.Unmarshal(report, &doc); err != nil {
		t.Fatalf("parse report: %v", err)
	}
	filled := map[string]bool{}
	collectPaths(doc, "", filled)
	declared := map[string]bool{}
	declaredPaths(reflect.TypeFor[dto.ResultDTO](), "", declared)
	for _, p := range slices.Sorted(maps.Keys(declared)) {
		_, known := notInFixture[p]
		switch {
		case !filled[p] && !known:
			t.Errorf("%s is empty: fill it in %s, or add it to notInFixture with the reason", p, sanitizeFixture)
		case filled[p] && known:
			t.Errorf("%s is filled now: remove it from notInFixture", p)
		}
	}
}

// fieldPath joins a path. Marker findings are written by the same code as
// findings, so they count as findings.
func fieldPath(parent, name string) string {
	if parent == "" {
		return name
	}
	if parent == "marker_findings" {
		parent = "findings"
	}
	return parent + "." + name
}

func collectPaths(v any, path string, out map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			p := fieldPath(path, k)
			out[p] = true
			collectPaths(x, p, out)
		}
	case []any:
		for _, x := range v {
			collectPaths(x, path, out)
		}
	}
}

func declaredPaths(t reflect.Type, path string, out map[string]bool) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t.Implements(reflect.TypeFor[json.Marshaler]()) {
		return
	}
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		p := fieldPath(path, name)
		out[p] = true
		declaredPaths(f.Type, p, out)
	}
}

// inputIdentifiers returns every asset ID, ARN and account ID in the fixture,
// and the ways Go prints an account ID that was collected as a number.
func inputIdentifiers(t *testing.T, fixture string) []string {
	t.Helper()
	found := map[string]bool{"canary": true}
	paths, err := filepath.Glob(filepath.Join(fixture, "obs", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no observations in %s: %v", fixture, err)
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var snap struct {
			Assets []struct {
				ID string `json:"id"`
			} `json:"assets"`
		}
		if err := json.Unmarshal(data, &snap); err != nil {
			t.Fatal(err)
		}
		for _, a := range snap.Assets {
			found[a.ID] = true
		}
		for _, s := range arnRe.FindAllString(string(data), -1) {
			found[s] = true
		}
		for _, s := range accountRe.FindAllString(string(data), -1) {
			n, err := strconv.ParseFloat(s, 64)
			if err != nil {
				t.Fatal(err)
			}
			found[s], found[fmt.Sprint(n)] = true, true
		}
	}
	return slices.Sorted(maps.Keys(found))
}

func hashedIDs(t *testing.T, report []byte) []string {
	t.Helper()
	var doc struct {
		Findings []struct {
			FindingID string   `json:"finding_id"`
			FactIDs   []string `json:"contributing_fact_ids"`
			FixPlan   struct {
				ID string `json:"id"`
			} `json:"fix_plan"`
		} `json:"findings"`
		Chains []struct {
			FindingID string `json:"finding_id"`
		} `json:"chain_findings"`
		Issues []struct {
			IssueID string `json:"issue_id"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(report, &doc); err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, f := range doc.Findings {
		set[f.FindingID], set[f.FixPlan.ID] = true, true
		for _, id := range f.FactIDs {
			set[id] = true
		}
	}
	for _, c := range doc.Chains {
		set[c.FindingID] = true
	}
	for _, i := range doc.Issues {
		set[i.IssueID] = true
	}
	delete(set, "")
	return slices.Sorted(maps.Keys(set))
}

// reportLeaks prints each leaking line once per identifier.
func reportLeaks(t *testing.T, where string, out []byte, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		for line := range bytes.Lines(out) {
			if bytes.Contains(line, []byte(s)) {
				text := strings.TrimSpace(string(line))
				t.Errorf("%s leaks %q: %.200s", where, s, text)
				break
			}
		}
	}
}

func runStaveIn(t *testing.T, dir string, args ...string) (stdout, stderr []byte) {
	t.Helper()
	return runStaveEnv(t, dir, nil, args...)
}

func runStaveEnv(t *testing.T, dir string, vars []string, args ...string) (stdout, stderr []byte) {
	t.Helper()
	var out, errOut bytes.Buffer
	c := staveCmd(t, dir, vars, args...)
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	// 1 and 3 mean findings, 5 undecided; lint also exits 2 on what it found.
	if code := c.ProcessState.ExitCode(); code < 0 || code == 4 || code == 2 && out.Len() == 0 {
		t.Fatalf("stave %s: %v\n%s", strings.Join(args, " "), err, errOut.String())
	}
	return out.Bytes(), errOut.Bytes()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

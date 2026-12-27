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

	"github.com/sufield/stave/internal/adapters/output/dto"
)

// The fixture in testdata/sanitize fills the whole report. Every name in it
// contains "canary", so a leaked name is found even when it is not an asset ID.
const sanitizeFixture = "testdata/sanitize"

var (
	arnRe     = regexp.MustCompile(`arn:aws[a-z-]*:[^\s"]+`)
	accountRe = regexp.MustCompile(`\b\d{12}\b`)
)

// TestSanitizeLeaksNothing runs every command that accepts --sanitize, in
// every format, and fails if an asset ID, ARN, account ID or name from the
// input is anywhere in stdout, stderr or the trace file. It does so with the
// ARNs of each AWS partition.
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

	for name, args := range map[string][]string{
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
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stdout, stderr := runStave(t, with(args, "--sanitize")...)
			if len(stdout)+len(stderr) == 0 {
				t.Fatal("no output to check")
			}
			reportLeaks(t, "stdout", stdout, secrets)
			reportLeaks(t, "stderr", stderr, secrets)
		})
	}

	t.Run("apply trace file", func(t *testing.T) {
		t.Parallel()
		trace := filepath.Join(t.TempDir(), "trace.json")
		runStave(t, with(apply, "--trace", trace, "--sanitize")...)
		data, err := os.ReadFile(trace)
		if err != nil {
			t.Fatal(err)
		}
		reportLeaks(t, "trace", data, secrets)
	})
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
		"wrong type":     {"apply", "--observations", snapshot(strings.Replace(asset, `"properties":{`, `"properties":"canary","x":{`, 1))},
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
	"atomic_findings_omitted":                                       "only set without --include-atomic, which is checked too",
	"chain_findings.dependency_diagnostics":                         "fixed text from the chain definition",
	"chain_findings.member_evidence.misconfigurations.field_absent": "a boolean",
	"extensions.attestation":                                        "needs a signed snapshot; holds key data only",
	"extensions.attestation.key_fingerprint":                        "as above",
	"extensions.attestation.signed_at":                              "as above",
	"extensions.attestation.status":                                 "as above",
	"extensions.pack_registry_hash":                                 "about the control pack, not the snapshot",
	"extensions.pack_registry_version":                              "about the control pack, not the snapshot",
	"extensions.resolved_control_ids":                               "about the control pack, not the snapshot",
	"findings.archetype":                                            "copied from the control",
	"findings.control_scope":                                        "copied from the control",
	"findings.corpus_reference":                                     "copied from the control",
	"findings.evidence.exposure_window_count":                       "a number",
	"findings.evidence.first_exposure_window_at":                    "a time",
	"findings.evidence.last_exposure_window_at":                     "a time",
	"findings.evidence.recurrence_threshold":                        "a number",
	"findings.evidence.threshold_hours":                             "a number",
	"findings.evidence.window_days":                                 "a number",
	"findings.remediation_context.changes.required_value_prompt":    "copied from the control",
	"findings.suppression.invalid_reason":                           "one of two fixed words",
	"skipped_controls":                                              "about controls, not assets",
	"skipped_controls.control_id":                                   "as above",
	"skipped_controls.control_name":                                 "as above",
	"skipped_controls.reason":                                       "as above",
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
	var out, errOut bytes.Buffer
	c := exec.CommandContext(t.Context(), "stave", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "STAVE_DISABLE_ASSESSMENT_CACHE=1")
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

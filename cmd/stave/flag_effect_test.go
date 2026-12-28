package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/cmd"
)

// flagRun is two runs of one command that differ in one flag: base + without
// and base + with. They must differ in output, files or exit code.
type flagRun struct {
	base    string // replaces the command's line in flagBases; none for no arguments
	without string
	with    string
	error   string // with must stop with exit 2, 4 or 6 and say this
	reason  string // why no run can show the effect
}

// flagBases holds the usual arguments of each command. A flag given again in
// "with" wins.
var flagBases = map[string]string{
	"stave apply":                "--controls controls --observations obs --eval-time 2026-01-15T00:00:00Z --include-atomic --format json",
	"stave ci baseline check":    "--in now.json --baseline base.json",
	"stave ci baseline save":     "--in now.json --out new.json",
	"stave ci gate":              "--policy fail_on_overdue_upcoming --controls controls --observations obs --eval-time 2026-01-15T00:00:00Z",
	"stave diagnose":             "--controls controls --observations obs --eval-time 2026-01-15T00:00:00Z",
	"stave diagnose bisect":      "--control-id CTL.TEST.REGION.001 --controls controls --observations obs --eval-time 2026-01-15T00:00:00Z",
	"stave diagnose control":     "CTL.TEST.REGION.001 --controls controls",
	"stave diagnose finding":     "--control-id CTL.TEST.LIMIT.001 --asset-id arn:aws:s3:::canary-phi-bucket --controls controls --observations obs --eval-time 2026-01-15T00:00:00Z --max-unsafe 1h",
	"stave diagnose fingerprint": "--controls controls",
	"stave diagnose trace":       "--control CTL.TEST.SHAPES.001 --controls controls --observation obs/2026-01-11T000000Z.json --asset-id arn:aws:s3:::canary-phi-bucket",
	"stave diff":                 "obs1 obs2 --controls controls --eval-time 2026-01-15T00:00:00Z",
	"stave exempt acknowledge":   "--file acceptance.yaml --control-id CTL.S3.PUBLIC.001 --asset-id a --reason r --approver p --expires 2099-01-01",
	"stave exempt asset":         "--file acceptance.yaml --pattern a",
	"stave exempt except":        "--file acceptance.yaml --control-id CTL.S3.PUBLIC.001 --asset-id a",
	"stave exempt list":          "--file acceptance.yaml",
	"stave exempt remove":        "--file accepted.yaml --id CTL.TEST.LIMIT.001@arn:aws:s3:::canary-phi-bucket",
	"stave lint":                 "--controls controls --observations obs --eval-time 2026-01-15T00:00:00Z",
	"stave plan":                 "--controls controls --observations obs",
}

const (
	none        = "none"
	drift       = "--drift --observations obs"
	lintFile    = "--in obs/2026-01-09T000000Z.json"
	gateFile    = "--policy fail_on_any_violation --in now.json"
	newFindings = "--in now.json --baseline empty.json"
	folders     = "--controls controls --observations obs --eval-time 2026-01-15T00:00:00Z"
)

// flagRuns has one entry for each flag of each command, and one for each global
// flag. Tests elsewhere check what a flag does; this one that it does something.
var flagRuns = map[string]flagRun{
	"stave --allow-symlink-output": {base: "exempt asset --pattern a --file link.yaml", without: "--allow-symlink-output=false", with: "--allow-symlink-output"},
	"stave --cpu-profile":          {base: "exempt list --file acceptance.yaml", with: "--cpu-profile cpu.out"},
	"stave --log-file":             {base: "exempt list --file acceptance.yaml", with: "--log-file log.txt"},
	"stave --log-format":           {base: "apply " + folders + " --log-level warn", with: "--log-format json"},
	"stave --log-level":            {base: "apply " + folders, with: "--log-level warn"},
	"stave --log-timestamps":       {base: "apply " + folders + " --log-level warn", with: "--log-timestamps"},
	"stave --mem-profile":          {base: "exempt list --file acceptance.yaml", with: "--mem-profile mem.out"},
	"stave --no-color":             {reason: "colors need a terminal: TestSeverityLabel_NO_COLOR"},
	"stave --path-mode":            {base: "ci baseline check --in ./now.json --baseline ./base.json", with: "--path-mode full"},
	"stave --quiet":                {base: "exempt list --file acceptance.yaml", with: "--quiet"},
	"stave --sanitize":             {base: "apply " + folders, with: "--sanitize"},
	"stave --verbose":              {base: "apply " + folders, with: "-vv"},

	"stave apply --acknowledgment-file":  {with: "--acknowledgment-file accepted.yaml"},
	"stave apply --all":                  {base: folders, with: "--all"},
	"stave apply --assert-recent":        {with: "--assert-recent 1h", error: "assert-recent"},
	"stave apply --controls":             {with: "--controls builtin"},
	"stave apply --eval-time":            {with: "--eval-time 2027-01-15T00:00:00Z"},
	"stave apply --exclude-controls":     {with: "--exclude-controls CTL.TEST.REGION.001"},
	"stave apply --exclude-lifecycle":    {with: "--exclude-lifecycle sunset"},
	"stave apply --findings-only":        {base: folders + " --include-atomic", with: "--findings-only"},
	"stave apply --format":               {with: "--format sarif"},
	"stave apply --include-atomic":       {base: folders + " --format json", with: "--include-atomic"},
	"stave apply --indeterminate-only":   {base: folders + " --include-atomic", with: "--indeterminate-only"},
	"stave apply --integrity-manifest":   {with: "--integrity-manifest manifest.json", error: "hash"},
	"stave apply --integrity-public-key": {base: folders + " --integrity-manifest manifest.json", with: "--integrity-public-key key.pem", error: "signed manifest"},
	"stave apply --max-unsafe":           {with: "--max-unsafe 1h"},
	"stave apply --observations":         {with: "--observations obs1"},
	"stave apply --pack":                 {base: "--observations obs --format json --eval-time 2026-01-15T00:00:00Z", with: "--pack entropy"},
	"stave apply --require-signed":       {base: folders + " --verify-key key.pem", with: "--require-signed", error: "sign"},
	"stave apply --services":             {base: "--observations obs --format json --eval-time 2026-01-15T00:00:00Z", with: "--services iam"},
	"stave apply --strict":               {reason: "the packs in a program that passed its tests are intact: TestRegistryValidateStrict"},
	"stave apply --trace":                {with: "--trace trace.json"},
	"stave apply --verify-key":           {with: "--verify-key key.pem"},

	"stave ci baseline check --baseline":         {with: "--baseline empty.json"},
	"stave ci baseline check --fail-on-new":      {base: newFindings, with: "--fail-on-new=false"},
	"stave ci baseline check --in":               {with: "--in none.json"},
	"stave ci baseline check --warn-on-resolved": {base: "--in none.json --baseline base.json", with: "--warn-on-resolved"},

	"stave ci baseline save --force": {base: "--in now.json --out base.json", with: "--force"},
	"stave ci baseline save --in":    {with: "--in none.json"},
	"stave ci baseline save --out":   {with: "--out other.json"},

	"stave ci gate --acknowledgment-file": {base: flagLimit, with: "--acknowledgment-file accepted.yaml"},
	"stave ci gate --baseline":            {base: "--policy fail_on_new_violation --in now.json --baseline base.json", with: "--baseline empty.json"},
	"stave ci gate --controls":            {with: "--controls builtin"},
	"stave ci gate --eval-time":           {with: "--eval-time 2027-01-15T00:00:00Z"},
	"stave ci gate --exclude-controls":    {base: flagLimit, with: "--exclude-controls CTL.TEST.LIMIT.001"},
	"stave ci gate --format":              {with: "--format json"},
	"stave ci gate --in":                  {base: gateFile, with: "--in none.json"},
	"stave ci gate --max-unsafe":          {with: "--max-unsafe 1h"},
	"stave ci gate --observations":        {base: flagLimit, with: "--observations obs1"},
	"stave ci gate --policy":              {base: none, without: "--policy fail_on_any_violation --in now.json", with: "--policy fail_on_new_violation --in now.json --baseline base.json"},

	"stave diagnose --case":             {with: "--case expected_violations_none"},
	"stave diagnose --controls":         {with: "--controls builtin"},
	"stave diagnose --eval-time":        {with: "--eval-time 2027-01-15T00:00:00Z"},
	"stave diagnose --exclude-controls": {with: "--exclude-controls CTL.TEST.REGION.001,CTL.TEST.LIMIT.001,CTL.TEST.SHAPES.001,CTL.TEST.NAMES.001"},
	"stave diagnose --format":           {with: "--format json"},
	"stave diagnose --max-unsafe":       {with: "--max-unsafe 1h"},
	"stave diagnose --no-pager":         {reason: "a pager needs a terminal: cmd/cmdutil/pager tests"},
	"stave diagnose --observations":     {with: "--observations obs1"},
	"stave diagnose --previous-output":  {with: "--previous-output none.json"},
	"stave diagnose --signal-contains":  {with: "--signal-contains nothing"},
	"stave diagnose --template":         {with: "--template x"},

	"stave diagnose bisect --control-id":       {with: "--control-id CTL.TEST.SHAPES.001"},
	"stave diagnose bisect --controls":         {base: "--control-id CTL.TEST.REGION.001 --observations obs", without: "--controls controls", with: "--controls builtin", error: "CTL.TEST.REGION.001"},
	"stave diagnose bisect --eval-time":        {with: "--eval-time 2026-01-10T00:00:00Z", error: "--eval-time"},
	"stave diagnose bisect --exclude-controls": {with: "--exclude-controls CTL.TEST.REGION.001", error: "CTL.TEST.REGION.001"},
	"stave diagnose bisect --format":           {with: "--format json"},
	"stave diagnose bisect --mode":             {with: "--mode scan"},
	"stave diagnose bisect --observations":     {with: "--observations obs1"},
	"stave diagnose bisect --resource":         {with: "--resource nothing"},

	"stave diagnose control --controls":         {base: "CTL.S3.PUBLIC.001", with: "--controls controls", error: "CTL.S3.PUBLIC.001"},
	"stave diagnose control --exclude-controls": {with: "--exclude-controls CTL.TEST.REGION.001", error: "CTL.TEST.REGION.001"},
	"stave diagnose control --format":           {with: "--format json"},

	"stave diagnose finding --asset-id":         {with: "--asset-id us-east-1:canary-idpool", error: "canary-idpool"},
	"stave diagnose finding --control-id":       {with: "--control-id CTL.TEST.SHAPES.001"},
	"stave diagnose finding --controls":         {base: "--control-id CTL.TEST.SHAPES.001 --asset-id arn:aws:s3:::canary-phi-bucket --observations obs", without: "--controls controls", with: "--controls builtin", error: "CTL.TEST.SHAPES.001"},
	"stave diagnose finding --eval-time":        {with: "--eval-time 2026-01-16T00:00:00Z"},
	"stave diagnose finding --exclude-controls": {with: "--exclude-controls CTL.TEST.LIMIT.001", error: "CTL.TEST.LIMIT.001"},
	"stave diagnose finding --format":           {with: "--format json"},
	"stave diagnose finding --max-unsafe":       {with: "--max-unsafe 2h"},
	"stave diagnose finding --observations":     {with: "--observations obs1"},
	"stave diagnose finding --previous-output":  {with: "--previous-output none.json", error: "finding not found"},
	"stave diagnose finding --template":         {with: "--template x"},

	"stave diagnose fingerprint --controls":         {with: "--controls builtin"},
	"stave diagnose fingerprint --exclude-controls": {with: "--exclude-controls CTL.TEST.REGION.001"},
	"stave diagnose fingerprint --format":           {with: "--format json"},

	"stave diagnose trace --asset-id":         {with: "--asset-id sg-canary0001"},
	"stave diagnose trace --control":          {with: "--control CTL.TEST.NAMES.001"},
	"stave diagnose trace --controls":         {base: "--control CTL.TEST.SHAPES.001 --observation other/a.json --asset-id arn:aws:s3:::canary-phi-bucket", without: "--controls controls", with: "--controls builtin", error: "CTL.TEST.SHAPES.001"},
	"stave diagnose trace --exclude-controls": {with: "--exclude-controls CTL.TEST.SHAPES.001", error: "CTL.TEST.SHAPES.001"},
	"stave diagnose trace --format":           {with: "--format json"},
	"stave diagnose trace --observation":      {with: "--observation other/a.json"},

	"stave diff --asset-id":         {base: drift, with: "--asset-id nothing"},
	"stave diff --asset-type":       {base: drift, with: "--asset-type nothing"},
	"stave diff --change-type":      {base: drift, with: "--change-type PROVISIONED"},
	"stave diff --controls":         {with: "--controls builtin"},
	"stave diff --drift":            {base: none, without: "none.json now.json", with: "obs1/a.json other/a.json --drift"},
	"stave diff --eval-time":        {with: "--eval-time 2027-01-15T00:00:00Z"},
	"stave diff --exclude-controls": {with: "--exclude-controls CTL.TEST.REGION.001"},
	"stave diff --fail-on-new":      {base: "none.json now.json", with: "--fail-on-new=false"},
	"stave diff --format":           {base: "before.json now.json", with: "--format text"},
	"stave diff --max-unsafe":       {with: "--max-unsafe 1h"},
	"stave diff --no-pager":         {reason: "a pager needs a terminal: cmd/cmdutil/pager tests"},
	"stave diff --observations":     {base: "--drift", without: "--observations obs", with: "--observations obs3"},

	"stave exempt acknowledge --approver":       {with: "--approver q"},
	"stave exempt acknowledge --asset-id":       {with: "--asset-id b"},
	"stave exempt acknowledge --compensating":   {with: "--compensating CTL.S3.PUBLIC.002"},
	"stave exempt acknowledge --control-id":     {with: "--control-id CTL.S3.PUBLIC.002"},
	"stave exempt acknowledge --expires":        {with: "--expires 2098-01-01"},
	"stave exempt acknowledge --file":           {with: "--file new.yaml"},
	"stave exempt acknowledge --reason":         {with: "--reason s"},
	"stave exempt acknowledge --review-cadence": {with: "--review-cadence annual"},

	"stave exempt asset --file":    {with: "--file new.yaml"},
	"stave exempt asset --pattern": {with: "--pattern b"},
	"stave exempt asset --reason":  {with: "--reason s"},

	"stave exempt except --asset-id":   {with: "--asset-id b"},
	"stave exempt except --control-id": {with: "--control-id CTL.S3.PUBLIC.002"},
	"stave exempt except --expires":    {with: "--expires 2098-01-01"},
	"stave exempt except --file":       {with: "--file new.yaml"},
	"stave exempt except --reason":     {with: "--reason s"},

	"stave exempt list --expired": {base: "--file expired.yaml", with: "--expired"},
	"stave exempt list --file":    {with: "--file accepted.yaml"},
	"stave exempt list --format":  {with: "--format json"},
	"stave exempt list --type":    {with: "--type exception"},

	"stave exempt remove --file": {with: "--file copy.yaml"},
	"stave exempt remove --id":   {with: "--id CTL.TEST.REGION.001@arn:aws:s3:::canary-phi-bucket"},

	"stave lint --all":            {with: "--all"},
	"stave lint --assert-recent":  {with: "--assert-recent 1h", error: "older"},
	"stave lint --check":          {with: "--check collector-contract", error: "contract violations"},
	"stave lint --controls":       {with: "--controls builtin"},
	"stave lint --eval-time":      {with: "--eval-time 2026-01-10T00:00:00Z", error: "NOW_BEFORE_SNAPSHOTS"},
	"stave lint --exempt-file":    {base: none, without: folders, with: "--exempt-file acceptance.yaml"},
	"stave lint --fix-hints":      {with: "--fix-hints"},
	"stave lint --format":         {with: "--format json"},
	"stave lint --in":             {base: none, without: lintFile, with: "--in now.json", error: "out.v0.1"},
	"stave lint --kind":           {base: lintFile, with: "--kind finding", error: "finding"},
	"stave lint --max-unsafe":     {with: "--max-unsafe 1h"},
	"stave lint --observations":   {with: "--observations obs1"},
	"stave lint --schema-version": {base: lintFile, with: "--kind observation --schema-version obs.v9", error: "obs.v9"},
	"stave lint --strict":         {with: "--strict", error: "--strict treats warnings as errors"},
	"stave lint --template":       {with: "--template x"},

	"stave plan --chains":           {with: "--chains chains"},
	"stave plan --controls":         {with: "--controls builtin"},
	"stave plan --exclude-controls": {with: "--exclude-controls CTL.TEST.REGION.001"},
	"stave plan --format":           {with: "--format json"},
	"stave plan --no-pager":         {reason: "a pager needs a terminal: cmd/cmdutil/pager tests"},
	"stave plan --observations":     {base: "--controls builtin", with: "--observations obs"},
	"stave plan --pack":             {base: none, without: "--pack quick", with: "--pack entropy"},
	"stave plan --packs":            {base: none, with: "--packs"},
	"stave plan --services":         {base: none, without: "--services s3", with: "--services iam"},

	"stave version --capabilities": {with: "--capabilities"},
	"stave version --details":      {with: "--details"},
	"stave version --sbom":         {with: "--sbom"},
	"stave version --verify":       {with: "--verify"},
}

const flagLimit = "--policy fail_on_overdue_upcoming --controls controls --observations obs --eval-time 2026-01-15T00:00:00Z --max-unsafe 1h"

// limitControl has no limit of its own, so --max-unsafe is its limit.
const limitControl = `dsl_version: ctrl.v1
id: CTL.TEST.LIMIT.001
name: Unsafe for too long
description: Test control.
domain: exposure
severity: high
classification: aggregate_check
type: unsafe_duration
applicable_asset_types: [aws_s3_bucket]
unsafe_predicate:
  all:
    - field: properties.storage.shapes.owner
      op: ne
      value: nobody
`

// flagFixture is the folder that the runs of flagRuns start in.
func flagFixture(t *testing.T) string {
	t.Helper()
	dir := evaluationFiles(t)
	at := func(name string) string { return filepath.Join(dir, name) }
	write := func(name, text string) {
		if err := os.MkdirAll(filepath.Dir(at(name)), 0o750); err != nil {
			t.Fatal(err)
		}
		writeFile(t, at(name), []byte(text))
	}
	write("controls/CTL.TEST.LIMIT.001.yaml", limitControl)
	first, second := readFile(t, at("obs/2026-01-09T000000Z.json")), readFile(t, at("obs/2026-01-11T000000Z.json"))
	safe := func(s string) string {
		return strings.ReplaceAll(s, `"owner": "canary-previous-owner"`, `"owner": "nobody"`)
	}
	write("obs1/a.json", first)
	write("obs2/a.json", first)
	write("obs2/b.json", second)
	write("obs3/a.json", safe(first))
	write("obs3/b.json", second)
	write("other/a.json", safe(first))
	write("chains/README.md", "no chains")

	// Evaluations with and without findings, and the baselines of both.
	for name, obs := range map[string]string{"now": "obs", "none": "other"} {
		out, _ := runStaveIn(t, dir, "apply", "--controls", "controls", "--observations", obs, "--eval-time", "2026-01-15T00:00:00Z", "--include-atomic", "--format", "json", "--max-unsafe", "1h")
		writeFile(t, at(name+".json"), out)
	}
	for in, out := range map[string]string{"now.json": "base.json", "none.json": "empty.json"} {
		if code, text := staveOut(t, dir, nil, "ci", "baseline", "save", "--in", in, "--out", out, "--force"); code != 0 {
			t.Fatal(text)
		}
	}

	accept := func(file, control, expires string) {
		if code, text := staveOut(t, dir, nil, "exempt", "acknowledge", "--file", file, "--control-id", control, "--asset-id", "arn:aws:s3:::canary-phi-bucket",
			"--reason", "r", "--approver", "a", "--expires", expires); code != 0 {
			t.Fatal(text)
		}
	}
	accept("accepted.yaml", "CTL.TEST.LIMIT.001", "2099-01-01")
	accept("accepted.yaml", "CTL.TEST.REGION.001", "2099-01-01")
	write("copy.yaml", readFile(t, at("accepted.yaml")))
	write("expired.yaml", strings.ReplaceAll(readFile(t, at("accepted.yaml")), "2099", "2001"))
	if err := os.Symlink("acceptance.yaml", at("link.yaml")); err != nil {
		t.Skip("no symlinks here")
	}

	write("manifest.json", `{"files":{"2026-01-09T000000Z.json":"`+strings.Repeat("0", 64)+`"},"overall":"`+strings.Repeat("0", 64)+`"}`)
	key, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public())
	if err != nil {
		t.Fatal(err)
	}
	write("key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key})))
	return dir
}

// noise is what differs between two equal runs, and a line that counts log
// messages: one message less is no effect. The tokens of --sanitize are new in
// each run.
var noise = regexp.MustCompile(`⚠ \d+ warnings? suppressed|\d+(\.\d+)?(ms|µs|s)\b|https://\S+|SANITIZED_[0-9a-f]+`)

var timestamp = regexp.MustCompile(`20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)

// withoutNoise also removes the clock time, but not the times in the input.
func withoutNoise(out string) string {
	out = timestamp.ReplaceAllStringFunc(out, func(s string) string {
		if at, err := time.Parse(time.RFC3339Nano, s); err == nil && time.Since(at).Abs() < time.Hour {
			return "NOW"
		}
		return s
	})
	return noise.ReplaceAllString(out, "NOISE")
}

// Every flag of every command has an effect. A new flag fails this test until
// flagRuns has two runs for it, or a reason why no run can show the effect.
func TestEveryFlagHasAnEffect(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the stave binary many times")
	}
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	fixture := flagFixture(t)

	// Runs with the same arguments happen once, each in its own copy.
	type result struct {
		once sync.Once
		code int
		out  string
	}
	var mu sync.Mutex
	results := map[string]*result{}
	run := func(t *testing.T, args string) (int, string) {
		mu.Lock()
		r := results[args]
		if r == nil {
			r = &result{}
			results[args] = r
		}
		mu.Unlock()
		r.once.Do(func() {
			r.code, r.out = runAndReadFiles(t, fixture, strings.Fields(args))
			if _, again := runAndReadFiles(t, fixture, strings.Fields(args)); again != r.out {
				t.Errorf("two equal runs differ, so a difference proves nothing: %s\n%s", args, firstDifference(r.out, again))
			}
		})
		return r.code, r.out
	}

	unused := map[string]bool{}
	for name := range flagRuns {
		unused[name] = true
	}
	check := func(command string) func(*pflag.Flag) {
		return func(f *pflag.Flag) {
			name := command + " --" + f.Name
			if f.Name == "help" {
				return
			}
			tc, ok := flagRuns[name]
			delete(unused, name)
			if !ok {
				t.Errorf("no entry for %s in flagRuns", name)
				return
			}
			if tc.reason != "" {
				return
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				_, prefix, _ := strings.Cut(command, " ")
				base := tc.base
				switch base {
				case "":
					base = flagBases[command]
				case none:
					base = ""
				}
				without, with := strings.Join([]string{prefix, base, tc.without}, " "), strings.Join([]string{prefix, base, tc.with}, " ")
				codeBefore, before := run(t, without)
				codeAfter, after := run(t, with)
				failed := slices.Contains([]int{2, 4, 6}, codeAfter)
				if codeBefore == codeAfter && before == after {
					t.Errorf("no effect: exit %d for both\n  %s\n  %s\n%.800s", codeAfter, without, with, after)
				}
				if failed != (tc.error != "") || !strings.Contains(after, tc.error) {
					t.Errorf("exit %d, want an error with %q:\n  %s\n%.1500s", codeAfter, tc.error, with, after)
				}
			})
		}
	}
	app.Root.PersistentFlags().VisitAll(check("stave"))
	walkRunnable(app.Root, func(c *cobra.Command) {
		c.LocalNonPersistentFlags().VisitAll(check(c.CommandPath()))
	})
	for name := range unused {
		t.Errorf("flagRuns has %s, but Stave doesn't", name)
	}
}

// runAndReadFiles runs stave in a copy of fixture. It returns the exit code, and
// the output with every file that the run wrote.
func runAndReadFiles(t *testing.T, fixture string, args []string) (int, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(fixture)); err != nil {
		t.Fatal(err)
	}
	code, out := staveOut(t, dir, nil, args...)
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if old, readErr := os.ReadFile(filepath.Join(fixture, name)); readErr != nil || string(old) != readFile(t, path) {
			text := readFile(t, path)
			if strings.HasSuffix(name, ".out") { // a profile: no two are the same
				text = "written"
			}
			files = append(files, name+": "+text)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	out = out + "\n" + strings.Join(files, "\n")
	out = strings.ReplaceAll(out, dir, "DIR")
	return code, withoutNoise(out)
}

func firstDifference(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			return x[i] + "\n" + y[i]
		}
	}
	return "one is longer"
}

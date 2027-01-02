package docsverify

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/sufield/stave/cmd"
	"github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/adapters/output/sarif"
	"github.com/sufield/stave/internal/app/readiness"
	"github.com/sufield/stave/internal/chaindata"
	"github.com/sufield/stave/internal/core/capabilities"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/report"
	"github.com/sufield/stave/internal/facade/validatecmd"
	"github.com/sufield/stave/pkg/cli"
)

func readDoc(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../..", path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// section is the text from a heading to the next one of the same level.
func section(t *testing.T, doc, heading string) string {
	t.Helper()
	_, rest, found := strings.Cut(doc, "\n"+heading+"\n")
	if !found {
		t.Fatalf("no heading %q", heading)
	}
	text, _, _ := strings.Cut(rest, "\n## ")
	return text
}

// known has every field of a report, a chain or a control, and every fixed
// value of one.
func known(t *testing.T) (fields, values map[string]bool) {
	t.Helper()
	fields, values = map[string]bool{}, map[string]bool{}
	// A JSON schema: the keys of "properties", and the values of "enum" and "const".
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			if props, ok := v["properties"].(map[string]any); ok {
				for name := range props {
					fields[name] = true
				}
			}
			enum, _ := v["enum"].([]any)
			for _, x := range append(enum, v["const"]) {
				if s, ok := x.(string); ok {
					values[s] = true
				}
			}
			for _, x := range v {
				walk(x)
			}
		}
	}
	for _, file := range []string{"output/v1/output", "finding/v1/finding", "control/v1/control", "observation/v1/observation"} {
		var schema any
		if err := json.Unmarshal([]byte(readDoc(t, "internal/schemas/"+file+".schema.json")), &schema); err != nil {
			t.Fatal(err)
		}
		walk(schema)
	}
	// Chains, stave diff and stave plan have no schema: the names that Go reads or writes.
	seen := map[reflect.Type]bool{}
	var tags func(typ reflect.Type)
	tags = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for f := range typ.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			fields[name] = true
			tags(f.Type)
		}
	}
	tags(reflect.TypeFor[policy.ChainDefinition]())
	tags(reflect.TypeFor[report.Comparison]())
	tags(reflect.TypeFor[readiness.Report]())
	for _, scope := range []policy.ChainScope{policy.ScopeAsset, policy.ScopeAccount, policy.ScopeGlobal} {
		values[string(scope)] = true
	}
	delete(fields, "")
	return fields, values
}

var (
	inlineCode = regexp.MustCompile("`([^`\n]+)`")
	fieldName  = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	fieldValue = regexp.MustCompile(`^([a-z_]+): "?([a-z0-9_]+)"?$`)
	jqFilter   = regexp.MustCompile(`jq (?:-r )?'([^']+)'`)
	jqField    = regexp.MustCompile(`\.([a-z_]+)`)
)

// checkNames fails for every field, status and value in code font that doesn't
// exist. other has the names on the page that are something else.
func checkNames(t *testing.T, page string, other ...string) {
	t.Helper()
	fields, values := known(t)
	doc := readDoc(t, page)
	check := func(name string, in ...map[string]bool) {
		if _, err := strconv.Atoi(name); err == nil || slices.Contains(other, name) {
			return
		}
		if !slices.ContainsFunc(in, func(m map[string]bool) bool { return m[name] }) {
			t.Errorf("%s names %q, which doesn't exist", page, name)
		}
	}
	found := 0
	for _, m := range inlineCode.FindAllStringSubmatch(doc, -1) {
		if fieldName.MatchString(m[1]) {
			check(m[1], fields, values)
			found++
		} else if v := fieldValue.FindStringSubmatch(m[1]); v != nil {
			check(v[1], fields)
			check(v[2], values)
			found++
		}
	}
	for _, m := range jqFilter.FindAllStringSubmatch(doc, -1) {
		for _, f := range jqField.FindAllStringSubmatch(m[1], -1) {
			check(f[1], fields)
			found++
		}
	}
	if found == 0 {
		t.Errorf("%s names no field", page)
	}
}

// checkFlags fails for every flag in code font that none of the commands has.
func checkFlags(t *testing.T, page string, commands ...string) {
	t.Helper()
	app, err := cmd.NewApp()
	if err != nil {
		t.Fatal(err)
	}
	flags := map[string]bool{}
	add := func(f *pflag.Flag) { flags[f.Name] = true }
	app.Root.PersistentFlags().VisitAll(add)
	for _, name := range commands {
		c, _, err := app.Root.Find(strings.Fields(name))
		if err != nil {
			t.Fatal(err)
		}
		c.Flags().VisitAll(add)
	}
	for _, code := range inlineCode.FindAllStringSubmatch(readDoc(t, page), -1) {
		for _, m := range regexp.MustCompile(`--([a-z][a-z-]*)`).FindAllStringSubmatch(code[1], -1) {
			if !flags[m[1]] {
				t.Errorf("%s names --%s, which %s don't have", page, m[1], strings.Join(commands, ", "))
			}
		}
	}
}

const outputFormats = "docs/reference/output-formats.md"

func TestOutputFormatsNames(t *testing.T) {
	checkNames(t, outputFormats,
		"jq", "lint", "false", // a tool, a command and a JSON value
		"aws_alb",                  // the example of a type that doesn't exist
		"account_id",               // a property of an asset
		"kind", "level", "results", // SARIF, see TestOutputFormatsSARIF
		"review", "warning")
	checkFlags(t, outputFormats, "apply", "lint", "diff")
}

// The page's SARIF names, against the log for a finding, a chain and an
// undecided control.
func TestOutputFormatsSARIF(t *testing.T) {
	seen := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	log, err := sarif.NewFindingWriter().MarshalFindings(&appcontracts.EnrichedResult{
		Findings:              []appcontracts.EnrichedFinding{{Finding: evaluation.Finding{ControlID: "CTL.TEST.A.001", ControlSeverity: policy.SeverityCritical, AssetLastSeenAt: seen}}},
		IndeterminateFindings: []appcontracts.EnrichedFinding{{Finding: evaluation.Finding{ControlID: "CTL.TEST.B.001"}}},
		Result: evaluation.ComplianceReport{ChainFindings: []findings.CompoundFinding{{
			ChainID: "test_chain", Severity: policy.SeverityCritical, UnseenAssets: []findings.UnseenAsset{{}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	compact := regexp.MustCompile(`": `).ReplaceAllString(string(log), `":`)
	doc := readDoc(t, outputFormats)
	names := regexp.MustCompile(`stave/[a-z_]+`).FindAllString(section(t, doc, "## Text")+section(t, doc, "## SARIF"), -1)
	if len(names) == 0 {
		t.Error("the page names no SARIF property")
	}
	for _, name := range names {
		if !strings.Contains(compact, `"`+name+`":`) {
			t.Errorf("SARIF has no %s", name)
		}
	}
	for _, m := range regexp.MustCompile("`(kind|level): (\"\\w+\")`").FindAllStringSubmatch(section(t, doc, "## SARIF"), -1) {
		if !strings.Contains(compact, `"`+m[1]+`":`+m[2]) {
			t.Errorf("SARIF has no %s: %s", m[1], m[2])
		}
	}
}

// The example of lint's JSON has only fields that lint writes.
func TestOutputFormatsLintExample(t *testing.T) {
	_, rest, _ := strings.Cut(section(t, readDoc(t, outputFormats), "## Validation Output"), "```json\n")
	example, _, found := strings.Cut(rest, "```")
	if !found {
		t.Fatal("no JSON example")
	}
	dec := json.NewDecoder(strings.NewReader(example))
	dec.DisallowUnknownFields()
	var got validatecmd.Report
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != kernel.SchemaLint {
		t.Errorf("schema_version %s, want %s", got.SchemaVersion, kernel.SchemaLint)
	}
}

func TestOutputFormatsExitCodes(t *testing.T) {
	doc := readDoc(t, outputFormats)
	row := regexp.MustCompile(`(?m)^\| (\d+) \| (.+) \|$`)
	// check reads "code, meaning" pairs. Each meaning must have the word for its code.
	check := func(where string, rows [][]string, want map[int]string) {
		t.Helper()
		got := map[int]string{}
		for _, r := range rows {
			code, err := strconv.Atoi(r[1])
			if err != nil {
				t.Fatal(err)
			}
			got[code] = r[2]
		}
		if !slices.Equal(slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want))) {
			t.Errorf("%s: codes %v, want %v", where, slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
		}
		for code, word := range want {
			if !strings.Contains(strings.ToLower(got[code]), word) {
				t.Errorf("%s: %d is %q, want %q in it", where, code, got[code], word)
			}
		}
	}
	all, diff, found := strings.Cut(section(t, doc, "## Exit Codes"), "`stave diff`")
	if !found {
		t.Fatal("no exit codes of stave diff")
	}
	// Stave itself never ends with cli.ExitSecurity; the tools built on pkg/cli do.
	check("exit codes", row.FindAllStringSubmatch(all, -1), map[int]string{
		cli.ExitSuccess: "no violations", cli.ExitInputError: "invalid input", cli.ExitViolations: "violations found",
		cli.ExitInternal: "internal error", cli.ExitIndeterminate: "undecided", cli.ExitInterrupted: "interrupted",
	})
	check("stave diff", row.FindAllStringSubmatch(diff, -1), map[int]string{
		cli.ExitSuccess: "fixed", cli.ExitViolations: "remain", cli.ExitIndeterminate: "undecided",
	})
	// - `0` = no violations, and - `2` / `4` = input or internal error
	quiet := section(t, doc, "## Quiet Mode")
	var items [][]string
	for _, line := range regexp.MustCompile("(?m)^- (`\\d+`(?: / `\\d+`)*) = (.+)$").FindAllStringSubmatch(quiet, -1) {
		for _, code := range regexp.MustCompile(`\d+`).FindAllString(line[1], -1) {
			items = append(items, []string{"", code, line[2]})
		}
	}
	check("quiet mode", items, map[int]string{
		cli.ExitSuccess: "no violations", cli.ExitViolations: "violations found", cli.ExitIndeterminate: "indeterminate",
		cli.ExitInputError: "input", cli.ExitInternal: "internal error",
	})
}

func TestOutputFormatsSeverities(t *testing.T) {
	rows := regexp.MustCompile(`(?m)^\| ([a-z]+) \| (\w+) \| (\w+) \(\w+\) \|$`).
		FindAllStringSubmatch(section(t, readDoc(t, outputFormats), "## Severity Mapping"), -1)
	got := map[string]bool{}
	for _, r := range rows {
		s, err := policy.ParseSeverity(r[1])
		if err != nil {
			t.Error(err)
			continue
		}
		got[r[1]] = true
		if r[2] != s.SARIFLevel() || strings.ToLower(r[3]) != r[2] {
			t.Errorf("%s: SARIF level %s, shown as %s, want %s", r[1], r[2], r[3], s.SARIFLevel())
		}
	}
	for _, s := range []policy.Severity{policy.SeverityCritical, policy.SeverityHigh, policy.SeverityMedium, policy.SeverityLow, policy.SeverityInfo} {
		if !got[s.String()] {
			t.Errorf("no row for %s", s)
		}
	}
}

const (
	exploitability = "docs/explanation/exploitability.md"
	compoundChains = "docs/explanation/compound-chains.md"
)

func TestExploitabilityNames(t *testing.T) {
	checkNames(t, exploitability)
	checkFlags(t, exploitability, "apply", "plan")

	var got []string
	for _, m := range regexp.MustCompile("(?m)^\\| `(\\w+)` \\|").FindAllStringSubmatch(readDoc(t, exploitability), -1) {
		got = append(got, m[1])
	}
	want := []string{
		string(evaluation.ExploitabilityExploitable), string(evaluation.ExploitabilityOneAway), string(evaluation.ExploitabilityReachable),
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("labels %v, want %v", got, want)
	}
}

func TestCompoundChainsNames(t *testing.T) {
	defs, err := yaml.LoadChainsFS(chaindata.FS, "embedded", capabilities.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	var chains, links []string // the IDs, and the properties that link assets
	for i := range defs {
		chains = append(chains, string(defs[i].ID))
		path := strings.TrimPrefix(defs[i].ScopeField, "properties.")
		links = append(links, path, path[strings.LastIndex(path, ".")+1:])
	}
	checkNames(t, compoundChains, slices.Concat(chains, links, []string{"account_id", "jq"})...)
	checkFlags(t, compoundChains, "apply", "plan")
	doc := readDoc(t, compoundChains)

	for _, m := range regexp.MustCompile("`([a-z_]+(?:\\.[a-z_]+)+)`").FindAllStringSubmatch(doc, -1) {
		if !slices.Contains(links, m[1]) {
			t.Errorf("no chain links assets by %s", m[1])
		}
	}
	families := regexp.MustCompile("`([a-z0-9]+_)`").FindAllStringSubmatch(doc, -1)
	if len(families) == 0 {
		t.Error("the page names no family")
	}
	for _, m := range families {
		if !slices.ContainsFunc(chains, func(id string) bool { return strings.HasPrefix(id, m[1]) }) {
			t.Errorf("no chain starts with %s", m[1])
		}
	}
	if say := fmt.Sprintf("(%d terms)", len(capabilities.Builtin().(policy.CapabilitySet))); !strings.Contains(doc, say) {
		t.Errorf("the capability vocabulary has %s, the page says another number", say)
	}
}

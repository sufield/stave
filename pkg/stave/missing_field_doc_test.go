package stave_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/adapters/controls/builtin"
	predicates "github.com/sufield/stave/internal/adapters/predicate"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/pkg/stave"
)

// verdictOf evaluates one control, whose unsafe_predicate is predicate, on
// one bucket with these storage fields.
func verdictOf(t *testing.T, header, predicate, storage string) string {
	t.Helper()
	return verdictWith(t, header, predicate, storage, "")
}

// verdictWith adds more top-level fields, such as identities, to the snapshot.
func verdictWith(t *testing.T, header, predicate, storage, more string) string {
	t.Helper()
	dir := t.TempDir()
	control := `dsl_version: ctrl.v1
id: CTL.T.ABSENT.001
name: Test
description: Test control.
domain: exposure
severity: high
type: unsafe_state
classification: state_assertion
` + header + "unsafe_predicate: " + predicate + "\n"
	if err := os.WriteFile(filepath.Join(dir, "CTL.T.ABSENT.001.yaml"), []byte(control), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := stave.Apply(context.Background(), stave.Config{
		Snapshot: strings.NewReader(`{"schema_version":"obs.v0.1","captured_at":"2026-01-02T00:00:00Z","source":"deployed",
			"assets":[{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{"storage":` + storage + `}}]` + more + `}`),
		ControlsDir: dir,
		SkipChains:  true,
		EvalTime:    time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("%s: %v", predicate, err)
	}
	switch {
	case len(a.Findings) > 0:
		return "VIOLATION"
	case len(a.Indeterminate) > 0:
		return "INDETERMINATE"
	}
	return "PASS"
}

const namesBuckets = "applicable_asset_types: [aws_s3_bucket]\n"

// ruleFor is a rule on the field f for a name in the doc's tables: an
// operator, or "missing: true" and the like.
func ruleFor(name string) string {
	op, value, ok := strings.Cut(name, ": ")
	if !ok {
		value = map[string]string{
			"in": `["a"]`, "contains": "a", "gt": "1", "gte": "1", "lt": "1", "lte": "1",
			"any_match": "{any: [{field: n, op: eq, value: 1}]}",
			"neq_field": "properties.storage.other", "not_in_field": "properties.storage.other",
			"not_subset_of_field": "properties.storage.other", "any_in_field": "properties.storage.other",
		}[op]
		if value == "" {
			value = "true"
		}
	}
	return fmt.Sprintf("{field: properties.storage.f, op: %s, value: %s}", op, value)
}

// docTable returns the rows of the table in the doc whose header row starts
// with header, one per name in a row's first cell, and the other cells.
func docTable(t *testing.T, doc, header string) map[string][]string {
	t.Helper()
	_, rest, ok := strings.Cut(doc, "| "+header+" |")
	if !ok {
		t.Fatalf("docs/evaluation-semantics.md has no table that starts with %q", header)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(rest, "\n")[2:] {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) < 3 {
			break
		}
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		for _, name := range strings.Split(cells[0], ", ") {
			rows[strings.Trim(name, "`")] = cells[1:]
		}
	}
	return rows
}

// The tables in docs/evaluation-semantics.md say what Stave does with an
// absent and a null field, for every operator.
func TestMissingFieldDoc(t *testing.T) {
	raw, err := os.ReadFile("../../docs/evaluation-semantics.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	operators := []string{
		"eq", "ne", "gt", "gte", "lt", "lte", "in", "contains", "list_empty", "any_match",
		"missing: true", "missing: false", "present: true", "present: false",
		"neq_field", "not_in_field", "not_subset_of_field", "any_in_field",
	}
	requireSchemaOperators(t, operators)
	crossField := operators[14:]
	// other is a value the *_field operators can compare f with.
	other := func(op string) string {
		if op == "neq_field" {
			return `"other":"a"`
		}
		return `"other":["a"]`
	}
	check := func(table string, rows map[string][]string, name, header, predicate string, storage ...string) {
		t.Helper()
		var got []string
		for _, s := range storage {
			got = append(got, verdictOf(t, header, predicate, s))
		}
		if !slices.Equal(got, rows[name]) {
			t.Errorf("table %q, row %q: Stave says %q, the doc says %q", table, name, got, rows[name])
		}
	}

	for _, table := range []struct{ header, control string }{
		{"Operator", namesBuckets},
		{"Operator, no asset type named", ""},
	} {
		rows := docTable(t, doc, table.header+" | Field is absent | Field is null")
		for _, op := range operators {
			check(table.header, rows, op, table.control, "{all: ["+ruleFor(op)+"]}", "{"+other(op)+"}", `{"f":null,`+other(op)+"}")
		}
	}

	rows := docTable(t, doc, "Operator | Other field is absent | Other field is null")
	for _, op := range crossField {
		f := `"f":["b"]`
		if op == "neq_field" || op == "not_in_field" {
			f = `"f":"b"`
		}
		check("Other field", rows, op, namesBuckets, "{all: ["+ruleFor(op)+"]}", "{"+f+"}", "{"+f+`,"other":null}`)
	}

	rows = docTable(t, doc, "Block | The other rule matches | The other rule doesn't match")
	for _, block := range []string{"all", "any"} {
		check("Block", rows, block, namesBuckets,
			"{"+block+": [{field: properties.storage.on, op: eq, value: true}, "+ruleFor("eq")+"]}", `{"on":true}`, `{"on":false}`)
	}

	// The claims in the text.
	guarded := func(guard string) string { return "[" + ruleFor(guard) + ", " + ruleFor("ne") + "]}" }
	anyMatch := "{all: [" + ruleFor("any_match") + "]}"
	for _, tc := range []struct{ name, header, predicate, storage, want string }{
		{"any: missing or ne", namesBuckets, "{any: " + guarded("missing: true"), `{"on":true}`, "VIOLATION"},
		{"all: present and ne", namesBuckets, "{all: " + guarded("present: true"), `{"on":true}`, "INDETERMINATE"},
		{"any_match, items without the nested field", namesBuckets, anyMatch, `{"f":[{"z":1}]}`, "INDETERMINATE"},
		{"the same, no asset type named", "", anyMatch, `{"f":[{"z":1}]}`, "INDETERMINATE"},
		{"any_match, one item matches, one lacks the field", namesBuckets, anyMatch, `{"f":[{"z":1},{"n":1}]}`, "VIOLATION"},
		{"any_match, every item has another value", namesBuckets, anyMatch, `{"f":[{"n":2}]}`, "PASS"},
		{"any_match, another condition rules the item out", namesBuckets,
			"{all: [{field: properties.storage.f, op: any_match, value: {all: [{field: z, op: eq, value: 2}, {field: n, op: eq, value: 1}]}}]}", `{"f":[{"z":1}]}`, "PASS"},
		{"any_match with ne, item without the field", namesBuckets,
			"{all: [{field: properties.storage.f, op: any_match, value: {all: [{field: n, op: ne, value: 1}]}}]}", `{"f":[{"z":1}]}`, "INDETERMINATE"},
		{"any_match with ne, item with another value", namesBuckets,
			"{all: [{field: properties.storage.f, op: any_match, value: {all: [{field: n, op: ne, value: 1}]}}]}", `{"f":[{"n":2}]}`, "VIOLATION"},
		{"any_match, second field of the item missing", namesBuckets,
			"{all: [{field: properties.storage.f, op: any_match, value: {all: [{field: n, op: neq_field, value: m}]}}]}", `{"f":[{"n":2}]}`, "INDETERMINATE"},
		{"not_subset_of_field, empty list", namesBuckets, "{all: [" + ruleFor("not_subset_of_field") + "]}", `{"f":[]}`, "PASS"},
		{"any_in_field, empty list", namesBuckets, "{all: [" + ruleFor("any_in_field") + "]}", `{"f":[]}`, "PASS"},
	} {
		if got := verdictOf(t, tc.header, tc.predicate, tc.storage); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	for _, op := range operators[:9] { // the asset has no properties.net at all
		want := "PASS"
		if op == "ne" || op == "list_empty" {
			want = "INDETERMINATE"
		}
		rule := strings.Replace(ruleFor(op), "properties.storage.f", "properties.net.f", 1)
		if got := verdictOf(t, "", "{all: ["+rule+"]}", `{"on":true}`); got != want {
			t.Errorf("no asset type named, no parent object, %s: %s, want %s", op, got, want)
		}
	}
}

// The identities are a list of the snapshot. A rule on them is undecided when
// the snapshot has no such list, or an identity lacks a field that could make
// it match.
func TestAnyMatchOnIdentities(t *testing.T) {
	signer := `{"id":"appsigner:x","type":"app_signer","vendor":"aws","properties":`
	rule := `{field: identities, op: any_match, value: {all: [{field: type, op: eq, value: app_signer}, {field: id, op: contains, value: "appsigner:"}, {any: [{field: purpose, op: contains, value: bad}, {field: purpose, op: contains, value: worse}]}]}}`
	predicate := "{all: [{field: properties.storage.on, op: eq, value: true}, " + rule + "]}"
	for _, header := range []string{namesBuckets, ""} {
		for _, tc := range []struct{ name, storage, identities, want string }{
			{"no list", `{"on":true}`, ``, "INDETERMINATE"},
			{"no list, another rule settles it", `{"on":false}`, ``, "PASS"},
			{"empty list", `{"on":true}`, `,"identities":[]`, "PASS"},
			{"field missing", `{"on":true}`, `,"identities":[` + signer + `{"owner":"a"}}]`, "INDETERMINATE"},
			{"field null", `{"on":true}`, `,"identities":[` + signer + `{"purpose":null}}]`, "INDETERMINATE"},
			{"safe value", `{"on":true}`, `,"identities":[` + signer + `{"purpose":"good"}}]`, "PASS"},
			{"unsafe value", `{"on":true}`, `,"identities":[` + signer + `{"purpose":"bad"}}]`, "VIOLATION"},
			{"one unsafe, one without the field", `{"on":true}`, `,"identities":[` + signer + `{}},` + signer + `{"purpose":"bad"}}]`, "VIOLATION"},
			{"the field is missing on another type", `{"on":true}`, `,"identities":[{"id":"appsigner:y","type":"aws_iam_user","vendor":"aws","properties":{}}]`, "PASS"},
		} {
			if got := verdictWith(t, header, predicate, tc.storage, tc.identities); got != tc.want {
				t.Errorf("%s (header %q): %s, want %s", tc.name, header, got, tc.want)
			}
		}
	}
}

// The doc names the built-in controls that each exception can affect.
func TestMissingFieldDocControls(t *testing.T) {
	raw, err := os.ReadFile("../../docs/evaluation-semantics.md")
	if err != nil {
		t.Fatal(err)
	}
	controls, err := builtin.NewControlStore(builtin.EmbeddedFS(), "embedded",
		builtin.WithAliasResolver(predicates.ResolverFunc())).All()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"*_field": nil, "own parameters": nil, "no asset type": nil}
	add := func(exception string, ctl *policy.ControlDefinition) {
		if id := ctl.ID.String(); !slices.Contains(want[exception], id) {
			want[exception] = append(want[exception], id)
		}
	}
	for i := range controls {
		ctl := &controls[i]
		if ctl.Type == policy.TypeMarker {
			continue
		}
		if !ctl.HasApplicableAssetTypes() {
			add("no asset type", ctl)
		}
		var walk func(rules []policy.PredicateRule)
		walk = func(rules []policy.PredicateRule) {
			for _, r := range rules {
				switch {
				case strings.HasSuffix(string(r.Op), "_field") && r.ValueFromParam.IsZero():
					add("*_field", ctl)
				case strings.HasSuffix(string(r.Op), "_field"):
					add("own parameters", ctl)
				}
				walk(r.Any)
				walk(r.All)
			}
		}
		walk(ctl.UnsafePredicate.Any)
		walk(ctl.UnsafePredicate.All)
	}

	rows := docTable(t, string(raw), "Exception | Built-in controls it can affect | Why")
	listed := map[string]string{} // the text of the doc that lists the controls
	for name, row := range rows {
		listed[name] = row[0]
	}
	if row := rows["*_field"]; row != nil { // the reason names those that don't count
		listed["own parameters"] = row[1]
	}
	for exception, ids := range want {
		slices.Sort(ids)
		got := regexp.MustCompile(`CTL\.[A-Z0-9.]+[A-Z0-9]`).FindAllString(listed[exception], -1)
		if !slices.Equal(got, ids) {
			t.Errorf("exception %q: the catalog has %q, the doc lists %q", exception, ids, got)
		}
	}
}

// requireSchemaOperators fails when the control schema allows an operator
// that is not in operators, so that a new one gets a row in the doc.
func requireSchemaOperators(t *testing.T, operators []string) {
	t.Helper()
	raw, err := os.ReadFile("../../internal/schemas/control/v1/control.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	_, enum, _ := strings.Cut(string(raw), "Comparison operator to apply")
	_, enum, _ = strings.Cut(enum, `"enum": [`)
	enum, _, ok := strings.Cut(enum, "]")
	if !ok {
		t.Fatal("no operator list in the control schema")
	}
	for _, op := range strings.Split(enum, ",") {
		op = strings.Trim(op, " \n\"")
		if !slices.ContainsFunc(operators, func(o string) bool { return o == op || strings.HasPrefix(o, op+":") }) {
			t.Errorf("operator %q is not in the tables", op)
		}
	}
}

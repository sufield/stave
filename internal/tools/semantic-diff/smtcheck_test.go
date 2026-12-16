package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"strings"
	"testing"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
)

var update = flag.Bool("update", false, "rewrite testdata/cases.smt2")

func rule(path string, op predicate.Operator, v policy.Operand) policy.PredicateRule {
	return policy.PredicateRule{Field: predicate.NewFieldPath(path), Op: op, Value: v}
}

// equivCases are the cases the go-z3 version proved. Want is the solver
// verdict: sat = DIVERGE, unsat = EQUIV.
var equivCases = []struct {
	id   string
	pred policy.UnsafePredicate
	want string
}{
	// Type mismatch on a present field with unequal Sprint values:
	// CEL errors (false), the reference says true.
	{"ne-diverges", policy.UnsafePredicate{All: []policy.PredicateRule{
		rule("properties.network.protocol", predicate.OpNe, policy.Str("tls"))}}, "sat"},
	// Types differ but Sprint values match (int 5 vs "5").
	{"eq-diverges", policy.UnsafePredicate{All: []policy.PredicateRule{
		rule("properties.storage.kind", predicate.OpEq, policy.Str("bucket"))}}, "sat"},
	{"missing-equiv", policy.UnsafePredicate{All: []policy.PredicateRule{
		rule("properties.storage.tags.intent", predicate.OpMissing, policy.Bool(true))}}, "unsat"},
	{"present-equiv", policy.UnsafePredicate{All: []policy.PredicateRule{
		rule("properties.storage.name", predicate.OpPresent, policy.Bool(true))}}, "unsat"},
	{"mixed-diverges", policy.UnsafePredicate{All: []policy.PredicateRule{
		rule("properties.storage.tags.intent", predicate.OpMissing, policy.Bool(true)),
		rule("properties.storage.encryption", predicate.OpNe, policy.Str("AES256"))}}, "sat"},
	{"pure-missing-equiv", policy.UnsafePredicate{
		All: []policy.PredicateRule{rule("properties.storage.tags.intent", predicate.OpMissing, policy.Bool(true))},
		Any: []policy.PredicateRule{
			rule("properties.storage.name", predicate.OpPresent, policy.Bool(true)),
			rule("properties.storage.kind", predicate.OpMissing, policy.Bool(true))}}, "unsat"},
}

// TestEquivalenceSMT pins the emitted queries and the solver's recorded
// answers. If the emitter changes, regenerate and re-record:
//
//	go test ./internal/tools/semantic-diff -run TestEquivalenceSMT -update
//	(sha256 of testdata/cases.smt2 on line 1, then the solver output) >
//	  testdata/cases.z3.txt, with: z3 -in < testdata/cases.smt2
func TestEquivalenceSMT(t *testing.T) {
	var buf bytes.Buffer
	for _, c := range equivCases {
		writeEquivalenceSMT(&buf, c.id, c.pred, extractFields(c.pred))
	}
	if *update {
		if err := os.WriteFile("testdata/cases.smt2", buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile("testdata/cases.smt2")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), golden) {
		t.Fatal("emitted SMT differs from testdata/cases.smt2; run with -update, then re-record testdata/cases.z3.txt")
	}

	answers, err := os.ReadFile("testdata/cases.z3.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(answers)), "\n")
	sum := sha256.Sum256(golden)
	if lines[0] != hex.EncodeToString(sum[:]) {
		t.Fatal("testdata/cases.z3.txt was recorded for a different cases.smt2; re-record it")
	}
	got := map[string]string{}
	for i := 1; i+1 < len(lines); i++ {
		if id, _, ok := strings.Cut(lines[i], ": sat = "); ok {
			got[id] = lines[i+1]
		}
	}
	for _, c := range equivCases {
		if got[c.id] != c.want {
			t.Errorf("%s: solver answered %q, want %q", c.id, got[c.id], c.want)
		}
	}
}

func TestEquivalenceSMT_NoFieldsIsSkip(t *testing.T) {
	var buf bytes.Buffer
	writeEquivalenceSMT(&buf, "CTL.X", policy.UnsafePredicate{}, nil)
	if got := buf.String(); got != "(echo \"CTL.X: SKIP (no fields)\")\n" || strings.Contains(got, "check-sat") {
		t.Fatalf("got %q", got)
	}
}

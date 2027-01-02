package stave

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// factsSnapshot is the worked example of reasoning-spec.md §4.3.
const factsSnapshot = `{
  "schema_version": "obs.v0.1",
  "captured_at": "2026-01-15T00:00:00Z",
  "assets": [{
    "id": "arn:aws:iam::111111111111:role/dev", "type": "aws_iam_role", "vendor": "aws",
    "properties": {"identity": {"kind": "role", "is_admin_equivalent": false,
                                "max_session_seconds": 3600, "boundary_arn": null, "tags": []}}
  }]
}`

func extractExample(t *testing.T) []Fact {
	t.Helper()
	facts, err := ExtractFacts(context.Background(), Config{
		Snapshot: strings.NewReader(factsSnapshot),
		EvalTime: time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("ExtractFacts: %v", err)
	}
	return facts
}

func observationFact(facts []Fact, predicate string) (Fact, bool) {
	for _, f := range facts {
		if f.Source == "observation" && f.Predicate == predicate {
			return f, true
		}
	}
	return Fact{}, false
}

// RS22: kinds come from the JSON value; numbers keep canonical text.
func TestValue_KindsFromJSON(t *testing.T) {
	facts := extractExample(t)
	for pred, want := range map[string]Value{
		"identity.kind":                {Kind: KindString, String: "role"},
		"identity.is_admin_equivalent": {Kind: KindBool, Bool: false},
		"identity.max_session_seconds": {Kind: KindNumber, Number: "3600"},
	} {
		f, ok := observationFact(facts, pred)
		if !ok {
			t.Errorf("%s: no fact", pred)
			continue
		}
		if f.Value != want {
			t.Errorf("%s: value %+v, want %+v", pred, f.Value, want)
		}
	}
	if _, ok := observationFact(facts, "identity.tags"); ok {
		t.Error("identity.tags (array) gave a fact")
	}
}

// RS23: a null leaf gives one KindNull fact; null is never false, 0, "" or "null".
func TestExtractFacts_NullIsNotFalse(t *testing.T) {
	facts := extractExample(t)
	n := 0
	for _, f := range facts {
		if f.Predicate != "identity.boundary_arn" {
			continue
		}
		n++
		if f.Value != (Value{Kind: KindNull}) || f.Value.Text() != "" {
			t.Errorf("boundary_arn: value %+v, want only KindNull", f.Value)
		}
	}
	if n != 1 {
		t.Errorf("boundary_arn facts = %d, want 1", n)
	}
	for _, f := range facts {
		if f.Value.Kind == KindString && f.Value.String == "null" {
			t.Errorf("%s: string \"null\" written for a value", f.Predicate)
		}
	}
}

// RS24: FactID hashes Subject|Predicate|Value.Text().
func TestFactID_MatchesReference(t *testing.T) {
	for _, f := range extractExample(t) {
		sum := sha256.Sum256([]byte(f.Subject + "|" + f.Predicate + "|" + f.Value.Text()))
		if want := hex.EncodeToString(sum[:])[:12]; f.FactID != want {
			t.Errorf("%s %s: FactID %s, want %s", f.Subject, f.Predicate, f.FactID, want)
		}
	}
}

// RS25: sorted by the total key, and the same input gives the same slice.
func TestExtractFacts_SortedAndDeterministic(t *testing.T) {
	first := extractExample(t)
	if !slices.IsSortedFunc(first, func(a, b Fact) int {
		if a.Subject != b.Subject {
			return strings.Compare(a.Subject, b.Subject)
		}
		if a.Predicate != b.Predicate {
			return strings.Compare(a.Predicate, b.Predicate)
		}
		return strings.Compare(a.Value.Text(), b.Value.Text())
	}) {
		t.Error("facts not sorted by (Subject, Predicate, Value.Text())")
	}
	for range 5 {
		if got := extractExample(t); !slices.Equal(got, first) {
			t.Fatal("ExtractFacts gave a different slice for the same input")
		}
	}
}

// RS26: every fact says where it came from.
func TestExtractFacts_Provenance(t *testing.T) {
	for _, f := range extractExample(t) {
		if f.Source == "" || f.Evidence == "" || f.Provenance.Projector == "" {
			t.Errorf("%s %s: source %q evidence %q projector %q", f.Subject, f.Predicate, f.Source, f.Evidence, f.Provenance.Projector)
		}
		if f.Source == "observation" && f.Provenance.PropertyPath != "properties."+f.Predicate {
			t.Errorf("%s: property path %q", f.Predicate, f.Provenance.PropertyPath)
		}
	}
}

// RS27: a bad Config is ErrInvalidInput, and an error never comes with facts.
func TestExtractFacts_ErrorNotPartial(t *testing.T) {
	facts, err := ExtractFacts(context.Background(), Config{})
	if !errors.Is(err, ErrInvalidInput) || facts != nil {
		t.Errorf("empty Config: facts %v err %v, want nil and ErrInvalidInput", facts, err)
	}
	facts, err = ExtractFacts(context.Background(), Config{SnapshotsDir: t.TempDir() + "/missing"})
	if err == nil || facts != nil {
		t.Errorf("missing dir: facts %d err %v, want nil and an error", len(facts), err)
	}
}

// A policy that can't be read leaves role chains and permissions out of the
// facts. The export fails then, and says which policy it is: a solver would
// take the facts for complete.
func TestExtractFacts_UnreadablePolicy(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/dev"
	snapshot := func(identity string) string {
		return `{"schema_version":"obs.v0.1","captured_at":"2026-01-15T00:00:00Z","assets":[{"id":"b","type":"aws_s3_bucket","vendor":"aws","properties":{}}],"identities":[
{"id":"` + role + `","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role",` + identity + `}}}]}`
	}
	extract := func(identity string) ([]Fact, error) {
		return ExtractFacts(context.Background(), Config{
			Snapshot: strings.NewReader(snapshot(identity)),
			EvalTime: time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC),
		})
	}
	if _, err := extract(`"policies_json":"{\"Statement\":[]}","trust_policy_json":""`); err != nil {
		t.Errorf("readable policies: %v", err)
	}
	for field, value := range map[string]string{
		"policies_json":     `"{\"Statement\": ["`,
		"trust_policy_json": `"{\"Statement\": 5}"`,
		"scp_json":          `{"Statement":[]}`,
		"boundary_json":     `"not JSON"`,
	} {
		facts, err := extract(`"` + field + `":` + value)
		var fixable *FixableError
		if !errors.As(err, &fixable) || facts != nil {
			t.Errorf("%s: %d facts, err %v, want a FixableError", field, len(facts), err)
			continue
		}
		for _, want := range []string{role, "identity." + field} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q lacks %q", field, err, want)
			}
		}
	}
}

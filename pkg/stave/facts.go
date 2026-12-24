package stave

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sufield/stave/internal/core/sirfacts"
)

// The fact API is the input contract of reasoning tools (reasoning-spec.md §4).
// It is format-free: it knows no output format, engine or solver. Encoders
// live with the tools that read the facts.

// ValueKind is the JSON type of a fact's value.
type ValueKind uint8

const (
	KindString ValueKind = iota
	KindBool
	KindNumber
	KindNull
)

// String returns "string", "bool", "number" or "null".
func (k ValueKind) String() string {
	switch k {
	case KindBool:
		return "bool"
	case KindNumber:
		return "number"
	case KindNull:
		return "null"
	}
	return "string"
}

// Value is a fact's typed value. Only the field matching Kind is set.
type Value struct {
	Kind   ValueKind
	String string      // KindString: never empty
	Bool   bool        // KindBool
	Number json.Number // KindNumber: canonical decimal text
}

// Text is the value as hashed into FactID and written by encoders: the
// string, "true"/"false", the number's text, or "" for null.
func (v Value) Text() string {
	switch v.Kind {
	case KindBool:
		if v.Bool {
			return "true"
		}
		return "false"
	case KindNumber:
		return string(v.Number)
	case KindNull:
		return ""
	}
	return v.String
}

// Provenance says where a fact came from.
type Provenance struct {
	PropertyPath string    // e.g. "properties.identity.kind"; "" when not from a property
	CapturedAt   time.Time // capture time of the subject asset's snapshot; zero when none
	Projector    string    // the internal projector, e.g. "observationFacts"
}

// Fact is one (subject, predicate, value) triple.
type Fact struct {
	FactID     string // first 12 hex characters of sha256(Subject|Predicate|Value.Text())
	Subject    string
	Predicate  string
	Value      Value
	Source     string // projector family, e.g. "observation", "iam_policy"
	Evidence   string // path into the evaluated document
	Provenance Provenance
}

// ExtractFacts evaluates cfg exactly as Apply does and returns the facts of
// the result: the curated projections plus one fact per scalar or null leaf
// of every asset's properties, sorted by (Subject, Predicate, Value.Text(),
// FactID, Provenance.CapturedAt, Source). It never returns a partial slice.
func ExtractFacts(ctx context.Context, cfg Config) ([]Fact, error) {
	if (cfg.SnapshotsDir == "") == (cfg.Snapshot == nil) {
		return nil, fmt.Errorf("stave.ExtractFacts: set exactly one of Config.SnapshotsDir and Config.Snapshot: %w", ErrInvalidInput)
	}
	r, err := run(ctx, cfg)
	if err != nil {
		return nil, err
	}
	doc := r.SIRDocument
	if doc == nil {
		return nil, errors.New("stave.ExtractFacts: the evaluation produced no fact document")
	}
	internal := sirfacts.ExtractFacts(doc)
	internal = append(internal, sirfacts.ObservationFacts(doc.Assets)...)

	facts := make([]Fact, len(internal))
	for i := range internal {
		facts[i], err = publicFact(&internal[i])
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(facts, func(a, b Fact) int {
		return cmp.Or(
			cmp.Compare(a.Subject, b.Subject),
			cmp.Compare(a.Predicate, b.Predicate),
			cmp.Compare(a.Value.Text(), b.Value.Text()),
			cmp.Compare(a.FactID, b.FactID),
			a.Provenance.CapturedAt.Compare(b.Provenance.CapturedAt),
			cmp.Compare(a.Source, b.Source),
		)
	})
	return facts, nil
}

func publicFact(f *sirfacts.Fact) (Fact, error) {
	out := Fact{
		FactID:    f.FactID,
		Subject:   f.Subject,
		Predicate: f.Predicate,
		Source:    f.Source,
		Evidence:  f.Evidence,
	}
	switch f.Kind {
	case sirfacts.KindBool:
		if f.Object != "true" && f.Object != "false" {
			return Fact{}, fmt.Errorf("fact %s: bool value %q", f.FactID, f.Object)
		}
		out.Value = Value{Kind: KindBool, Bool: f.Object == "true"}
	case sirfacts.KindNumber:
		out.Value = Value{Kind: KindNumber, Number: json.Number(f.Object)}
	case sirfacts.KindNull:
		out.Value = Value{Kind: KindNull}
	default:
		out.Value = Value{Kind: KindString, String: f.Object}
	}
	if p := f.Provenance; p != nil {
		out.Provenance = Provenance{PropertyPath: p.PropertyPath, Projector: p.Projector}
		if p.CapturedAt != "" {
			t, err := time.Parse(time.RFC3339, p.CapturedAt)
			if err != nil {
				return Fact{}, fmt.Errorf("fact %s: captured_at %q: %w", f.FactID, p.CapturedAt, err)
			}
			out.Provenance.CapturedAt = t.UTC()
		}
	}
	return out, nil
}

package evaluation_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/sir"
	"github.com/sufield/stave/internal/core/sirfacts"
)

// dwellFixtureDoc builds a SIR document with two S3 buckets, each carrying
// one exposure window. reliable's window has a positive dwell; clamped's
// window was resolved to zero duration (Start == End) and flagged
// DurationUnreliable, the shape the SIR builder emits for a clock-skewed /
// reordered observation pair.
func dwellFixtureDoc(reliable, clamped string) *sir.Document {
	t := time.Date(2026, 5, 7, 0, 0, 0, 0, time.UTC)
	return &sir.Document{
		Assets: []sir.AssetFact{
			{ID: reliable, Type: "aws_s3_bucket", Vendor: "aws"},
			{ID: clamped, Type: "aws_s3_bucket", Vendor: "aws"},
		},
		Temporal: sir.TemporalFacts{
			Windows: []sir.ExposureWindow{
				{
					AssetID:                reliable,
					Start:                  t,
					End:                    t.Add(72 * time.Hour),
					UnsafePredicateMatched: true,
					ContributingControls:   []string{"CTL.S3.PUBLIC.001"},
				},
				{
					AssetID:                clamped,
					Start:                  t,
					End:                    t, // zero dwell
					UnsafePredicateMatched: true,
					DurationUnreliable:     true,
					ContributingControls:   []string{"CTL.S3.PUBLIC.001"},
				},
			},
		},
		EvaluatedAt: t.Add(72 * time.Hour),
	}
}

// factsSMT2 projects a document to a closed-world SMT-LIB fact block.
func factsSMT2(t *testing.T, doc *sir.Document) string {
	t.Helper()
	var buf bytes.Buffer
	if err := sirfacts.SerializeSMT2(sirfacts.ExtractFacts(doc), &buf, sirfacts.SMT2Options{}); err != nil {
		t.Fatalf("SerializeSMT2: %v", err)
	}
	return buf.String()
}

var updateDwellGolden = flag.Bool("update-dwell", false, "rewrite the dwell SMT-LIB golden documents")

// recordedAnswer is one line of testdata/dwell_decline_answers.txt: the
// verdict and witness a solver gave when the user piped the document in.
type recordedAnswer struct {
	sha, verdict, witness string
}

func loadRecordedAnswers(t *testing.T) map[string]recordedAnswer {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "dwell_decline_answers.txt"))
	if err != nil {
		t.Fatalf("open recorded answers: %v", err)
	}
	defer f.Close()
	out := map[string]recordedAnswer{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			t.Fatalf("recorded answers: want 4 fields (file sha256 verdict witness), got %q", line)
		}
		out[fields[0]] = recordedAnswer{sha: fields[1], verdict: fields[2], witness: fields[3]}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read recorded answers: %v", err)
	}
	return out
}

// checkDocument compares the document Stave writes with its committed golden
// copy, then checks that the recorded solver answer belongs to exactly this
// document (by SHA-256) and returns that answer.
func checkDocument(t *testing.T, name, doc string, answers map[string]recordedAnswer) recordedAnswer {
	t.Helper()
	golden := filepath.Join("testdata", name)
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update-dwell to create it)", golden, err)
	}
	if string(want) != doc {
		t.Fatalf("%s: Stave's SMT-LIB output changed. If intended, run with -update-dwell, "+
			"then re-pipe it (z3 -in < %s) and record the new answer in testdata/dwell_decline_answers.txt", name, golden)
	}
	sum := sha256.Sum256([]byte(doc))
	got := hex.EncodeToString(sum[:])
	a, ok := answers[name]
	if !ok {
		t.Fatalf("%s: no recorded solver answer; pipe it (z3 -in < %s) and add a line to testdata/dwell_decline_answers.txt", name, golden)
	}
	if a.sha != got {
		t.Fatalf("%s: recorded answer is for a different document (sha256 %s, now %s); "+
			"re-pipe it (z3 -in < %s) and update testdata/dwell_decline_answers.txt", name, a.sha, got, golden)
	}
	return a
}

// TestDwellGradingQuery_DeclinesOnClampedWindow is a worked SMT proof that the
// dwell-grading query (testdata/dwell_decline_query.smt2) honors the SIR's
// has_unreliable_exposure_duration signal: it returns the reliable exposure as
// a witness and DECLINES (UNSAT) when the only candidate window is clamped.
//
// Stave never starts a solver, and neither does this test. It writes the two
// documents Stave would emit (facts + query) and checks them against committed
// copies in testdata/. The solver's answers were recorded by piping those
// copies into z3 (z3 -in < testdata/dwell_mixed.smt2) and are stored, with
// each document's SHA-256, in testdata/dwell_decline_answers.txt. If Stave's
// output changes, the hashes no longer match and the test asks for a re-pipe.
//
// The query selects an asset with a confirmed exposure:
//
//	has_type(a,"aws_s3_bucket") ∧ has_exposure_window(a,"true")
//	  ∧ ¬has_unreliable_exposure_duration(a,"true")
//
// The clamped bucket carries has_unreliable_exposure_duration, so the query's
// negation excludes it; under the closed-world axioms the reliable bucket
// (unflagged) satisfies it. Hence sat with the reliable witness on a mixed
// corpus, and unsat (decline) when only the clamped window exists.
func TestDwellGradingQuery_DeclinesOnClampedWindow(t *testing.T) {
	t.Parallel()

	queryBytes, err := os.ReadFile(filepath.Join("testdata", "dwell_decline_query.smt2"))
	if err != nil {
		t.Fatalf("read query fixture: %v", err)
	}
	query := string(queryBytes)

	const reliable = "arn:aws:s3:::bucket-reliable-exposure"
	const clamped = "arn:aws:s3:::bucket-clamped-skew"

	// 1) Mixed corpus: one reliable + one clamped window. The grader must find
	//    the reliable bucket and NOT the clamped one.
	mixed := factsSMT2(t, dwellFixtureDoc(reliable, clamped)) + "\n" + query
	clampedOnly := factsSMT2(t, &sir.Document{
		Assets: []sir.AssetFact{{ID: clamped, Type: "aws_s3_bucket", Vendor: "aws"}},
		Temporal: sir.TemporalFacts{Windows: []sir.ExposureWindow{{
			AssetID:                clamped,
			UnsafePredicateMatched: true,
			DurationUnreliable:     true,
			ContributingControls:   []string{"CTL.S3.PUBLIC.001"},
		}}},
	}) + "\n" + query

	if *updateDwellGolden {
		for name, doc := range map[string]string{"dwell_mixed.smt2": mixed, "dwell_clamped_only.smt2": clampedOnly} {
			if err := os.WriteFile(filepath.Join("testdata", name), []byte(doc), 0o600); err != nil {
				t.Fatalf("write golden %s: %v", name, err)
			}
		}
		t.Skip("goldens written; pipe each into a solver (z3 -in < testdata/<file>) and record the answers in testdata/dwell_decline_answers.txt")
	}

	answers := loadRecordedAnswers(t)
	a := checkDocument(t, "dwell_mixed.smt2", mixed, answers)
	if a.verdict != "sat" {
		t.Fatalf("mixed corpus: want sat (a gradeable exposure exists), recorded %q", a.verdict)
	}
	if a.witness != reliable {
		t.Errorf("mixed corpus: witness should be the reliable bucket %q, recorded %q "+
			"(the clamped bucket's dwell is unreliable)", reliable, a.witness)
	}

	// 2) Clamped-only corpus: the sole exposure window is unreliable, so there
	//    is nothing trustworthy to grade — the proof must DECLINE (unsat).
	a = checkDocument(t, "dwell_clamped_only.smt2", clampedOnly, answers)
	if a.verdict != "unsat" {
		t.Fatalf("clamped-only corpus: want unsat (decline to grade an unreliable dwell), recorded %q", a.verdict)
	}
}

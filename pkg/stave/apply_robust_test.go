package stave_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// A bad reader is an error. Apply reads it in a goroutine, where a panic would
// end the caller's program.
func TestApply_BadSnapshotReader(t *testing.T) {
	var noBuffer *bytes.Buffer
	var noReader *strings.Reader
	for name, tc := range map[string]struct {
		reader  io.Reader
		invalid bool
	}{
		"nil *bytes.Buffer":   {noBuffer, true},
		"nil *strings.Reader": {noReader, true},
		"panics":              {readerFunc(func([]byte) (int, error) { panic("boom") }), false},
		"ends the goroutine":  {readerFunc(func([]byte) (int, error) { runtime.Goexit(); return 0, nil }), false},
	} {
		_, err := stave.Apply(t.Context(), stave.Config{Snapshot: tc.reader})
		if err == nil || errors.Is(err, stave.ErrInvalidInput) != tc.invalid {
			t.Errorf("%s: error %v, want one that wraps ErrInvalidInput: %v", name, err, tc.invalid)
		}
	}
}

// A report from the cache gives the result of a fresh run, also for the
// findings that are undecided or only record a fact.
func TestApply_SameResultWithTheCache(t *testing.T) {
	const snapshot = `{"schema_version":"obs.v0.1","captured_at":"2026-01-10T00:00:00Z","source":"local","assets":[
{"id":"arn:aws:iam::000000000000:user/dev","type":"aws_iam_user","vendor":"aws","properties":{"identity":{"kind":"user","escalation":{"create_policy_version":{"present":true}}}}},
{"id":"arn:aws:iam::000000000000:role/prod","type":"aws_iam_role","vendor":"aws","properties":{"identity":{"kind":"role","tags":{"environment":"production"}}}},
{"id":"E1","type":"aws_cloudfront_distribution","vendor":"aws","properties":{"cdn":{"kind":"distribution"}}}]}`
	cfg := stave.Config{SnapshotsDir: t.TempDir(), EvalTime: frozenNow}
	if err := os.WriteFile(filepath.Join(cfg.SnapshotsDir, "a.json"), []byte(snapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	apply := func(cacheDir string) (*stave.Assessment, string) {
		c := cfg
		c.CacheDir = cacheDir
		a, err := stave.Apply(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := stave.ApplyJSON(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return a, string(raw)
	}
	cache := t.TempDir()
	fresh, freshJSON := apply("")
	if fresh.ExemptedAssets == nil {
		t.Error("nothing was left out: want an empty list, not nil")
	}
	if len(fresh.Findings) == 0 || len(fresh.Indeterminate) == 0 || len(fresh.MarkerFindings) == 0 {
		t.Fatalf("the test needs all kinds of findings, got %d, %d undecided and %d markers", len(fresh.Findings), len(fresh.Indeterminate), len(fresh.MarkerFindings))
	}
	for _, run := range []string{"cold", "warm"} {
		got, gotJSON := apply(cache)
		if files := filesIn(t, cache); len(files) != 1 {
			t.Fatalf("%s: %d reports in the cache, want 1", run, len(files))
		}
		want, have := reflect.ValueOf(*fresh), reflect.ValueOf(*got)
		for i := range want.NumField() {
			if !reflect.DeepEqual(want.Field(i).Interface(), have.Field(i).Interface()) {
				t.Errorf("%s cache: Assessment.%s differs", run, want.Type().Field(i).Name)
			}
		}
		if gotJSON != freshJSON {
			t.Errorf("%s cache: ApplyJSON differs", run)
		}
	}
}

// Every wrong setting is an input error, and it is reported before a control is
// loaded: the controls folder here doesn't exist.
func TestConfig_Errors(t *testing.T) {
	noControls := filepath.Join(t.TempDir(), "no-controls")
	empty, missing := t.TempDir(), filepath.Join(t.TempDir(), "missing")
	for name, tc := range map[string]struct {
		cfg  stave.Config
		want string
	}{
		"no snapshot":         {stave.Config{}, "neither SnapshotsDir nor Snapshot is set"},
		"two snapshots":       {stave.Config{SnapshotsDir: goldenPath, Snapshot: strings.NewReader(oneUserSnapshot)}, "SnapshotsDir and Snapshot are both set"},
		"missing folder":      {stave.Config{SnapshotsDir: missing}, missing},
		"empty folder":        {stave.Config{SnapshotsDir: empty}, "no snapshots in " + empty},
		"negative MaxUnsafe":  {stave.Config{SnapshotsDir: goldenPath, MaxUnsafe: -time.Hour}, "MaxUnsafe is negative"},
		"chains, but skipped": {stave.Config{SnapshotsDir: goldenPath, SkipChains: true, ChainsDir: "chains"}, "ChainsDir and SkipChains are both set"},
	} {
		tc.cfg.ControlsDir = noControls
		_, applyErr := stave.Apply(t.Context(), tc.cfg)
		_, jsonErr := stave.ApplyJSON(t.Context(), tc.cfg)
		_, factsErr := stave.ExtractFacts(t.Context(), tc.cfg)
		requireInputErrors(t, name, tc.want, map[string]error{"stave.Apply": applyErr, "stave.ApplyJSON": jsonErr, "stave.ExtractFacts": factsErr})
	}

	_, err := stave.Apply(t.Context(), stave.Config{SnapshotsDir: goldenPath, ControlIDPrefix: "CTL.TYPO."})
	requireInputErrors(t, "unknown prefix", `no control ID starts with "CTL.TYPO."`, map[string]error{"stave.Apply": err})
	_, err = stave.Apply(t.Context(), stave.Config{SnapshotsDir: empty})
	if !errors.Is(err, stave.ErrNoSnapshots) {
		t.Errorf("empty folder: %v, want one that still wraps ErrNoSnapshots", err)
	}
}

func requireInputErrors(t *testing.T, name, want string, errs map[string]error) {
	t.Helper()
	for function, err := range errs {
		var fixable *stave.FixableError
		switch {
		case !errors.Is(err, stave.ErrInvalidInput) || !errors.As(err, &fixable):
			t.Errorf("%s, %s: %v, want a FixableError", name, function, err)
		case !strings.HasPrefix(err.Error(), function+": ") || !strings.Contains(err.Error(), want):
			t.Errorf("%s: %v, want it to start with %s and say %q", name, err, function, want)
		case strings.Contains(fixable.Fix+fixable.Reason, "--"):
			t.Errorf("%s: the fix names a command line flag: %s", name, fixable.Fix)
		}
	}
}

// Validate and the overdue policy of Gate read a folder and a duration too.
func TestGateAndValidate_ConfigErrors(t *testing.T) {
	empty, missing := t.TempDir(), filepath.Join(t.TempDir(), "missing")
	for name, tc := range map[string]struct{ dir, want string }{
		"no folder":      {"", "neither"},
		"missing folder": {missing, missing},
		"empty folder":   {empty, "no snapshots in " + empty},
	} {
		_, gateErr := stave.Gate(t.Context(), stave.GateConfig{Policy: stave.GateFailOnOverdueUpcoming, ObservationsDir: tc.dir})
		_, validateErr := stave.Validate(t.Context(), stave.ValidateConfig{SnapshotsDir: tc.dir})
		if name == "no folder" {
			requireInputErrors(t, name, "ObservationsDir is not set", map[string]error{"stave.Gate": gateErr})
			requireInputErrors(t, name, "SnapshotsDir is not set", map[string]error{"stave.Validate": validateErr})
			continue
		}
		requireInputErrors(t, name, tc.want, map[string]error{"stave.Gate": gateErr, "stave.Validate": validateErr})
	}
	_, err := stave.Gate(t.Context(), stave.GateConfig{Policy: stave.GateFailOnOverdueUpcoming, ObservationsDir: goldenPath, MaxUnsafe: -1})
	requireInputErrors(t, "negative MaxUnsafe", "MaxUnsafe is negative", map[string]error{"stave.Gate": err})
}

// A canceled context stops Apply before it reads anything.
func TestApply_Canceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	unread := readerFunc(func([]byte) (int, error) { t.Error("the snapshot was read"); return 0, io.EOF })
	_, err := stave.Apply(ctx, stave.Config{Snapshot: unread, ControlsDir: "no-such-folder"})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error %v, want context.Canceled", err)
	}
}

func TestApply_EvalTimeIsUTC(t *testing.T) {
	at := time.Date(2026, 1, 15, 2, 0, 0, 0, time.FixedZone("east", 2*60*60))
	a, err := stave.Apply(t.Context(), stave.Config{Snapshot: strings.NewReader(oneUserSnapshot), EvalTime: at, ControlIDPrefix: "CTL.IAM.ESCALATE.", SkipChains: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Run.EvalTime; !got.Equal(at) || got.Location() != time.UTC {
		t.Errorf("Run.EvalTime is %v, want %v", got, at.UTC())
	}
}

// An exempted asset is named, with the rule and its reason, by Apply and in a
// saved report.
func TestApply_NamesWhatItLeftOut(t *testing.T) {
	config := func() stave.Config {
		return stave.Config{
			Snapshot: strings.NewReader(oneUserSnapshot), ControlIDPrefix: "CTL.IAM.ESCALATE.", SkipChains: true,
			EvalTime:       time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
			ExemptionRules: &stave.ExemptionConfig{Assets: []stave.ExemptionRule{{Pattern: "arn:aws:iam::*", Reason: "test account"}}},
		}
	}
	fresh, err := stave.Apply(t.Context(), config())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := stave.ApplyJSON(t.Context(), config())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "out.json")
	writeTestFile(t, file, string(raw))
	saved, err := stave.LoadAssessment(t.Context(), file)
	if err != nil {
		t.Fatal(err)
	}
	want := []stave.ExemptedAsset{{ID: "arn:aws:iam::000000000000:user/dev", Pattern: "arn:aws:iam::*", Reason: "test account"}}
	for name, a := range map[string]*stave.Assessment{"Apply": fresh, "LoadAssessment": saved} {
		if !slices.Equal(a.ExemptedAssets, want) {
			t.Errorf("%s: ExemptedAssets is %+v, want %+v", name, a.ExemptedAssets, want)
		}
	}
}

// Apply may run in parallel, also with one CacheDir and one set of rules.
func TestApply_Parallel(t *testing.T) {
	cacheDir := t.TempDir()
	rules := &stave.ExemptionConfig{Assets: []stave.ExemptionRule{{Pattern: "no-such-asset", Reason: "none"}}}
	results := make([]*stave.Assessment, 8)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			a, err := stave.Apply(t.Context(), stave.Config{
				Snapshot: strings.NewReader(oneUserSnapshot), EvalTime: time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
				CacheDir: cacheDir, ExemptionRules: rules,
			})
			if err != nil {
				t.Error(err)
			}
			results[i] = a
		})
	}
	wg.Wait()
	for i, a := range results {
		if !reflect.DeepEqual(a, results[0]) {
			t.Errorf("run %d gave another result", i)
		}
	}
}

// A cache that can't be used costs time, not the result.
func TestApply_UnusableCacheDir(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	writeTestFile(t, file, "")
	if _, err := stave.Apply(t.Context(), stave.Config{
		Snapshot: strings.NewReader(oneUserSnapshot), EvalTime: time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
		ControlIDPrefix: "CTL.IAM.ESCALATE.", SkipChains: true, CacheDir: file,
	}); err != nil {
		t.Error(err)
	}
}

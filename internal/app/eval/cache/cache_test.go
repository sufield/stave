package cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/kernel"
)

func sampleKey() Key {
	return Key{
		StaveVersion:    "v0.1.0",
		ControlsDigest:  "abc123",
		InputHashesHash: "def456",
		ChainsDigest:    "no-chains",
		ConfigDigest:    "cfg789",
	}
}

func sampleReport() *evaluation.ComplianceReport {
	return &evaluation.ComplianceReport{
		SecurityState: evaluation.StateCompliant,
		Findings:      []evaluation.Finding{},
	}
}

// must returns v and panics on err, so a digest call fits in one expression.
func must(v string, err error) string {
	if err != nil {
		panic(err)
	}
	return v
}

func TestCache_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)
	k := sampleKey()
	want := sampleReport()

	if _, ok := c.Load(k); ok {
		t.Fatal("empty cache should miss")
	}
	if err := c.Persist(k, want); err != nil {
		t.Fatalf("persist: %v", err)
	}
	got, ok := c.Load(k)
	if !ok {
		t.Fatal("post-persist load should hit")
	}
	if got.SecurityState != want.SecurityState {
		t.Errorf("state drift: %v vs %v", got.SecurityState, want.SecurityState)
	}
}

// Over the limit, the oldest reports go first. Files that aren't the cache's stay.
func TestCache_RemovesTheOldestReports(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)
	other := filepath.Join(dir, "notes.json")
	if err := os.WriteFile(other, make([]byte, 1<<16), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := make([]Key, 4)
	for i := range keys {
		keys[i] = sampleKey()
		keys[i].ControlsDigest = string(rune('a' + i))
		if i == 3 { // room for two reports
			info, err := os.Stat(c.path(keys[0]))
			if err != nil {
				t.Fatal(err)
			}
			c.maxBytes = 2*info.Size() + 1
		}
		if err := c.Persist(keys[i], sampleReport()); err != nil {
			t.Fatal(err)
		}
		// Saved long ago, the first report first. The last one keeps its time.
		if old := time.Now().Add(time.Duration(i-10) * time.Hour); i < 3 {
			if err := os.Chtimes(c.path(keys[i]), old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, want := range []bool{false, false, true, true} {
		if _, ok := c.Load(keys[i]); ok != want {
			t.Errorf("report %d in the cache: %v, want %v", i, ok, want)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file that isn't the cache's: %v", err)
	}
}

func TestCache_EmptyDirIsNoop(t *testing.T) {
	c := New("")
	if err := c.Persist(sampleKey(), sampleReport()); err != nil {
		t.Fatalf("persist with empty dir should be a no-op: %v", err)
	}
	if _, ok := c.Load(sampleKey()); ok {
		t.Fatal("empty dir must short-circuit Load")
	}
}

func TestCache_DifferentKeysIndependent(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)
	k1 := sampleKey()
	k2 := sampleKey()
	k2.ControlsDigest = "different"

	r1 := sampleReport()
	r1.SecurityState = evaluation.StateCompliant
	r2 := sampleReport()
	r2.SecurityState = evaluation.StateNonCompliant

	if err := c.Persist(k1, r1); err != nil {
		t.Fatal(err)
	}
	if err := c.Persist(k2, r2); err != nil {
		t.Fatal(err)
	}
	got1, _ := c.Load(k1)
	got2, _ := c.Load(k2)
	if got1.SecurityState != evaluation.StateCompliant {
		t.Errorf("k1 returned wrong report: %v", got1.SecurityState)
	}
	if got2.SecurityState != evaluation.StateNonCompliant {
		t.Errorf("k2 returned wrong report: %v", got2.SecurityState)
	}
}

func TestCache_CorruptFileMisses(t *testing.T) {
	dir := t.TempDir()
	c := New(dir)
	k := sampleKey()
	// Write garbage where a cache file would be — Load should
	// return miss, NOT panic, NOT propagate an error.
	path := filepath.Join(dir, k.Hex()+".json")
	if err := os.WriteFile(path, []byte("not a cache file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Load(k); ok {
		t.Fatal("corrupt file should miss, not hit")
	}
}

func TestCache_TamperedKeyDetected(t *testing.T) {
	// The key embedded in the file body must match the key the
	// caller passed to Load. A mismatch means the file basename
	// was renamed or the file was edited — drop, don't trust.
	dir := t.TempDir()
	c := New(dir)
	k := sampleKey()
	if err := c.Persist(k, sampleReport()); err != nil {
		t.Fatal(err)
	}

	// Read the persisted bytes, then write them under a DIFFERENT
	// key's basename. The decoder reads the embedded key from the
	// body and compares to the caller's key — mismatch should miss.
	body, err := os.ReadFile(filepath.Join(dir, k.Hex()+".json"))
	if err != nil {
		t.Fatal(err)
	}
	differentKey := k
	differentKey.ControlsDigest = "completely-different"
	if err := os.WriteFile(filepath.Join(dir, differentKey.Hex()+".json"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Load(differentKey); ok {
		t.Fatal("tampered file (key-basename != embedded-key) must miss")
	}
}

func TestKey_HexIsDeterministic(t *testing.T) {
	a := sampleKey()
	b := sampleKey()
	if a.Hex() != b.Hex() {
		t.Fatal("same fields must produce the same hex")
	}
	c := sampleKey()
	c.ControlsDigest = "tweaked"
	if a.Hex() == c.Hex() {
		t.Fatal("different fields must produce different hex")
	}
}

func TestComputeControlsDigest_StableUnderReorder(t *testing.T) {
	// Reordering the input slice must not change the digest.
	// The digest is the canonical ID-sorted JSON concatenation.
	c1 := []policy.ControlDefinition{
		{ID: "B", Name: "two"},
		{ID: "A", Name: "one"},
	}
	c2 := []policy.ControlDefinition{
		{ID: "A", Name: "one"},
		{ID: "B", Name: "two"},
	}
	if must(ComputeControlsDigest(c1)) != must(ComputeControlsDigest(c2)) {
		t.Fatal("reordering must not change the digest")
	}
}

func TestComputeControlsDigest_DriftsOnFieldEdit(t *testing.T) {
	c1 := []policy.ControlDefinition{{ID: "A", Name: "one"}}
	c2 := []policy.ControlDefinition{{ID: "A", Name: "ONE"}}
	if must(ComputeControlsDigest(c1)) == must(ComputeControlsDigest(c2)) {
		t.Fatal("any field edit must rotate the digest")
	}
}

func TestComputeInputHashesKey_PrefersOverall(t *testing.T) {
	got := must(ComputeInputHashesKey(&evaluation.InputHashes{
		Overall: kernel.Digest("aggregate-hash"),
	}))
	if got != "aggregate-hash" {
		t.Fatalf("expected 'aggregate-hash', got %q", got)
	}
}

func TestComputeInputHashesKey_FallsBackToPerFile(t *testing.T) {
	got := must(ComputeInputHashesKey(&evaluation.InputHashes{
		Files: map[evaluation.FilePath]kernel.Digest{
			"a.json": "h1",
			"b.json": "h2",
		},
	}))
	if got == "" {
		t.Fatal("per-file fallback must produce a non-empty key")
	}
	// Re-running with the same inputs must produce the same key.
	again := must(ComputeInputHashesKey(&evaluation.InputHashes{
		Files: map[evaluation.FilePath]kernel.Digest{
			"b.json": "h2",
			"a.json": "h1",
		},
	}))
	if got != again {
		t.Fatal("per-file fallback must be deterministic across map orderings")
	}
}

func TestComputeChainsDigest_NoChainsIsConstant(t *testing.T) {
	// Pin the empty case to its exact sentinel, and assert a non-empty
	// slice does NOT collapse to it. Checking only nil == empty leaves
	// the empty/non-empty branch unverified: a flipped guard would still
	// make nil and empty agree (both hashed) while silently routing
	// non-empty inputs to the sentinel.
	const sentinel = "no-chains"
	if got := must(ComputeChainsDigest(nil)); got != sentinel {
		t.Fatalf("nil chains digest = %q, want %q", got, sentinel)
	}
	if got := must(ComputeChainsDigest([]policy.ChainDefinition{})); got != sentinel {
		t.Fatalf("empty chains digest = %q, want %q", got, sentinel)
	}
	nonEmpty := must(ComputeChainsDigest([]policy.ChainDefinition{{ID: kernel.ChainID("chain-a")}}))
	if nonEmpty == sentinel {
		t.Fatal("a non-empty chain slice must hash to a real digest, not the no-chains sentinel")
	}
}

func TestComputeChainsDigest_DriftsOnNonIDFieldEdit(t *testing.T) {
	// Two chains with the SAME ID but different content must produce
	// different digests — the digest hashes each chain's full marshaled
	// JSON, not just its ID. (Symmetric with the controls-digest drift
	// test; without it, a guard that hashed only the ID would pass.)
	a := []policy.ChainDefinition{{
		ID:         kernel.ChainID("chain-x"),
		ControlIDs: []kernel.ControlID{"CTL.A"},
	}}
	b := []policy.ChainDefinition{{
		ID:         kernel.ChainID("chain-x"),
		ControlIDs: []kernel.ControlID{"CTL.A", "CTL.B"},
	}}
	if must(ComputeChainsDigest(a)) == must(ComputeChainsDigest(b)) {
		t.Fatal("chains differing in a non-ID field must produce different digests")
	}
}

func TestComputeSourcePathsKey_DriftsOnPathChange(t *testing.T) {
	// Two e2e fixtures with byte-identical controls + observations
	// at different on-disk paths must produce different cache keys.
	// The report embeds those paths in Run.ResolvedPaths, so a
	// shared key would let the second run serve a report with the
	// wrong embedded paths — the actual bug this digest closes.
	a := ComputeSourcePathsKey("testdata/e2e/e2e-s3-latent/controls",
		"testdata/e2e/e2e-s3-latent/observations")
	b := ComputeSourcePathsKey("testdata/e2e/e2e-s3-outdir/controls",
		"testdata/e2e/e2e-s3-outdir/observations")
	if a == b {
		t.Fatal("different controls/observations dirs must produce different keys")
	}
}

func TestKey_HexRotatesOnSourcePathsChange(t *testing.T) {
	// End-to-end: same content, different paths => different
	// composite hex => different cache file => no cross-pollution.
	a := sampleKey()
	a.SourcePaths = ComputeSourcePathsKey("dirA/controls", "dirA/observations")
	b := sampleKey()
	b.SourcePaths = ComputeSourcePathsKey("dirB/controls", "dirB/observations")
	if a.Hex() == b.Hex() {
		t.Fatal("composite key must rotate when source paths differ")
	}
}

// A report's unsafe durations and --max-unsafe verdicts are measured
// against the evaluation clock, so two runs over the same inputs at
// different --eval-time values must not share a cache entry.
func TestKey_EvalTimeRotatesKey(t *testing.T) {
	a := Key{StaveVersion: "v", ControlsDigest: "c", InputHashesHash: "i", EvalTime: "2026-01-12T00:00:00Z"}
	b := a
	b.EvalTime = "2026-01-18T00:00:00Z"
	if a.Hex() == b.Hex() {
		t.Fatal("keys with different EvalTime share a hex; a cached report would be served for the wrong eval time")
	}
}

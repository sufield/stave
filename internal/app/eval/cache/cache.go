// Package assessmentcache stores compiled ComplianceReports keyed
// by (StaveVersion, controls-digest, input-hashes-overall) so a
// stave-apply run with unchanged inputs short-circuits the engine
// and returns the previously-computed report.
//
// The cache is content-addressed: the key is a deterministic hash
// of everything that affects the report. A change to any control
// YAML, any observation snapshot, or the stave binary version
// rotates the key and triggers a fresh evaluation; an unchanged
// run hits the cache and skips compilation + evaluation + risk
// reasoning entirely.
//
// Wire format mirrors internal/adapters/cel/persist.go's atomic-
// rename + magic-header + format-version pattern so a reader who
// learned that one reads this one without re-learning.
package cache

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/findings"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/env"
)

const (
	cacheMagic = "STVA" // STaVe Assessment
	// cacheFormatVersion is bumped to 2: the body JSON drops
	// ComplianceReport.Metadata (it is json:"-", excluded from the
	// report's own wire contract) so the cache now carries Metadata as
	// its own JSON segment and re-attaches it on load. Without this a
	// cache HIT replayed a report with empty Metadata, which silently
	// dropped the output extensions block (Metadata feeds
	// ToExtensions()). Bumping the version invalidates v1 entries,
	// which the decoder treats as a clean miss.
	//
	// Version 3 adds a trailing segment with each misconfiguration's
	// DisjunctionID and Category (both json:"-"). Without them a cache
	// hit lost the `any`-block grouping, so a finding whose absent field
	// sat in a satisfied OR block was reported as indeterminate with that
	// field missing, and a second run disagreed with the first.
	//
	// Version 4: acknowledgment suppressions now carry their expiry in
	// Suppression.Expires, so older bodies would replay "never".
	//
	// Version 5 adds each misconfiguration's Branches: an any block is
	// confirmed only by a whole branch, so older entries hold verdicts
	// that confirmed it on a single clause.
	//
	// Version 6: the key now covers acknowledgment and exception rules.
	// Older entries may hold a report made with another acceptance file.
	//
	// Version 8: risk signals leave out controls that missing data left
	// undecided.
	//
	// Version 10: deciding_layer follows a new rule.
	//
	// Version 11: the metadata segment also carries WithinLimit, UndecidedMarkers
	// and the assets of each chain (all json:"-"). A cached run left the assets
	// within their time limit out of the text report.
	//
	// Version 12: the metadata segment also carries the types that JSON loses
	// in values: a cached run gave the int of a control back as a float64.
	cacheFormatVersion = 12

	// maxCacheBytes is how much the reports in one folder may take. One report
	// takes from some KB to some MB.
	maxCacheBytes = 500 << 20
)

// CLIDir returns the CLI's cache folder, $XDG_CACHE_HOME/stave/assessments/v1 or
// the platform's equivalent. Empty means no cache: STAVE_ASSESSMENT_CACHE doesn't
// ask for one, the OS has no cache folder, or the run has no fixed evaluation
// time, so that no later run could use its report.
func CLIDir(fixedEvalTime bool) string {
	if !fixedEvalTime || !env.AssessmentCache.IsTrue() {
		return ""
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(root, "stave", "assessments", "v1")
}

// Key is the cache key carried alongside a cached report. Stored
// in the file so a corrupted cache surfaces as a mismatch rather
// than a wrong-report substitution.
//
// Every field that AFFECTS the cached report shape must flow into
// the key. The current set covers: the stave binary version
// (catches a binary upgrade that changes report fields), the
// controls catalog (any YAML edit), the observations
// (InputHashes.Overall), the chain definitions (any change
// rotates the risk-reasoning output), and the assessment config
// (SLA rules, exemptions, exceptions, acknowledgments — all of
// which mutate findings in-place during the engine pass).
//
// EvalTime (the evaluation clock, --eval-time or the wall clock) is
// part of the key: the report's unsafe durations, and every
// verdict that compares a duration with --max-unsafe, are measured
// against it. Without it, a second run over the same observations
// at a different --eval-time was served the first run's durations
// and verdicts.
//
// SourcePaths is foundational for correctness: the report embeds
// the controls / observations directory paths in Run.ResolvedPaths.
// Two assessment runs with structurally identical inputs at
// different on-disk locations (e.g. two e2e fixtures with the
// same YAML at different testdata/e2e/<name>/ dirs) would
// otherwise share a cache key, and the second run would
// short-circuit and serve the first run's report with the wrong
// embedded paths.
type Key struct {
	StaveVersion    string
	EvalVersion     string // engine evaluation semantics version (stave-cel/1.x)
	ControlsDigest  string
	InputHashesHash string
	ChainsDigest    string
	ConfigDigest    string
	SourcePaths     string // SHA-256 of controls-dir|observations-dir
	EvalTime        string // evaluation clock, RFC 3339 with nanoseconds, UTC
}

// Hex returns the hex-encoded composite key. Used as the cache
// file basename and as the integrity check on load.
func (k Key) Hex() string {
	h := sha256.New()
	for _, field := range []string{
		k.StaveVersion,
		k.EvalVersion,
		k.ControlsDigest,
		k.InputHashesHash,
		k.ChainsDigest,
		k.ConfigDigest,
		k.SourcePaths,
		k.EvalTime,
	} {
		h.Write([]byte(field))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeControlsDigest produces a stable SHA-256 over the
// canonical JSON encoding of the controls slice, sorted by ID so
// the digest doesn't drift if the loader changes its enumeration
// order.
//
// Stable JSON: we sort the controls by ID and marshal each one with
// encoding/json (which already sorts map keys), then concatenate.
// Anything that mutates a control's predicate, severity, parameters,
// or applicable types flows into the bytes and rotates the digest.
//
// An error means the key would be incomplete: the caller must not use the
// cache. The same holds for the other Compute functions that return one.
func ComputeControlsDigest(controls []policy.ControlDefinition) (string, error) {
	idx := make([]int, len(controls))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		return cmp.Compare(controls[a].ID, controls[b].ID)
	})
	h := sha256.New()
	for _, i := range idx {
		// Marshal each control independently so a re-ordering
		// within the slice (without ID change) doesn't affect the
		// digest, but ANY field mutation does.
		b, err := json.Marshal(controls[i])
		if err != nil {
			return "", fmt.Errorf("digest control %s: %w", controls[i].ID, err)
		}
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeChainsDigest hashes the chain-definition slice in stable
// order. Any chain edit (controls list, threshold, severity)
// flows into the hash and rotates the cache key, so a chain-
// definition change cannot serve a stale risk-reasoning result.
func ComputeChainsDigest(chains []policy.ChainDefinition) (string, error) {
	if len(chains) == 0 {
		return "no-chains", nil
	}
	idx := make([]int, len(chains))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(a, b int) int {
		return cmp.Compare(chains[a].ID, chains[b].ID)
	})
	h := sha256.New()
	for _, i := range idx {
		b, err := json.Marshal(chains[i])
		if err != nil {
			return "", fmt.Errorf("digest chain %s: %w", chains[i].ID, err)
		}
		h.Write(b)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ConfigForDigest holds the assessment-configuration values that
// mutate the final report — SLA threshold, exemption rules, exception
// rules, acknowledgment rules. A config type whose rules are
// unexported needs a MarshalJSON; key_inputs_test.go enforces it.
//
// Inputs intentionally NOT in this digest:
//   - Clock: not part of this digest because Key.EvalTime carries
//     it; durations and --max-unsafe verdicts depend on it.
//   - Output writer, Hasher, Tracer: pure side-effect channels,
//     they don't shape the report.
//   - PredicateParser, PredicateEval: their behaviour is
//     transitively captured by ControlsDigest (a change to a
//     parser/eval implementation that produces different verdicts
//     would also require a controls-catalog rebuild that rotates
//     ControlsDigest). When that assumption breaks, bump
//     cacheFormatVersion.
type ConfigForDigest struct {
	SLAThreshold        string                       `json:"sla_threshold,omitempty"`
	ExemptionRules      *policy.ExemptionConfig      `json:"exemption_rules,omitempty"`
	ExceptionRules      *policy.ExceptionConfig      `json:"exception_rules,omitempty"`
	AcknowledgmentRules *policy.AcknowledgmentConfig `json:"acknowledgment_rules,omitempty"`
	BuildVersion        string                       `json:"build_version,omitempty"`
}

// ComputeConfigDigest hashes c. Fields and rule fields are written in
// struct order, and rules in file order, because the first match wins.
func ComputeConfigDigest(c ConfigForDigest) (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("digest assessment config: %w", err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// ComputeSourcePathsKey hashes the controls and observations source
// paths so two assessment runs with structurally identical inputs
// at different on-disk locations get distinct cache keys. The
// report embeds these paths in Run.ResolvedPaths; serving a cached
// report under a different path produces the wrong output.
//
// Empty input is fine — produces a stable empty-paths digest that
// older callers without this field continue to hash to. Going
// forward, every caller should pass the real values; the empty-
// digest constant is preserved only so an in-flight cache file from
// the previous schema version can be invalidated cleanly when the
// field is added to a key.
func ComputeSourcePathsKey(controlsDir, observationsDir string) string {
	h := sha256.New()
	h.Write([]byte(controlsDir))
	h.Write([]byte{0})
	h.Write([]byte(observationsDir))
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeGraphFindingsDigest hashes the name and content of every .csv
// file in the --graph-findings directory (Soufflé output), so a changed,
// added or removed relation file changes the cache key. An empty dir
// argument returns "" (flag unused). A missing directory hashes as empty.
func ComputeGraphFindingsDigest(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	h := sha256.New()
	h.Write([]byte(filepath.Clean(dir)))
	h.Write([]byte{0})
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if err != nil {
		return "", fmt.Errorf("read graph findings dir: %w", err)
	}
	for _, e := range entries { // os.ReadDir returns entries sorted by name
		if e.IsDir() || filepath.Ext(e.Name()) != ".csv" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // operator-supplied --graph-findings dir
		if err != nil {
			return "", fmt.Errorf("read graph findings file: %w", err)
		}
		h.Write([]byte(e.Name()))
		h.Write([]byte{0})
		h.Write(data)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeInputHashesKey returns the canonical key derived from an
// InputHashes value. Prefers Overall (the aggregate the loader
// already computes); if absent, hashes the per-file digests. No hashes
// at all is an error: every snapshot would share one key.
func ComputeInputHashesKey(h *evaluation.InputHashes) (string, error) {
	if h == nil || (h.Overall == "" && len(h.Files) == 0) {
		return "", errors.New("the observation loader returned no input hashes")
	}
	if h.Overall != "" {
		return string(h.Overall), nil
	}
	// Defensive: build a deterministic substitute from per-file
	// entries so we still produce A key (not the empty key) when
	// Overall is missing. Keys sorted so iteration order doesn't
	// affect the hash.
	paths := make([]evaluation.FilePath, 0, len(h.Files))
	for p := range h.Files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	hash := sha256.New()
	for _, p := range paths {
		hash.Write([]byte(p))
		hash.Write([]byte{0})
		hash.Write([]byte(h.Files[p]))
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Cache is the load/persist interface. Threadsafe; callers may
// share one Cache across goroutines.
type Cache struct {
	dir string
	mu  sync.Mutex // serialises atomic rename writes per-file

	maxBytes int64
}

// New constructs a Cache rooted at dir. Empty dir disables the
// cache entirely — Load returns (zero, false) and Persist is a
// no-op, so callers without a cache need no check of their own.
func New(dir string) *Cache {
	return &Cache{dir: dir, maxBytes: maxCacheBytes}
}

// Load returns the cached report for the key, or false if missing /
// corrupted. Never returns an error: a missing or
// corrupted cache must never block evaluation. A corrupted entry
// is logged and treated as a miss; the caller runs the engine and
// the next Persist rewrites the file.
func (c *Cache) Load(k Key) (evaluation.ComplianceReport, bool) {
	if c == nil || c.dir == "" {
		return evaluation.ComplianceReport{}, false
	}
	data, err := os.ReadFile(c.path(k)) //nolint:gosec // path derived from operator cache dir
	if err != nil {
		return evaluation.ComplianceReport{}, false
	}
	var report evaluation.ComplianceReport
	storedKey, ok := decode(data, &report)
	if !ok {
		return evaluation.ComplianceReport{}, false
	}
	// Per-entry integrity check: the key embedded in the file must
	// match the key we just computed. A mismatch means the file
	// was edited, corrupted, or the file basename was renamed
	// independently of its contents — never serve the report.
	if storedKey != k.Hex() {
		return evaluation.ComplianceReport{}, false
	}
	return report, true
}

// Persist writes the report under the key. Atomic rename so a
// concurrent reader sees either no file or the full file; never a
// torn write. Then the oldest reports go, until the rest fits the limit.
func (c *Cache) Persist(k Key, report *evaluation.ComplianceReport) error {
	if c == nil || c.dir == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(c.dir, 0o750); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}
	buf, err := encode(k.Hex(), report)
	if err != nil {
		return fmt.Errorf("encode cache entry: %w", err)
	}
	tmp, err := os.CreateTemp(c.dir, ".assess-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp cache file: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(buf); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write cache: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsync cache: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close cache: %w", err)
	}
	if err := os.Rename(tmpPath, c.path(k)); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename cache: %w", err)
	}
	return c.prune()
}

// cacheFile matches a report, and the temporary file of a run that was
// interrupted. A caller's folder may hold other files, which stay.
var cacheFile = regexp.MustCompile(`^([0-9a-f]{64}\.json|\.assess-.*\.tmp)$`)

// prune removes the oldest reports until the rest takes at most maxBytes.
func (c *Cache) prune() error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return fmt.Errorf("list cache: %w", err)
	}
	var files []os.FileInfo
	var total int64
	for _, e := range entries {
		if !cacheFile.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // another run removed it
		}
		if err != nil {
			return fmt.Errorf("list cache: %w", err)
		}
		files = append(files, info)
		total += info.Size()
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, f := range files {
		if total <= c.maxBytes {
			break
		}
		if err := os.Remove(filepath.Join(c.dir, f.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove old report: %w", err)
		}
		total -= f.Size()
	}
	return nil
}

func (c *Cache) path(k Key) string {
	return filepath.Join(c.dir, k.Hex()+".json")
}

// Wire format:
//   [4-byte magic 'STVA'][4-byte format version (LE uint32)]
//   [4-byte key-hex-length (LE uint32)][key-hex bytes]
//   [4-byte report-json-length (LE uint32)][report-json bytes]
//   [4-byte metadata-json-length (LE uint32)][metadata-json bytes]
//   [4-byte misconfig-json-length (LE uint32)][misconfig-json bytes]
//
// The key-hex prefix lets the loader fail FAST on a stale or
// tampered cache file before trying to decode the report body.
//
// Metadata is encoded as its own trailing segment because
// ComplianceReport.Metadata is json:"-" — it is excluded from the
// report's own wire contract and would otherwise vanish across the
// cache's JSON round-trip, silently dropping the output extensions
// block on a cache hit.

func encode(keyHex string, report *evaluation.ComplianceReport) ([]byte, error) {
	body, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	meta, err := json.Marshal(newReportExtra(report))
	if err != nil {
		return nil, err
	}
	misc, err := json.Marshal(misconfigExtras(report))
	if err != nil {
		return nil, err
	}
	if !fitsUint32(len(keyHex)) || !fitsUint32(len(body)) || !fitsUint32(len(meta)) || !fitsUint32(len(misc)) {
		return nil, errors.New("cache entry exceeds uint32 length prefix")
	}
	var buf []byte
	buf = append(buf, []byte(cacheMagic)...)
	buf = appendUint32(buf, cacheFormatVersion)
	buf = appendUint32(buf, uint32(len(keyHex))) //nolint:gosec // guarded by fitsUint32
	buf = append(buf, keyHex...)
	buf = appendUint32(buf, uint32(len(body))) //nolint:gosec // guarded by fitsUint32
	buf = append(buf, body...)
	buf = appendUint32(buf, uint32(len(meta))) //nolint:gosec // guarded by fitsUint32
	buf = append(buf, meta...)
	buf = appendUint32(buf, uint32(len(misc))) //nolint:gosec // guarded by fitsUint32
	buf = append(buf, misc...)
	return buf, nil
}

func decode(data []byte, report *evaluation.ComplianceReport) (string, bool) {
	if len(data) < len(cacheMagic)+4 {
		return "", false
	}
	if string(data[:len(cacheMagic)]) != cacheMagic {
		return "", false
	}
	pos := len(cacheMagic)
	formatVer := binary.LittleEndian.Uint32(data[pos:])
	pos += 4
	if formatVer != cacheFormatVersion {
		return "", false
	}
	if pos+4 > len(data) {
		return "", false
	}
	keyLen := binary.LittleEndian.Uint32(data[pos:])
	pos += 4
	// Bounds checks use uint64 arithmetic so a keyLen/bodyLen >= 2^31
	// (crafted or corrupt cache file) cannot wrap int() negative on
	// 32-bit builds and slip past the guard into a panicking slice. The
	// encode path guards with fitsUint32; this is the symmetric decode
	// guard.
	if uint64(pos)+uint64(keyLen) > uint64(len(data)) { //nolint:gosec // pos and len(data) are non-negative byte offsets; uint64 widening only
		return "", false
	}
	keyHex := string(data[pos : pos+int(keyLen)])
	pos += int(keyLen)
	if pos+4 > len(data) {
		return "", false
	}
	bodyLen := binary.LittleEndian.Uint32(data[pos:])
	pos += 4
	if uint64(pos)+uint64(bodyLen) > uint64(len(data)) { //nolint:gosec // pos and len(data) are non-negative byte offsets; uint64 widening only
		return "", false
	}
	if err := json.Unmarshal(data[pos:pos+int(bodyLen)], report); err != nil {
		return "", false
	}
	pos += int(bodyLen)
	// Metadata segment: json:"-" excludes it from the report body, so
	// it is carried separately and re-attached here. A v2 entry always
	// has it; the format-version guard above rejects v1 files before
	// reaching this point.
	if pos+4 > len(data) {
		return "", false
	}
	metaLen := binary.LittleEndian.Uint32(data[pos:])
	pos += 4
	if uint64(pos)+uint64(metaLen) > uint64(len(data)) { //nolint:gosec // pos and len(data) are non-negative byte offsets; uint64 widening only
		return "", false
	}
	var extra reportExtra
	if err := json.Unmarshal(data[pos:pos+int(metaLen)], &extra); err != nil || !extra.apply(report) {
		return "", false
	}
	pos += int(metaLen)
	if pos+4 > len(data) {
		return "", false
	}
	miscLen := binary.LittleEndian.Uint32(data[pos:])
	pos += 4
	if uint64(pos)+uint64(miscLen) > uint64(len(data)) { //nolint:gosec // pos and len(data) are non-negative byte offsets; uint64 widening only
		return "", false
	}
	var extras [][]misconfigExtra
	if err := json.Unmarshal(data[pos:pos+int(miscLen)], &extras); err != nil {
		return "", false
	}
	if !applyMisconfigExtras(report, extras) {
		return "", false
	}
	return keyHex, true
}

// reportExtra carries the json:"-" fields of the report and its chains.
type reportExtra struct {
	Metadata         evaluation.Metadata
	WithinLimit      findings.ThresholdItems
	UndecidedMarkers []evaluation.Finding
	ChainAssets      [][]asset.ID // one list per chain finding
	ValueTypes       map[int]any  // index in values -> lostTypes
}

func newReportExtra(r *evaluation.ComplianceReport) reportExtra {
	e := reportExtra{Metadata: r.Metadata, WithinLimit: r.WithinLimit, UndecidedMarkers: r.UndecidedMarkers}
	for i := range r.ChainFindings {
		e.ChainAssets = append(e.ChainAssets, r.ChainFindings[i].Assets)
	}
	e.ValueTypes = map[int]any{}
	for i, v := range values(r) {
		if t := lostTypes(*v); t != nil {
			e.ValueTypes[i] = t
		}
	}
	return e
}

// apply writes the fields back onto the decoded report. It returns false when
// the chains do not match (treat as a miss).
func (e reportExtra) apply(r *evaluation.ComplianceReport) bool {
	if len(e.ChainAssets) != len(r.ChainFindings) {
		return false
	}
	r.Metadata, r.WithinLimit, r.UndecidedMarkers = e.Metadata, e.WithinLimit, e.UndecidedMarkers
	for i := range r.ChainFindings {
		r.ChainFindings[i].Assets = e.ChainAssets[i]
	}
	all := values(r)
	for i, t := range e.ValueTypes {
		if i < 0 || i >= len(all) {
			return false
		}
		*all[i] = restoreTypes(*all[i], t)
	}
	return true
}

// misconfigExtra carries the json:"-" fields of one misconfiguration.
type misconfigExtra struct {
	Group    int             `json:"g,omitempty"`
	Category policy.Category `json:"c,omitempty"`
	Branches uint64          `json:"b,omitempty"`
}

func findingLists(r *evaluation.ComplianceReport) [][]evaluation.Finding {
	return [][]evaluation.Finding{r.Findings, r.IndeterminateFindings, r.MarkerFindings, r.UndecidedMarkers}
}

// misconfigurations lists those of each finding and check, in a fixed order
// shared by encode and decode.
func misconfigurations(r *evaluation.ComplianceReport) [][]policy.Misconfiguration {
	var out [][]policy.Misconfiguration
	for _, list := range findingLists(r) {
		for i := range list {
			out = append(out, list[i].Evidence.Misconfigurations)
		}
	}
	for i := range r.Checks {
		if e := r.Checks[i].Evidence; e != nil {
			out = append(out, e.Misconfigurations)
		}
	}
	return out
}

// misconfigExtras returns the DisjunctionID, Category and Branches of each
// misconfiguration.
func misconfigExtras(r *evaluation.ComplianceReport) [][]misconfigExtra {
	var out [][]misconfigExtra
	for _, ms := range misconfigurations(r) {
		row := make([]misconfigExtra, len(ms))
		for j := range ms {
			row[j] = misconfigExtra{Group: ms[j].DisjunctionID, Category: ms[j].Category, Branches: ms[j].Branches}
		}
		out = append(out, row)
	}
	return out
}

// applyMisconfigExtras writes the extras back onto the decoded report.
// It returns false when the shape does not match (treat as a miss).
func applyMisconfigExtras(r *evaluation.ComplianceReport, extras [][]misconfigExtra) bool {
	all := misconfigurations(r)
	if len(all) != len(extras) {
		return false
	}
	for n, ms := range all {
		if len(extras[n]) != len(ms) {
			return false
		}
		for j := range ms {
			ms[j].DisjunctionID = extras[n][j].Group
			ms[j].Category = extras[n][j].Category
			ms[j].Branches = extras[n][j].Branches
		}
	}
	return true
}

// Suppress unused warnings — the type is part of the public package
// API but the standard test fixtures don't currently reach for it
// from outside this file.
var _ kernel.Digest = kernel.Digest("")

func appendUint32(b []byte, v uint32) []byte {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	return append(b, tmp[:]...)
}

func fitsUint32(n int) bool {
	return n >= 0 && uint64(n) <= 0xffffffff
}

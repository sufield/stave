// Package sanitize provides deterministic sanitization of infrastructure
// identifiers from Stave CLI output. Same input always produces the same
// sanitized token.
package sanitize

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/platform/crypto"
)

// ARNPartition matches the start of an ARN in every AWS partition: aws,
// aws-us-gov, aws-cn, aws-iso-b and those that AWS adds.
const ARNPartition = `arn:aws[a-z0-9-]*:`

var messageARNRe = regexp.MustCompile(ARNPartition + `[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:(?:[^\s"'<>:]+:)*[^\s"'<>:]+`)

var messageAccountIDRe = regexp.MustCompile(`\b\d{12}\b`)

var messageIPv4Re = regexp.MustCompile(`(\bv?)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(\.\d+)?`)

// Compile-time check that Sanitizer implements kernel.Sanitizer.
var _ kernel.Sanitizer = (*Sanitizer)(nil)

// s3PrefixRe matches the part of an S3 ARN that stays visible. Only the
// bucket and the object key after it are replaced with tokens.
var s3PrefixRe = regexp.MustCompile(`^` + ARNPartition + `s3:::`)

// Sanitizer applies deterministic sanitization to identifiers and paths.
// The zero value is usable: IDs are not sanitized and paths are stripped
// to basenames (PathBase).
type Sanitizer struct {
	sanitizeIDs bool
	pathMode    PathMode
	// tokenKey keys every token (HMAC), so a token cannot be
	// recomputed from a guessed name. Nil means the per-process key.
	tokenKey []byte
	// words matches what the user typed, see WithWords.
	words *regexp.Regexp
	// names holds the asset IDs and names given to AddNames.
	names map[string]struct{}
}

// AddNames records the IDs and names of the assets and identities in
// snapshots, for IsName. Call it before the output is sanitized.
func (s *Sanitizer) AddNames(snapshots ...asset.Snapshot) {
	if !s.sanitizeIDs {
		return
	}
	if s.names == nil {
		s.names = map[string]struct{}{}
	}
	for _, snap := range snapshots {
		for _, a := range snap.Assets {
			s.addNames(a.ID, a.Properties)
		}
		for _, id := range snap.Identities {
			s.addNames(id.ID, id.Properties)
		}
	}
}

func (s *Sanitizer) addNames(id asset.ID, properties map[string]any) {
	names := []any{string(id), idName(string(id)), properties["external_id"], properties["name"]}
	for _, v := range properties { // properties.storage.name and the like
		if section, ok := v.(map[string]any); ok {
			names = append(names, section["name"])
		}
	}
	for _, n := range names {
		if name, ok := n.(string); ok && name != "" {
			s.names[name] = struct{}{}
		}
	}
}

// IsName reports whether v is an ID or name recorded by AddNames.
func (s *Sanitizer) IsName(v string) bool {
	if s == nil {
		return false
	}
	_, ok := s.names[v]
	return ok
}

// token returns the replacement for v: "SANITIZED_" and a keyed token.
func (s *Sanitizer) token(v string) string {
	key := crypto.ProcessTokenKey()
	if s != nil && s.tokenKey != nil {
		key = s.tokenKey
	}
	return "SANITIZED_" + crypto.KeyedToken(key, v)
}

// New returns a Sanitizer configured via functional options.
// The zero value defaults are: IDs not sanitized, paths stripped to basenames.
func New(opts ...Option) *Sanitizer {
	s := &Sanitizer{}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// String implements fmt.Stringer for diagnostic output.
func (s *Sanitizer) String() string {
	if s == nil {
		return "Sanitizer(nil)"
	}
	mode := "base"
	if s.pathMode == PathFull {
		mode = "full"
	}
	return fmt.Sprintf("Sanitizer(ids=%t, path=%s)", s.sanitizeIDs, mode)
}

// MasksNames reports whether s replaces names, as under --sanitize.
func (s *Sanitizer) MasksNames() bool { return s != nil && s.sanitizeIDs }

// ID sanitizes a plain string identifier. Implements kernel.Sanitizer.
func (s *Sanitizer) ID(id string) string {
	if s == nil || !s.sanitizeIDs || id == "" {
		return id
	}
	return s.sanitizeRaw(id)
}

// Asset sanitizes an asset identifier.
func (s *Sanitizer) Asset(id asset.ID) asset.ID {
	if s == nil || !s.sanitizeIDs {
		return id
	}
	return asset.ID(s.sanitizeRaw(id.String()))
}

// Value sanitizes an arbitrary string value. Two distinct values produce
// two distinct deterministic tokens, so equality of redacted output still
// reflects equality of the original input.
func (s *Sanitizer) Value(v string) string {
	if s == nil || !s.sanitizeIDs || v == "" {
		return v
	}
	return s.token(v)
}

// Path sanitizes a file path according to the configured PathMode.
// PathFull returns the path as-is; PathBase (zero value) strips to basename.
func (s *Sanitizer) Path(p string) string {
	if s != nil && s.pathMode == PathFull {
		return p
	}
	return filepath.Base(p)
}

// sanitizeRaw applies prefix-aware sanitization to a raw identifier string.
// In an S3 ARN of any partition, the first path segment after the prefix is
// tokenised AND every subsequent path segment is independently tokenised.
// Path structure (segment count, separators) is preserved so debug output
// keeps "this was a 4-segment object key" but no segment carries the
// original content. Any other identifier becomes
// "SANITIZED_<token>".
//
// The earlier shape preserved the path tail verbatim — an S3 ARN like
// `arn:aws:s3:::bucket/customer/12345/secret.json` produced
// `arn:aws:s3:::SANITIZED_<bucket>/customer/12345/secret.json`,
// leaking customer / object-name fragments downstream consumers
// treat as opaque.
func (s *Sanitizer) sanitizeRaw(raw string) string {
	if raw == "" {
		return ""
	}
	prefix := s3PrefixRe.FindString(raw)
	if prefix == "" {
		return s.token(raw)
	}
	bucket, path, _ := strings.Cut(raw[len(prefix):], "/")
	scrubbed := prefix + s.token(bucket)
	if path != "" {
		// Tokenise each path segment independently so empty
		// segments (the "//" pattern in object keys) round-
		// trip as empty strings, preserving structure.
		parts := strings.Split(path, "/")
		for i, p := range parts {
			if p == "" {
				continue
			}
			parts[i] = s.token(p)
		}
		scrubbed += "/" + strings.Join(parts, "/")
	}
	return scrubbed
}

// --- Snapshot-level scrubbing ---

// Snapshot returns a copy of the snapshot with sensitive properties removed.
// Retains boolean fields needed for evaluation, removes raw policy/ACL/tag data.
func (s *Sanitizer) Snapshot(snap asset.Snapshot) asset.Snapshot {
	if s == nil {
		return snap
	}
	out := asset.Snapshot{
		SchemaVersion: snap.SchemaVersion,
		GeneratedBy:   snap.GeneratedBy,
		CapturedAt:    snap.CapturedAt,
		// Preserve provenance metadata. Source identifies which
		// extractor / connector produced the snapshot — operators
		// rely on it to trace which AWS account or vendor pipeline
		// surfaced a finding. The earlier shape silently dropped it,
		// so sanitised reports rendered with an empty source field
		// and downstream filters keyed on Source produced empty
		// results.
		Source:    snap.Source,
		Sanitized: true,

		Assets: make([]asset.Asset, len(snap.Assets))}
	for i, a := range snap.Assets {
		out.Assets[i] = s.scrubAsset(a)
	}
	if len(snap.Identities) > 0 {
		out.Identities = make([]asset.CloudIdentity, len(snap.Identities))
		for i, id := range snap.Identities {
			out.Identities[i] = s.scrubIdentity(id)
		}
	}
	if s.sanitizeIDs {
		r := s.newNameRedactor(snap)
		for i := range out.Assets {
			out.Assets[i].Properties = r.redactMap(out.Assets[i].Properties)
		}
		for i := range out.Identities {
			out.Identities[i].Properties = r.redactMap(out.Identities[i].Properties)
		}
	}
	return out
}

// minSubstringNameLen is the shortest name replaced inside longer
// strings. Shorter names are replaced only where a value equals them,
// so a two-letter name cannot rewrite unrelated text.
const minSubstringNameLen = 4

// nameRedactor replaces the names of the snapshot's own assets and
// identities wherever they appear in property keys or string values.
// The key profile only covers known key names, so a name under any
// other key (storage.name, a log target, user_name) would otherwise
// survive. Each name becomes the token the ID scrub gives it, so
// references between assets still match after sanitizing.
type nameRedactor struct {
	exact    map[string]string
	replacer *strings.Replacer
	token    func(string) string
}

func (s *Sanitizer) newNameRedactor(snap asset.Snapshot) nameRedactor {
	exact := map[string]string{}
	add := func(id asset.ID) {
		if name := idName(string(id)); name != "" {
			exact[name] = s.token(name)
		}
	}
	for _, a := range snap.Assets {
		add(a.ID)
	}
	for _, id := range snap.Identities {
		add(id.ID)
	}
	long := make([]string, 0, len(exact))
	for name := range exact {
		if len(name) >= minSubstringNameLen {
			long = append(long, name)
		}
	}
	// Longest first, so a name that contains another is replaced whole.
	slices.SortFunc(long, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	pairs := make([]string, 0, 2*len(long))
	for _, name := range long {
		pairs = append(pairs, name, exact[name])
	}
	return nameRedactor{exact: exact, replacer: strings.NewReplacer(pairs...), token: s.token}
}

// idName returns the resource name in an identifier: the part after the
// last ':' or '/', e.g. "acme" for arn:aws:s3:::acme and "jane" for
// arn:aws:iam::111122223333:user/jane.
func idName(id string) string {
	if i := strings.LastIndexAny(strings.TrimRight(id, "/"), ":/"); i >= 0 {
		return strings.TrimRight(id, "/")[i+1:]
	}
	return id
}

func (r nameRedactor) redactString(v string) string {
	if tok, ok := r.exact[v]; ok {
		return tok
	}
	return r.redactPatterns(r.replacer.Replace(v))
}

func (r nameRedactor) redactMap(props map[string]any) map[string]any {
	if props == nil {
		return nil
	}
	out := make(map[string]any, len(props))
	for k, v := range props {
		if str, ok := v.(string); ok && str != "" && !strings.HasPrefix(str, tokenPrefix) {
			if _, ref := referenceKeys[k]; ref {
				out[r.redactString(k)] = r.token(str)
				continue
			}
		}
		out[r.redactString(k)] = r.redactValue(v)
	}
	return out
}

func (r nameRedactor) redactValue(v any) any {
	switch t := v.(type) {
	case string:
		return r.redactString(t)
	case map[string]any:
		return r.redactMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = r.redactValue(item)
		}
		return out
	default:
		return v
	}
}

// ScrubMap returns a deep copy of a properties map with keys removed or
// sanitized according to the profile. Nested maps and lists are recursed
// so sensitive values nested inside list-shaped properties are still scrubbed.
func (s *Sanitizer) ScrubMap(props map[string]any, profile Profile) map[string]any {
	if s == nil {
		return props
	}
	return s.scrubMapInScope(props, profile, false)
}

// scrubMapInScope is the scope-tracking core of ScrubMap. The
// inSanitizedScope flag carries "we're descending under a key the
// profile already classified as Sanitize" through nested
// containers — so a map nested inside a list inside a Sanitize-
// flagged parent still has its scalar values redacted, instead of
// the scope being lost the first time scrubList hands a child map
// back to ScrubMap. The previous shape called ScrubMap directly
// from scrubList, dropping the flag at every list/map alternation.
func (s *Sanitizer) scrubMapInScope(props map[string]any, profile Profile, inSanitizedScope bool) map[string]any {
	if props == nil {
		return nil
	}
	out := make(map[string]any, len(props))
	for k, v := range props {
		if profile.ShouldRemove(k) {
			continue
		}
		// Either the caller's scope already classifies us, or this
		// key opens a new sanitized subtree. Both states route
		// through scrubValueWithProfile, which redacts every
		// scalar and recurses into containers without losing
		// scope.
		if s.isUnderSanitizedScope(inSanitizedScope, k, profile) {
			out[k] = s.scrubValueWithProfile(v, profile)
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			out[k] = s.scrubMapInScope(nested, profile, inSanitizedScope)
			continue
		}
		if list, ok := v.([]any); ok {
			// Neutral-parent path: scalars preserved.
			out[k] = s.scrubList(list, profile, inSanitizedScope)
			continue
		}
		out[k] = v
	}
	return out
}

// isUnderSanitizedScope reports whether the current container
// position should treat every non-removed value as opaque and
// route it through scrubValueWithProfile. True when either the
// caller is already inside a Sanitize-flagged subtree (the flag
// propagated through scrubList / scrubMapInScope) or this key
// itself is classified Sanitize by the profile. Encapsulates the
// "redaction mode" decision so the loop body reads as one
// declarative branch rather than a stack of mechanical checks.
func (s *Sanitizer) isUnderSanitizedScope(inScope bool, key string, profile Profile) bool {
	return inScope || profile.ShouldSanitize(key)
}

// scrubList recurses into list elements, scrubbing nested maps/lists
// with the same profile.
//
// When inSanitizedScope is false (the default — the caller hit a
// neutral parent key), scalar elements are preserved as-is because
// the profile is keyed by map property name and does not classify
// list elements directly. When inSanitizedScope is true (the caller
// reached this list via a Sanitize-flagged parent key), scalar
// strings are replaced with their per-value scrub form so a list
// of secret tokens does not leak through just because the values
// happen to be string scalars rather than nested maps.
func (s *Sanitizer) scrubList(list []any, profile Profile, inSanitizedScope bool) []any {
	if list == nil {
		return nil
	}
	out := make([]any, len(list))
	for i, item := range list {
		switch v := item.(type) {
		case map[string]any:
			// Pass the current scope through so a map element
			// inside a sanitized list still has its scalars
			// redacted. The previous shape called ScrubMap, which
			// reset the scope to false at every map boundary.
			out[i] = s.scrubMapInScope(v, profile, inSanitizedScope)
		case []any:
			out[i] = s.scrubList(v, profile, inSanitizedScope)
		case string:
			if inSanitizedScope && v != "" {
				out[i] = s.token(v)
			} else {
				out[i] = item
			}
		default:
			out[i] = item
		}
	}
	return out
}

func (s *Sanitizer) scrubAsset(a asset.Asset) asset.Asset {
	// Match the public-method nil-receiver pattern (ID, Asset,
	// Value, Path, Snapshot all fail-open on nil). The unexported
	// scrubAsset is only reached today via Snapshot, which already
	// guards, but a future caller plumbing a nil sanitiser through
	// must not panic mid-snapshot.
	if s == nil {
		return a
	}
	return asset.Asset{
		ID:         asset.ID(s.ID(string(a.ID))),
		Type:       a.Type,
		Vendor:     a.Vendor,
		Source:     s.scrubSource(a.Source),
		Properties: s.ScrubMap(a.Properties, AssetProfile()),
	}
}

func (s *Sanitizer) scrubIdentity(id asset.CloudIdentity) asset.CloudIdentity {
	// Symmetric nil-receiver guard with scrubAsset.
	if s == nil {
		return id
	}
	return asset.CloudIdentity{
		ID:         asset.ID(s.ID(string(id.ID))),
		Type:       id.Type,
		Vendor:     id.Vendor,
		Source:     s.scrubSource(id.Source),
		Properties: s.ScrubMap(id.Properties, IdentityProfile()),
	}
}

func (s *Sanitizer) scrubSource(src *asset.SourceRef) *asset.SourceRef {
	if src == nil {
		return nil
	}
	return &asset.SourceRef{
		File: s.Path(src.File),
		Line: src.Line,
	}
}

// scrubValueWithProfile redacts a property's value while preserving
// its underlying type so downstream JSON consumers see the same
// shape they would for an unredacted property. String values are
// deterministically hashed; numeric and boolean primitives are
// zeroed. Containers recurse with the same Profile so nested Remove
// rules apply through every layer — including beneath a
// Sanitize-flagged parent, which the earlier "swap to scrubValue
// for the empty-profile path" version silently bypassed.
//
// Profile-driven scrubbing is independent of the sanitizeIDs flag:
// by the time this runs, ScrubMap has already determined the key is
// in the profile's Sanitize set, so the value is always redacted —
// a zero-value Sanitizer (sanitizeIDs=false) still strips values
// whose property names are profile-classified as sensitive.
func (s *Sanitizer) scrubValueWithProfile(v any, profile Profile) any {
	switch val := v.(type) {
	case nil:
		return nil
	case string:
		if val == "" {
			return val
		}
		return s.token(val)
	case bool:
		// Booleans are returned UNCHANGED. Booleans are never
		// sensitive on their own — `enabled: true` does not leak a
		// secret the way a string identifier might — and the
		// previous "scrub to false" path silently flipped control
		// verdicts when sanitized output was re-ingested (a `true`
		// became `false` and a `block_public_acls` finding turned
		// passing). Schema typing also stays intact: bool fields
		// declared in out.v0.1.json keep their declared type
		// regardless of the SanitizeIDs flag.
		//
		// If a future use case needs to distinguish "redacted" from
		// "really false", set the parent map key to a Sanitize-
		// flagged path so the value is removed entirely (the
		// neutral-key recursion above redacts every primitive
		// child of a Sanitize parent).
		return val
	case int:
		return 0
	case int8:
		return int8(0)
	case int16:
		return int16(0)
	case int32:
		return int32(0)
	case int64:
		return int64(0)
	case uint:
		return uint(0)
	case uint8:
		return uint8(0)
	case uint16:
		return uint16(0)
	case uint32:
		return uint32(0)
	case uint64:
		return uint64(0)
	case float32:
		return float32(0)
	case float64:
		return float64(0)
	case json.Number:
		// "0.0" rather than "0" so a downstream schema validator
		// expecting a float type still accepts the redacted value.
		// json.Number("0") parses as integer-shaped; some validators
		// reject it where the schema declares "number" with a
		// fractional shape.
		return json.Number("0.0")
	case time.Time:
		// Zero time so the redacted JSON keeps its declared type.
		// Scrubbing a timestamp to a string sentinel would fail
		// schema validation on consumers expecting RFC3339.
		return time.Time{}
	case json.RawMessage:
		// Raw JSON byte slice. Replace with a JSON null so consumers
		// that re-encode get a structurally-valid placeholder, not
		// a malformed payload.
		return json.RawMessage("null")
	case []any:
		// scrubValueWithProfile fires when a Sanitize-flagged parent
		// reached a list value, so propagate inSanitizedScope=true
		// to scrubList. That way scalar strings in the list — which
		// scrubList's neutral path leaves alone — get the same
		// per-value scrub treatment that nested maps would get.
		return s.scrubList(val, profile, true)
	case map[string]any:
		// scrubValueWithProfile is only called from a Sanitize-flagged
		// parent (ScrubMap routes there) — every primitive child must
		// be redacted, even under a neutrally-named key, otherwise a
		// sensitive scalar reachable through `aws.tags.email` would
		// leak verbatim because "email" isn't itself in the profile's
		// Sanitize set. The earlier "preserve primitives as-is" path
		// dropped exactly that protection.
		out := make(map[string]any, len(val))
		for k, sub := range val {
			if profile.ShouldRemove(k) {
				continue
			}
			// Inside a Sanitize-flagged scope every value is scrubbed
			// regardless of whether the key itself is classified.
			// scrubValueWithProfile (this function) recursively
			// applies the same rule.
			out[k] = s.scrubValueWithProfile(sub, profile)
		}
		return out
	default:
		// Reached when a leaf value's Go type isn't covered by the
		// switch above. Numbers, booleans, time stamps, and JSON
		// raw messages have dedicated cases; arriving here means a
		// new type leaked into the activation map (a custom struct
		// from a producer, a typed alias, etc.).
		//
		// Return a TYPE-PRESERVING zero via reflection. Earlier this
		// branch returned the string "SANITIZED_UNKNOWN_TYPE", which
		// flipped the slot's JSON type and broke downstream type
		// assertions in consumers that expected the producer-declared
		// shape. Reflection is the only way to get the right zero
		// without enumerating every possible Go type. We still log
		// so the schema-drift surfaces during triage.
		slog.Warn("sanitize: unknown leaf type, returning type-preserving zero value",
			"go_type", fmt.Sprintf("%T", v))
		rv := reflect.ValueOf(v)
		if !rv.IsValid() {
			return nil
		}
		// Wrap reflect.Zero in recover: certain unexported / opaque
		// types (interface satisfied by an internal struct,
		// reflect-unexported channel types from foreign packages)
		// can panic during Type() / Zero() construction. The
		// scrubber must NEVER bring down the assessment pipeline
		// for an unscrubbable leaf — fall back to nil + a debug
		// log so the producer is visible without crashing the
		// command.
		return safeReflectZero(rv)
	}
}

// safeReflectZero returns a type-preserving zero value, or nil when
// reflection panics. A non-empty recover reason is logged so the
// schema-drift signal still reaches operators without crashing the
// scrubber.
func safeReflectZero(rv reflect.Value) (out any) {
	defer func() {
		if r := recover(); r != nil {
			slog.Debug("sanitize: reflect.Zero panicked on unsupported type; falling back to nil",
				"recover", fmt.Sprint(r),
				"kind", rv.Kind().String())
			out = nil
		}
	}()
	return reflect.Zero(rv.Type()).Interface()
}

func scrubIPv4(s string) string {
	return messageIPv4Re.ReplaceAllStringFunc(s, func(m string) string {
		groups := messageIPv4Re.FindStringSubmatch(m)
		if len(groups) < 4 {
			return m
		}
		if groups[1] == "v" || groups[3] != "" {
			return m
		}
		for octet := range strings.SplitSeq(groups[2], ".") {
			n, err := strconv.Atoi(octet)
			if err != nil || n > 255 {
				return m
			}
		}
		return groups[1] + "[REDACTED]" + groups[3]
	})
}

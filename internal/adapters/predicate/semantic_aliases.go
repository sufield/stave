// Package predicate provides named shorthand predicates for common S3
// security conditions. Instead of writing verbose field-level predicate
// rules in every control, authors reference a semantic alias like
// "s3.is_public_readable" and the engine expands it into the full
// UnsafePredicate (e.g. checking public_read, read_via_identity,
// and read_via_resource).
//
// The registry is immutable at runtime: ValidateAliases checks every entry
// and Resolve returns a deep copy so callers cannot mutate the backing data.
package predicate

import (
	"errors"
	"fmt"
	"slices"

	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/predicate"
	"github.com/sufield/stave/internal/util/suggest"
)

// ── Alias Name Constants ──────────────────────────────────

// Semantic alias names for S3 security predicates.
const (
	S3IsPublicReadable               = "s3.is_public_readable"
	S3IsPublicWritable               = "s3.is_public_writable"
	S3IsPublicListable               = "s3.is_public_listable"
	S3LatentPublicRead               = "s3.latent_public_read"
	S3LatentPublicList               = "s3.latent_public_list"
	S3AuthenticatedUsersRead         = "s3.authenticated_users_read"
	S3AuthenticatedUsersWrite        = "s3.authenticated_users_write"
	S3ACLWritable                    = "s3.acl_writable"
	S3ACLReadableByPublic            = "s3.acl_readable_by_public"
	S3HasFullControlGrant            = "s3.has_full_control_grant"
	S3EncryptionAtRestDisabled       = "s3.encryption_at_rest_disabled"
	S3EncryptionInTransitNotEnforced = "s3.encryption_in_transit_not_enforced"
	S3NotUsingKMSCMK                 = "s3.not_using_kms_cmk"
	S3LoggingDisabled                = "s3.logging_disabled"
	S3VersioningDisabled             = "s3.versioning_disabled"
	S3MFADeleteDisabled              = "s3.mfa_delete_disabled"
	S3PublicAccessBlockDisabled      = "s3.public_access_block_disabled"
	S3ObjectLockDisabled             = "s3.object_lock_disabled"
	S3ObjectLockNotComplianceMode    = "s3.object_lock_not_compliance_mode"
)

// ── Categories ────────────────────────────────────────────

// Alias categories for grouping predicates in the inspector output.
const (
	CategoryPublicExposure      = "Public Exposure"
	CategoryLatentExposure      = "Latent Exposure"
	CategoryAuthenticatedAccess = "Authenticated Access"
	CategoryAdminGrants         = "Admin Grants"
	CategoryEncryption          = "Encryption"
	CategoryLogging             = "Logging"
	CategoryVersioning          = "Versioning"
	CategoryControls            = "Controls"
	CategoryObjectLock          = "Object Lock"
)

// ── Alias Entry ──────────────────────────────────────────

// AliasEntry bundles a predicate with human-readable metadata.
type AliasEntry struct {
	Predicate   policy.UnsafePredicate
	Description string
	Category    string
	Service     string // Phase 4.1: service grouping key
}

// ── Error Type ────────────────────────────────────────────

// UnknownAliasError is returned when an alias cannot be resolved.
// If a close match exists, Suggestion is populated.
type UnknownAliasError struct {
	Name       string
	Suggestion string
}

func (e *UnknownAliasError) Error() string {
	if e.Suggestion != "" {
		return fmt.Sprintf("unknown alias %q; did you mean %q?", e.Name, e.Suggestion)
	}
	return fmt.Sprintf("unknown alias %q", e.Name)
}

// ── AliasRegistry ──────────────────────────────────────────────

// AliasRegistry is a multi-service alias registry. Aliases are grouped by
// service internally but maintain a flat naming convention (e.g.
// "s3.is_public_readable") for the public API.
type AliasRegistry struct {
	entries map[string]AliasEntry
}

// Resolve returns a deep copy of the expanded predicate for an alias.
func (r *AliasRegistry) Resolve(name string) (policy.UnsafePredicate, error) {
	entry, ok := r.entries[name]
	if !ok {
		return policy.UnsafePredicate{}, r.suggestError(name)
	}
	return clonePredicate(entry.Predicate), nil
}

// ListAliases returns alias names in sorted order. Pass "" for all
// aliases, or a category name to filter.
func (r *AliasRegistry) ListAliases(category string) []string {
	out := make([]string, 0, len(r.entries))
	for name, entry := range r.entries {
		if category == "" || entry.Category == category {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// AliasInfo provides metadata about a registered alias.
type AliasInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Service     string `json:"service"`
}

// ListAliasInfo returns full metadata for all aliases matching the
// category filter. Pass "" for all.
func (r *AliasRegistry) ListAliasInfo(category string) []AliasInfo {
	out := make([]AliasInfo, 0, len(r.entries))
	for name, entry := range r.entries {
		if category == "" || entry.Category == category {
			out = append(out, AliasInfo{
				Name:        name,
				Description: entry.Description,
				Category:    entry.Category,
				Service:     entry.Service,
			})
		}
	}
	slices.SortFunc(out, func(a, b AliasInfo) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return out
}

// AliasResolverFunc returns a policy.AliasResolver backed by this
// registry, suitable for WithAliasResolver in the control loader.
func (r *AliasRegistry) AliasResolverFunc() policy.AliasResolver {
	return func(name string) (policy.UnsafePredicate, bool) {
		pred, err := r.Resolve(name)
		return pred, err == nil
	}
}

// ── Default (built-in) registry ──────────────────────────────────────

var defaultAliasRegistry = newBuiltinAliasRegistry()

// DefaultAliasRegistry returns the built-in registry instance.
func DefaultAliasRegistry() *AliasRegistry { return defaultAliasRegistry }

// Resolve looks up an alias by name in the default built-in registry.
func Resolve(name string) (policy.UnsafePredicate, error) {
	return defaultAliasRegistry.Resolve(name)
}

// ListAliases returns alias names from the default registry. Pass ""
// for all aliases, or a category name to filter.
func ListAliases(category string) []string {
	return defaultAliasRegistry.ListAliases(category)
}

// ResolverFunc returns a policy.AliasResolver backed by the default
// built-in registry.
func ResolverFunc() policy.AliasResolver {
	return defaultAliasRegistry.AliasResolverFunc()
}

// ── Integrity check ───────────────────────────────────────

// ValidateAliases checks that all built-in alias entries have valid
// field paths and supported operators. Call this during bootstrap
// instead of relying on init()-time panics.
func ValidateAliases() error {
	var errs []error
	for name, entry := range defaultAliasRegistry.entries {
		if err := validateEntry(name, entry); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func validateEntry(name string, entry AliasEntry) error {
	var errs []error
	for i := range entry.Predicate.Any {
		rule := &entry.Predicate.Any[i]
		if err := validateRule(name, "any", i, *rule); err != nil {
			errs = append(errs, err)
		}
	}
	for i := range entry.Predicate.All {
		rule := &entry.Predicate.All[i]
		if err := validateRule(name, "all", i, *rule); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func validateRule(alias, block string, idx int, rule policy.PredicateRule) error {
	if !rule.Field.IsZero() {
		if rule.Field.String() == "" {
			return fmt.Errorf("alias %q: %s[%d] has empty FieldPath", alias, block, idx)
		}
		if !predicate.IsSupported(rule.Op) {
			return fmt.Errorf("alias %q: %s[%d] has unsupported operator %q", alias, block, idx, rule.Op)
		}
	}
	for i := range rule.Any {
		sub := &rule.Any[i]
		if err := validateRule(alias, fmt.Sprintf("%s[%d].any", block, idx), i, *sub); err != nil {
			return err
		}
	}
	for i := range rule.All {
		sub := &rule.All[i]
		if err := validateRule(alias, fmt.Sprintf("%s[%d].all", block, idx), i, *sub); err != nil {
			return err
		}
	}
	return nil
}

// ── Deep clone ────────────────────────────────────────────

func clonePredicate(in policy.UnsafePredicate) policy.UnsafePredicate {
	return policy.UnsafePredicate{
		Any: cloneRules(in.Any),
		All: cloneRules(in.All),
	}
}

func cloneRules(rules []policy.PredicateRule) []policy.PredicateRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]policy.PredicateRule, len(rules))
	for i := range rules {
		r := &rules[i]
		out[i] = cloneRule(*r)
	}
	return out
}

func cloneRule(r policy.PredicateRule) policy.PredicateRule {
	return policy.PredicateRule{
		Field:          r.Field,
		Op:             r.Op,
		Value:          r.Value,
		ValueFromParam: r.ValueFromParam,
		Any:            cloneRules(r.Any),
		All:            cloneRules(r.All),
	}
}

// ── Fuzzy suggestion ──────────────────────────────────────

func (r *AliasRegistry) suggestError(name string) *UnknownAliasError {
	best := ""
	bestDist := -1
	for candidate := range r.entries {
		d := suggest.Distance(name, candidate)
		// Ties go to the alphabetically first alias: r.entries is a
		// map, so without the tie-break the suggestion depended on
		// iteration order and changed across runs.
		if bestDist < 0 || d < bestDist || (d == bestDist && candidate < best) {
			bestDist = d
			best = candidate
		}
	}
	// Only suggest if edit distance is reasonable (≤40% of the longer string).
	suggestion := ""
	if bestDist >= 0 {
		maxLen := max(len(name), len(best))
		if maxLen > 0 && bestDist <= maxLen*2/5 {
			suggestion = best
		}
	}
	return &UnknownAliasError{Name: name, Suggestion: suggestion}
}

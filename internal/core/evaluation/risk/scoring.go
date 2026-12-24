package risk

import "strings"

// Permission is a bitmask representing generic resource capabilities.
type Permission uint32

// PermRead and related constants.
const (
	// PermRead constants.
	PermRead Permission = 1 << iota
	PermWrite
	PermList
	PermAdminRead
	PermAdminWrite
	PermDelete

	PermFullControl = PermRead | PermWrite | PermList | PermAdminRead | PermAdminWrite | PermDelete
)

// Has returns true only if ALL bits in the target are present in p.
func (p Permission) Has(target Permission) bool {
	return p&target == target
}

// Overlap returns true if ANY bits in the target are present in p.
func (p Permission) Overlap(target Permission) bool {
	return p&target != 0
}

// ResolveActions maps raw action strings to aggregate Permission bits
// using a PermissionResolver for vendor-specific lookups. Actions the
// resolver does not recognize contribute no bits — the previous shape
// returned the same Permission(0) for both "explicit no permission"
// and "unknown action," which prevented callers from logging the
// unknown-action case.
func ResolveActions(actions []string, resolver PermissionResolver) Permission {
	var total Permission
	for _, action := range actions {
		perm, ok := resolver.Resolve(action)
		if !ok {
			continue
		}
		total |= perm
		if total == PermFullControl {
			break
		}
	}
	return total
}

// PermissionResolver maps a single action string to its Permission bits.
// Implementations handle vendor-specific lookup (exact match, prefix,
// trie). The bool return distinguishes "action found but contributes
// no permission bits" from "action not recognized" — the latter is a
// signal that the input is using a vocabulary the resolver does not
// know about, and silent zero-return masks that.
type PermissionResolver interface {
	Resolve(action string) (Permission, bool)
}

// NormalizeActions lowercases and trims all action strings.
func NormalizeActions(actions []string) []string {
	out := make([]string, len(actions))
	for i, a := range actions {
		out[i] = toLowerTrim(a)
	}
	return out
}

func toLowerTrim(str string) string {
	trimmed := strings.TrimSpace(str)
	needsLower := false
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] >= 'A' && trimmed[i] <= 'Z' {
			needsLower = true
			break
		}
	}
	if needsLower {
		return strings.ToLower(trimmed)
	}
	return trimmed
}

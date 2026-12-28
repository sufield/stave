// Package sanitize centralizes output sanitization configuration.
package sanitize

// PathMode controls how file paths are rendered in user-facing output.
type PathMode string

const (
	// PathBase (zero value) renders only the basename of each path.
	PathBase PathMode = ""
	// PathFull renders paths as provided.
	PathFull PathMode = "full"
)

// String implements fmt.Stringer, returning "base" for the zero value.
func (m PathMode) String() string {
	if m == PathFull {
		return "full"
	}
	return "base"
}

// Option configures a Sanitizer during construction.
type Option func(*Sanitizer)

// WithPathMode sets the path rendering strategy.
func WithPathMode(m PathMode) Option {
	return func(s *Sanitizer) {
		s.pathMode = m
	}
}

// WithIDSanitization enables or disables asset identifier sanitization.
func WithIDSanitization(enabled bool) Option {
	return func(s *Sanitizer) {
		s.sanitizeIDs = enabled
	}
}

// WithTokenKey sets the secret key that tokens are made with. Snapshots
// sanitized with the same key get the same token for the same name, so a
// series sanitized one file at a time still lines up. Without it, a
// random key made once per process is used.
func WithTokenKey(key []byte) Option {
	return func(s *Sanitizer) {
		s.tokenKey = key
	}
}

// Policy bundles output sanitization settings.
// Constructed once from CLI flags and threaded through commands.
type Policy struct {
	// SanitizeIDs enables deterministic sanitization of asset identifiers,
	// matched property values, and source evidence in findings output.
	SanitizeIDs bool

	// PathMode controls rendering of file paths in reports.
	// Zero value (PathBase) strips directory prefixes; PathFull preserves them.
	PathMode PathMode

	// Words are masked in messages, see WithWords.
	Words []string
}

// NewSanitizer returns a sanitizer configured from the policy.
func (p Policy) NewSanitizer() *Sanitizer {
	return New(
		WithPathMode(p.PathMode),
		WithIDSanitization(p.SanitizeIDs),
		WithWords(p.Words),
	)
}

// Package env centralizes all STAVE_* environment variable names.
// Every Stave-specific env var should be referenced through this package
// so that renames are single-point and the full set is discoverable.
package env

import (
	"cmp"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Entry describes a single STAVE_* environment variable.
type Entry struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	Category     string `json:"category"`
	DefaultValue string `json:"default_value,omitempty"`
	// Flag is the flag that the variable stands for, without dashes. Every
	// command that has the flag reads the variable (cliflags.ApplyEnv).
	Flag string `json:"flag,omitempty"`
}

// Raw returns the variable as set, trimmed. Empty means not set.
func (e Entry) Raw() string { return strings.TrimSpace(os.Getenv(e.Name)) }

// ParseBool reads a yes/no value. Anything that isn't clearly one is an error.
func ParseBool(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "yes", "y", "on":
		return true, nil
	case "no", "n", "off":
		return false, nil
	}
	return strconv.ParseBool(v) //nolint:wrapcheck // the caller names the variable.
}

// Value returns the effective value: the environment variable if set,
// otherwise DefaultValue. Both sources are trimmed of surrounding
// whitespace so an entry declared as " text " in source matches the
// behaviour of an env var set to "text" — and to stay consistent
// with the trimming IsTrue applies to its own fallback path.
func (e Entry) Value() string {
	if val := strings.TrimSpace(os.Getenv(e.Name)); val != "" {
		return val
	}
	return strings.TrimSpace(e.DefaultValue)
}

// IsTrue returns true if the environment variable is set to a truthy
// value. It accepts all forms recognized by strconv.ParseBool: 1, t,
// T, TRUE, true, True, 0, f, F, FALSE, false, False. Unset or
// empty values fall back to parsing e.DefaultValue, so an Entry that
// declares a boolean default (e.g. DefaultValue: "true") behaves
// consistently whether the operator left the env unset or unset
// fresh after a previous override. Unparseable values still return
// false — over-rejecting an invalid env wins over inferring a
// dangerous truthy value from a typo.
func (e Entry) IsTrue() bool {
	v := strings.TrimSpace(os.Getenv(e.Name))
	if v == "" {
		v = strings.TrimSpace(e.DefaultValue)
	}
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}

// Configuration override env vars (user-facing).
var (
	CIFailurePolicy = Entry{
		Name:         "STAVE_CI_FAILURE_POLICY",
		Description:  "CI gate failure policy when --policy is not set",
		Category:     "config",
		DefaultValue: "fail_on_any_violation",
		Flag:         "policy",
	}
	DocsURL = Entry{
		Name:        "STAVE_DOCS_URL",
		Description: "Override documentation base URL for hints and error messages",
		Category:    "config",
	}
	IssuesURL = Entry{
		Name:         "STAVE_ISSUES_URL",
		Description:  "Override issue tracker URL for bug reports and error messages",
		Category:     "config",
		DefaultValue: "https://github.com/sufield/stave/issues",
	}
	Demo = Entry{
		Name:        "STAVE_DEMO",
		Description: "Suppress hints, tips, and next-step suggestions for demo/tutorial output",
		Category:    "config",
	}
	MaxUnsafe = Entry{
		Name:         "STAVE_MAX_UNSAFE",
		Description:  "Maximum allowed unsafe duration when --max-unsafe is not set",
		Category:     "config",
		DefaultValue: "168h",
		Flag:         "max-unsafe",
	}

	Format = Entry{
		Name:        "STAVE_FORMAT",
		Description: "Output format when --format is not set; each command accepts its own formats",
		Category:    "config",
		Flag:        "format",
	}
	Controls = Entry{
		Name:        "STAVE_CONTROLS",
		Description: "Control sources (comma-separated) when --controls is not set",
		Category:    "config",
		Flag:        "controls",
	}
	Observations = Entry{
		Name:        "STAVE_OBSERVATIONS",
		Description: "Observations directory when --observations is not set",
		Category:    "config",
		Flag:        "observations",
	}
	Quiet = Entry{
		Name:        "STAVE_QUIET",
		Description: "Suppress output (exit code only) when --quiet is not set",
		Category:    "config",
		Flag:        "quiet",
	}
	Sanitize = Entry{
		Name:        "STAVE_SANITIZE",
		Description: "Mask names (assets, ARNs, accounts) in the output when --sanitize is not set",
		Category:    "config",
		Flag:        "sanitize",
	}
	PathMode = Entry{
		Name:        "STAVE_PATH_MODE",
		Description: "Paths in the report, base or full, when --path-mode is not set",
		Category:    "config",
		Flag:        "path-mode",
	}
	AssessmentCache = Entry{
		Name:        "STAVE_ASSESSMENT_CACHE",
		Description: "Save each full report, with ARNs, in your cache folder and reuse it for the same inputs and --eval-time (set to 1)",
		Category:    "config",
	}
	EvalTime = Entry{
		Name:        "STAVE_EVAL_TIME",
		Description: "Evaluation time (RFC3339) when --eval-time is not set",
		Category:    "config",
		Flag:        "eval-time",
	}
)

// Developer/debug env vars.
var (
	Debug = Entry{
		Name:        "STAVE_DEBUG",
		Description: "Enable debug output (set to 1)",
		Category:    "debug",
	}
	DevValidateFindings = Entry{
		Name:        "STAVE_DEV_VALIDATE_FINDINGS",
		Description: "Enable finding contract validation (set to 1 or true)",
		Category:    "debug",
	}
)

// all is the registry of every STAVE_* variable. Order does not matter here;
// All() sorts the result programmatically.
var all = []Entry{
	AssessmentCache,
	CIFailurePolicy,
	Controls,
	Debug,
	DevValidateFindings,
	DocsURL,
	Demo,
	Format,
	IssuesURL,
	MaxUnsafe,
	EvalTime,
	Observations,
	PathMode,
	Quiet,
	Sanitize,
}

// All returns every registered STAVE_* variable in deterministic order:
// sorted by category then name. The returned slice is a fresh copy.
func All() []Entry {
	out := make([]Entry, len(all))
	copy(out, all)
	slices.SortFunc(out, func(a, b Entry) int {
		if c := cmp.Compare(a.Category, b.Category); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

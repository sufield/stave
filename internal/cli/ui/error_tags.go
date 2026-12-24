package ui

import (
	"errors"
	"regexp"
	"strings"
)

// RemediationHint captures actionable guidance for a known error condition.
type RemediationHint struct {
	Reason      string
	NextCommand string
	SearchQuery string
}

var nonQueryToken = regexp.MustCompile(`[^a-z0-9._-]+`)

var sentinelToHint = make(map[error]RemediationHint)

// Sentinel errors used to classify known CLI issues.
var (
	ErrHintControlsNotAccessible     = errors.New("hints: controls not accessible")
	ErrHintObservationsNotAccessible = errors.New("hints: observations not accessible")
	ErrHintInvalidMaxUnsafe          = errors.New("hints: invalid max-unsafe")
	ErrHintNoControls                = errors.New("hints: no controls")
	ErrHintNoSnapshots               = errors.New("hints: no snapshots")
	ErrHintSchemaValidation          = errors.New("hints: schema validation")
	ErrHintProjectContext            = errors.New("hints: project context resolution failed")
)

type hintRule struct {
	err      error
	patterns []string
	hint     RemediationHint
}

// hintRegistry maps sentinel errors to UI hints and fallback message patterns.
var hintRegistry = []hintRule{
	{
		err:      ErrHintControlsNotAccessible,
		patterns: []string{"--controls not accessible"},
		hint: RemediationHint{
			Reason:      "Control directory is missing or unreadable.",
			NextCommand: "stave apply --controls ./controls --observations ./observations",
			SearchQuery: "controls directory not accessible",
		},
	},
	{
		err:      ErrHintObservationsNotAccessible,
		patterns: []string{"--observations not accessible"},
		hint: RemediationHint{
			Reason:      "Observation snapshots are missing or unreadable.",
			NextCommand: "stave lint --controls ./controls --observations ./observations",
			SearchQuery: "observations directory not accessible",
		},
	},
	{
		err:      ErrHintInvalidMaxUnsafe,
		patterns: []string{"invalid --max-unsafe"},
		hint: RemediationHint{
			Reason:      "--max-unsafe value format is invalid.",
			NextCommand: "stave apply --controls ./controls --observations ./observations --max-unsafe 168h",
			SearchQuery: "max-unsafe duration format",
		},
	},
	{
		err:      ErrHintNoControls,
		patterns: []string{"no controls in", "no controls in"},
		hint: RemediationHint{
			Reason:      "No controls found.",
			NextCommand: "stave apply --observations ./observations",
			SearchQuery: "built-in control catalog",
		},
	},
	{
		err:      ErrHintNoSnapshots,
		patterns: []string{"no snapshots in"},
		hint: RemediationHint{
			Reason:      "No observation snapshots found for evaluation.",
			NextCommand: "stave lint --controls ./controls --observations ./observations",
			SearchQuery: "no observation snapshots",
		},
	},
	{
		err:      ErrHintSchemaValidation,
		patterns: []string{"schema validation failed"},
		hint: RemediationHint{
			Reason:      "Input files do not conform to schema.",
			NextCommand: "stave lint --controls ./controls --observations ./observations",
			SearchQuery: "validate schema validation failed",
		},
	},
	{
		err:      ErrHintProjectContext,
		patterns: []string{"resolve project context"},
		hint: RemediationHint{
			Reason:      "Could not resolve the project root or working directory.",
			SearchQuery: "config project context",
		},
	},
}

func init() {
	for i := range hintRegistry {
		entry := &hintRegistry[i]
		for j := range entry.patterns {
			entry.patterns[j] = strings.ToLower(entry.patterns[j])
		}
		if entry.err != nil {
			sentinelToHint[entry.err] = entry.hint
		}
	}
}

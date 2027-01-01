package evaluation

import (
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/core/kernel"
)

// Scope says which controls a run left out, and why. A report says nothing
// about them.
type Scope struct {
	Packs              []string           `json:"packs,omitempty"`
	Services           []string           `json:"services,omitempty"`
	ExcludedControls   []kernel.ControlID `json:"excluded_controls,omitempty"`
	ExcludedLifecycles []string           `json:"excluded_lifecycles,omitempty"`
	ControlIDPrefix    string             `json:"control_id_prefix,omitempty"`
	ControlsNotRun     int                `json:"controls_not_run"`
	// NotRun lists them. Only a comparison needs it, so a report has it with
	// --include-atomic.
	NotRun []kernel.ControlID `json:"not_run,omitempty"`
}

// String is one line for a person, or "" when every control ran.
func (s *Scope) String() string {
	if s == nil || s.ControlsNotRun == 0 {
		return ""
	}
	var why []string
	add := func(flag string, values []string) {
		const most = 5
		if n := len(values); n > most {
			values = append(values[:most:most], fmt.Sprintf("and %d more", n-most))
		}
		if len(values) > 0 {
			why = append(why, flag+" "+strings.Join(values, ", "))
		}
	}
	add("--pack", s.Packs)
	add("--services", s.Services)
	excluded := make([]string, len(s.ExcludedControls))
	for i, id := range s.ExcludedControls {
		excluded[i] = string(id)
	}
	add("--exclude-controls", excluded)
	add("--exclude-lifecycle", s.ExcludedLifecycles)
	if s.ControlIDPrefix != "" {
		why = append(why, "only IDs with the prefix "+s.ControlIDPrefix)
	}
	return fmt.Sprintf("%s didn't run (%s)", count(s.ControlsNotRun, "control"), strings.Join(why, "; "))
}

// Omitted counts the results that a filter flag, or the compound-only default,
// left out of a report.
type Omitted struct {
	Violations      int // active single-control findings
	Indeterminate   int // undecided results
	UncheckedChains int
}

// String is one line for a person, or "" when nothing was left out.
func (o Omitted) String() string {
	var parts []string
	if o.Violations > 0 {
		parts = append(parts, count(o.Violations, "violation"))
	}
	if o.Indeterminate > 0 {
		parts = append(parts, count(o.Indeterminate, "undecided result"))
	}
	if o.UncheckedChains > 0 {
		parts = append(parts, count(o.UncheckedChains, "unchecked chain"))
	}
	return strings.Join(parts, ", ")
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

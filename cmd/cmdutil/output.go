package cmdutil

import (
	"fmt"
	"io"
)

const maxWarnings = 2

// WriteWarnings prints up to maxWarnings warning strings to w.
// Remaining warnings are summarized with a count.
func WriteWarnings(w io.Writer, warnings []string) {
	for i, warn := range warnings {
		if i >= maxWarnings {
			fmt.Fprintf(w, "... %d more warnings (use --verbose to see all)\n", len(warnings)-maxWarnings)
			return
		}
		fmt.Fprintln(w, warn)
	}
}

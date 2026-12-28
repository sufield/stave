package cmdutil

import (
	"errors"
	"fmt"
	"io"

	ciops "github.com/sufield/stave/internal/cli/ops/ci"
)

// PrintUnproven says on w why a comparison without new findings is still not a
// pass, and returns the verdict unchanged.
func PrintUnproven(w io.Writer, verdict error) error {
	var unproven *ciops.UnprovenError
	if errors.As(verdict, &unproven) {
		fmt.Fprintln(w, unproven)
	}
	return verdict
}

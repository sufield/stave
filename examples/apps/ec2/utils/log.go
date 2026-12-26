package utils

import (
	"bytes"
	"io"
)

// ChainWarningFilter passes log lines on to Out, except Stave's warning that
// a chain names a control that does not exist, for a control outside Prefix.
type ChainWarningFilter struct {
	Out    io.Writer
	Prefix string
}

// Delete when Stave stops warning about controls that ControlIDPrefix itself left out: over 2,000 lines a run.
func (f ChainWarningFilter) Write(line []byte) (int, error) {
	if bytes.Contains(line, []byte(" WARN chain references non-existent control — will never fire for this ID chain=")) &&
		!bytes.Contains(line, []byte(" control="+f.Prefix)) {
		return len(line), nil
	}
	return f.Out.Write(line)
}

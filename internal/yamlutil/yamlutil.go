// Package yamlutil provides safe YAML value quoting and formatting.
package yamlutil

import (
	"fmt"
	"strings"
)

// Quote returns a safely double-quoted YAML scalar value.
// Escapes backslashes, double quotes, and the full C0 control range.
//
// The earlier shape only escaped \n / \r / \t, so other C0 controls
// (NUL, BEL, ESC, etc.) passed through verbatim. yaml.v3 rejects most
// of them on parse, so a serializer that emitted them produced
// output its own re-parser couldn't read. Walk every rune and emit
// either the recognized YAML short escape, an \xNN form for U+0000
// through U+007F, or \uNNNN for the rare BMP control characters
// outside that range.
func Quote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				// C0 control range, DEL, AND C1 control range —
				// escape via the YAML 1.2 four-digit Unicode escape
				// \uNNNN. The earlier shape skipped C1 (0x80-0x9F),
				// so embedded ANSI escape sequences and other
				// terminal control codes round-tripped verbatim;
				// yaml.v3 then refused to parse the output its own
				// serializer produced.
				fmt.Fprintf(&b, `\u%04x`, r)
				continue
			}
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

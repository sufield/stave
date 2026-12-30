package pack

import (
	"encoding/json"
	"fmt"
	"io"

	applyops "github.com/sufield/stave/internal/cli/ops/apply"
)

// Renderer is the format-dispatch interface for `stave plan --packs`. New formats add a
// concrete type and a case in NewRenderer.
type Renderer interface {
	Render(w io.Writer, payload any) error
}

// NewRenderer maps a format string to its Renderer. Unknown formats are an
// explicit input error at the factory (exit 2), not at each call site.
func NewRenderer(format string) (Renderer, error) {
	switch format {
	case "text", "":
		return textRenderer{}, nil
	case "json":
		return jsonRenderer{}, nil
	}
	return nil, fmt.Errorf("unknown format %q (valid: text, json)", format)
}

type jsonRenderer struct{}

func (jsonRenderer) Render(w io.Writer, payload any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(payload); err != nil {
		return fmt.Errorf("encode pack JSON: %w", err)
	}
	return nil
}

type textRenderer struct{}

func (textRenderer) Render(w io.Writer, payload any) error {
	switch v := payload.(type) {
	case []applyops.PackControls:
		fmt.Fprintln(w, "Available packs:")
		for _, l := range v {
			fmt.Fprintf(w, "  %-16s %s\n", l.Name, l.Title)
		}
	default:
		return fmt.Errorf("pack text renderer: unsupported payload %T", payload)
	}
	return nil
}

package plan

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Renderer is the format-dispatch interface for `stave plan`.
type Renderer interface {
	Render(w io.Writer, p preview) error
}

// NewRenderer maps a format string to its Renderer (unknown -> exit 2).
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

func (jsonRenderer) Render(w io.Writer, p preview) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(p); err != nil {
		return fmt.Errorf("encode plan JSON: %w", err)
	}
	return nil
}

type textRenderer struct{}

func (textRenderer) Render(w io.Writer, p preview) error {
	if p.HasPack() {
		fmt.Fprintf(w, "Plan for pack: %s\n\n", p.Pack)
	} else {
		fmt.Fprintf(w, "Plan for services: %s\n\n", strings.Join(p.Services, ", "))
	}
	fmt.Fprintf(w, "%-14s %-10s %-48s %-28s %s\n", "Service", "Severity", "Control", "Asset type", "Field")
	for _, c := range p.Controls {
		fmt.Fprintf(w, "%-14s %-10s %-48s %-28s %s\n", c.Service, c.Severity, c.ControlID, c.AssetType, c.Field)
	}
	fmt.Fprintf(w, "\nThis is a preview — no data collected, nothing evaluated.\n")
	fmt.Fprintf(w, "Next: `stave-collect discover --services %s` for the collection manifest.\n",
		strings.Join(p.Services, ","))
	return nil
}

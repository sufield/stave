package universals

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// EmitConfig selects the formulas, grounding map and assets for WriteSMT.
type EmitConfig struct {
	FormulaDir    string
	GroundingPath string // default: <FormulaDir>/grounding-map.yaml
	Assets        []asset
}

// WriteSMT writes one SMT-LIB document that checks every universal against
// the assets, for the user to pipe into any SMT-LIB solver (z3 -in, cvc5,
// yices-smt2). Stave never runs the solver.
//
// Each universal is one block: a header
//
//	(echo "U28 grounded=3")
//
// (grounded=0 is marked vacuous: there was nothing to check), then the
// formula with the snapshot's grounding inserted, whose own echo label and
// (check-sat) follow. Blocks are separated by (reset) so each formula keeps
// its own declarations; the per-formula (exit) is dropped and one (exit)
// ends the document. In every formula sat means the universal is violated
// and unsat means it holds.
func WriteSMT(w io.Writer, cfg EmitConfig) error {
	groundingPath := cfg.GroundingPath
	if groundingPath == "" {
		groundingPath = filepath.Join(cfg.FormulaDir, "grounding-map.yaml")
	}
	gm, err := LoadGroundingMap(groundingPath)
	if err != nil {
		return err
	}
	formulas, err := loadFormulas(cfg.FormulaDir)
	if err != nil {
		return err
	}
	if len(formulas) == 0 {
		return fmt.Errorf("no .smt2 formulas in %s", cfg.FormulaDir)
	}

	var b strings.Builder
	b.WriteString("; Stave universal checks. Pipe into an SMT-LIB solver, e.g. | z3 -in\n")
	b.WriteString("; Per block: sat = universal violated, unsat = universal holds.\n")
	for i, f := range formulas {
		ug, ok := gm.Universals[f.id]
		if !ok {
			return fmt.Errorf("no grounding map entry for %s in %s", f.id, groundingPath)
		}
		gs := GroundAssets(cfg.Assets, ug)
		if i > 0 {
			b.WriteString("(reset)\n")
		}
		label := fmt.Sprintf("%s grounded=%d", f.id, len(gs))
		if len(gs) == 0 {
			label += " (vacuous: no asset to check)"
		}
		fmt.Fprintf(&b, "(echo %q)\n", label)
		combined := insertGrounding(f.content, GenerateGrounding(ug.Sort, ug.Predicates, gs))
		b.WriteString(dropExit(combined))
	}
	b.WriteString("(exit)\n")
	_, err = io.WriteString(w, b.String())
	if err != nil {
		return fmt.Errorf("write smt: %w", err)
	}
	return nil
}

// dropExit removes (exit) commands so a formula can be followed by others.
func dropExit(formula string) string {
	lines := strings.Split(formula, "\n")
	out := lines[:0]
	for _, l := range lines {
		if strings.TrimSpace(l) == "(exit)" {
			continue
		}
		out = append(out, l)
	}
	s := strings.TrimRight(strings.Join(out, "\n"), "\n")
	return s + "\n"
}

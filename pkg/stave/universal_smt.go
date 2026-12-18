package stave

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/sufield/stave/internal/app/universals"
	"github.com/sufield/stave/internal/core/contracts"
)

// UniversalSMTConfig configures the universal checks that
// [ExportUniversalSMT] writes.
type UniversalSMTConfig struct {
	SnapshotsDir  string
	FormulaDir    string
	GroundingPath string // default: <FormulaDir>/grounding-map.yaml
}

// ExportUniversalSMT writes one SMT-LIB document that checks every universal
// statement against the snapshots, for piping into any SMT-LIB solver:
//
//	stave export smt --query universal -o ./obs | z3 -in
//
// See universals.WriteSMT for the block format. Stave starts no process.
func ExportUniversalSMT(_ context.Context, w io.Writer, cfg UniversalSMTConfig) error {
	assets, err := loadUniversalInputs(cfg)
	if err != nil {
		return err
	}
	if err := universals.WriteSMT(w, universals.EmitConfig{
		FormulaDir:    cfg.FormulaDir,
		GroundingPath: cfg.GroundingPath,
		Assets:        assets,
	}); err != nil {
		return contracts.NewFixableError(fmt.Errorf("export smt: %w", err),
			"Point --formulas at a directory of U<id>-*.smt2 files and --grounding-map at a grounding-map.yaml that has an entry for each (the shipped set is data/universals).",
			"Each universal needs its formula and its grounding entry; without both, the check cannot be written.")
	}
	return nil
}

func loadUniversalInputs(cfg UniversalSMTConfig) ([]universals.Asset, error) {
	if cfg.SnapshotsDir == "" {
		return nil, contracts.NewFixableError(errors.New("--observations is required"),
			"Pass -o <dir>, the directory that holds the snapshot JSON files.",
			"The universal checks are grounded in the assets those snapshots contain.")
	}
	if cfg.FormulaDir == "" {
		return nil, contracts.NewFixableError(errors.New("--formulas is required"),
			"Pass --formulas data/universals (the shipped set) or your own directory of .smt2 formulas.",
			"Stave has no embedded universal formulas; they are read from that directory.")
	}
	assets, err := universals.LoadAssetsFromDir(cfg.SnapshotsDir)
	if err != nil {
		return nil, contracts.NewFixableError(fmt.Errorf("load observations: %w", err),
			"Point -o at the leaf directory that contains the snapshot *.json files.",
			"The assets to check are read from those files; nothing could be loaded.")
	}
	return assets, nil
}

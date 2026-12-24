package stave

import (
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/kernel"
)

// Types behind the `stave-author controls` and `stave-author controls fmt` commands.
type (
	// ControlRepository loads control definitions from a directory.
	// Callers: outside this repository, in stave-author.
	ControlRepository = appcontracts.ControlRepository
	// AttackStage is a MITRE ATT&CK-aligned attack stage name.
	// Callers: outside this repository, in stave-author.
	AttackStage = kernel.AttackStage
)

//nolint:wrapcheck // thin facade pass-through; preserve the callee's error text

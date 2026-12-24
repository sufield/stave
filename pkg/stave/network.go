package stave

import (
	"errors"

	"github.com/sufield/stave/internal/core/network"
)

// NetworkEnumerateConfig configures SSH path enumeration.
// Callers: outside this repository, in stave-reason.
type NetworkEnumerateConfig struct {
	SnapshotsDir string
	Port         int
}

// NetworkProveConfig configures bastion routing proof.
// Callers: outside this repository, in stave-reason.
type NetworkProveConfig struct {
	SnapshotsDir string
	Property     string
	Port         int
}

// DefaultSSHPort is the default port for SSH reachability and safety properties.
// Callers: outside this repository, in stave-reason.
const DefaultSSHPort = network.DefaultSSHPort

// Network proof and enumeration result types.

// Network safety properties accepted by NetworkProve.

// Network proof verdicts (NetworkProofResult.Result).

func normalizePort(port int) int {
	if port <= 0 {
		return DefaultSSHPort
	}
	return port
}

// Validate checks that required fields are present in the enumerate configuration.
func (cfg NetworkEnumerateConfig) Validate() error {
	if cfg.SnapshotsDir == "" {
		return errors.New("network enumerate: --observations is required")
	}
	return nil
}

// NormalizedPort returns cfg.Port, or DefaultSSHPort if non-positive.
func (cfg NetworkEnumerateConfig) NormalizedPort() int {
	return normalizePort(cfg.Port)
}

// Validate checks that required fields are present in the prove configuration.
func (cfg NetworkProveConfig) Validate() error {
	if cfg.SnapshotsDir == "" {
		return errors.New("network prove: --observations is required")
	}
	return nil
}

// NormalizedPort returns cfg.Port, or DefaultSSHPort if non-positive.
func (cfg NetworkProveConfig) NormalizedPort() int {
	return normalizePort(cfg.Port)
}

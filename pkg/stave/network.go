package stave

import (
	"context"
	"errors"
	"fmt"

	"github.com/sufield/stave/internal/core/network"
	"github.com/sufield/stave/internal/platform/providers/aws"
)

// NetworkEnumerateConfig configures SSH path enumeration.
// Used by: stave-reason.
type NetworkEnumerateConfig struct {
	SnapshotsDir string
	Port         int
}

// NetworkProveConfig configures bastion routing proof.
// Used by: stave-reason.
type NetworkProveConfig struct {
	SnapshotsDir string
	Property     string
	Port         int
}

// DefaultSSHPort is the default port for SSH reachability and safety properties.
// Used by: stave-reason.
const DefaultSSHPort = network.DefaultSSHPort

// Network proof and enumeration result types.
type (
	// NetworkEnumerateResult is the result of SSH path enumeration.
	// Used by: stave-reason.
	NetworkEnumerateResult = network.EnumerateResult
	// NetworkSSHPath is one enumerated SSH path to a production host.
	// Used by: stave-reason.
	NetworkSSHPath = network.SSHPath
	// NetworkProofResult is the result of a network safety property proof.
	// Used by: stave-reason.
	NetworkProofResult = network.ProofResult
	// NetworkCounterexample is the witness for a violated property.
	// Used by: stave-reason.
	NetworkCounterexample = network.Counterexample
	// NetworkUnprotectedRoutePath is a route that bypasses a required firewall.
	// Used by: stave-reason.
	NetworkUnprotectedRoutePath = network.UnprotectedRoutePath
	// NetworkSecurityGroupIngressExposure is an SG rule exposing a host.
	// Used by: stave-reason.
	NetworkSecurityGroupIngressExposure = network.SecurityGroupIngressExposure
)

// Network safety properties accepted by NetworkProve.
const (
	NetworkPropertyBastionSSH        = network.PropertyBastionSSH        // Used by: stave-reason.
	NetworkPropertyProdDevIsolation  = network.PropertyProdDevIsolation  // Used by: stave-reason.
	NetworkPropertyDatabaseIsolation = network.PropertyDatabaseIsolation // Used by: stave-reason.
	NetworkPropertyFirewallMandatory = network.PropertyFirewallMandatory // Used by: stave-reason.
	NetworkPropertyTransitiveSSH     = network.PropertyTransitiveSSH     // Used by: stave-reason.
	NetworkPropertyTransitiveEgress  = network.PropertyTransitiveEgress  // Used by: stave-reason.
)

// Network proof verdicts (NetworkProofResult.Result).
const (
	NetworkVerdictUNSAT         = network.VerdictUNSAT
	NetworkVerdictSAT           = network.VerdictSAT           // Used by: stave-reason.
	NetworkVerdictEvidenceGated = network.VerdictEvidenceGated // Used by: stave-reason.
)

// NetworkSupportedProperties lists every property NetworkProve accepts.
// Used by: stave-reason.
var NetworkSupportedProperties = network.SupportedProperties

// IsSupportedNetworkProperty reports whether prop is a known safety property.
// Used by: stave-reason.
func IsSupportedNetworkProperty(prop string) bool { return network.IsSupportedProperty(prop) }

// FormatNetworkPort renders a port number for display.
// Used by: stave-reason.
func FormatNetworkPort(port int) string { return network.FormatPort(port) }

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

// NetworkEnumerate loads observations and enumerates all SSH paths to
// production hosts.
// Used by: stave-reason.
func NetworkEnumerate(ctx context.Context, cfg NetworkEnumerateConfig) (*NetworkEnumerateResult, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.Port = cfg.NormalizedPort()

	g, err := loadNetworkGraph(ctx, cfg.SnapshotsDir)
	if err != nil {
		return nil, fmt.Errorf("network enumerate: %w", err)
	}
	paths := g.EnumerateSSHPaths(cfg.Port)

	return network.NewEnumerateResult("production", cfg.Port, g.ProductionHostCount(), paths), nil
}

// NetworkProve loads observations and runs a network safety property proof.
// Used by: stave-reason.
func NetworkProve(ctx context.Context, cfg NetworkProveConfig) (*NetworkProofResult, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.Port = cfg.NormalizedPort()

	g, err := loadNetworkGraph(ctx, cfg.SnapshotsDir)
	if err != nil {
		return nil, fmt.Errorf("network prove: %w", err)
	}

	r, err := g.Prove(cfg.Property, cfg.Port)
	if err != nil {
		return nil, fmt.Errorf("network prove: %w", err)
	}
	return r, nil
}

func loadNetworkGraph(ctx context.Context, dir string) (*network.Graph, error) {
	snapshots, err := loadSnapshots(ctx, dir)
	if err != nil {
		return nil, err
	}
	// Library callers don't go through the CLI, which registers the
	// provider; Register is idempotent.
	aws.Register()
	g, err := network.BuildGraph(snapshots)
	if err != nil {
		return nil, fmt.Errorf("build network graph: %w", err)
	}
	return g, nil
}

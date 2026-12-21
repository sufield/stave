// Package acknowledgment loads acknowledgment config from YAML files.
package acknowledgment

import (
	"fmt"

	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/platform/fsutil"
	"go.yaml.in/yaml/v3"
)

type yamlAcknowledgmentConfig struct {
	Acknowledgments []policy.AcknowledgmentRule `yaml:"acknowledgments"`
}

// Load reads an acknowledgment config from a YAML file.
func Load(path string) (*policy.AcknowledgmentConfig, error) {
	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return nil, fmt.Errorf("reading acknowledgment file %q: %w", path, err)
	}

	var cfg yamlAcknowledgmentConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing acknowledgment YAML from %q: %w", path, err)
	}

	for i := range cfg.Acknowledgments {
		r := &cfg.Acknowledgments[i]
		if _, err := policy.ParseExpiryDate(r.ExpiryDate); err != nil {
			return nil, &appcontracts.FixableError{
				Err:    fmt.Errorf("acknowledgment %d (%s on %s): %w", i+1, r.ControlID, r.AssetID, err),
				Fix:    "Write expiry_date as YYYY-MM-DD, for example 2026-12-31, or remove it for an acknowledgment that never expires.",
				Reason: "Stave cannot tell when this acknowledgment expires, so it refuses to treat it as permanent.",
			}
		}
	}

	return policy.NewAcknowledgmentConfig(cfg.Acknowledgments), nil
}

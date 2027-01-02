// Package acknowledgment loads the acceptance file that `stave exempt`
// writes: acknowledgments, exceptions and asset exemptions.
package acknowledgment

import (
	"fmt"

	"github.com/sufield/stave/internal/core/asset"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/platform/fsutil"
	"go.yaml.in/yaml/v3"
)

// Acceptance is the parsed acceptance file. A nil config means the file
// has no entries of that kind.
type Acceptance struct {
	Acknowledgments *policy.AcknowledgmentConfig
	Exceptions      *policy.ExceptionConfig
	Exemptions      *policy.ExemptionConfig
}

type acceptanceFile struct {
	Acknowledgments []ackEntry       `yaml:"acknowledgments"`
	Exceptions      []exceptionEntry `yaml:"exceptions"`
	Exemptions      []exemptionEntry `yaml:"exemptions"`
}

type ackEntry struct {
	policy.AcknowledgmentRule `yaml:",inline"`
	Status                    string `yaml:"status"`
}

type exceptionEntry struct {
	ControlID  kernel.ControlID `yaml:"control_id"`
	AssetID    asset.ID         `yaml:"asset_id"`
	ExpiryDate string           `yaml:"expiry_date"`
	Reason     string           `yaml:"reason"`
}

type exemptionEntry struct {
	AssetPattern string `yaml:"asset_pattern"`
	Reason       string `yaml:"reason"`
}

// Load reads an acceptance file. Revoked or expired-status
// acknowledgments are skipped, so `stave exempt remove` takes effect.
func Load(path string) (Acceptance, error) {
	data, err := fsutil.ReadFileLimited(path)
	if err != nil {
		return Acceptance{}, appcontracts.NewFileError("read acceptance file", path, err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return Acceptance{}, appcontracts.NotAcceptance(path, err)
	}
	if err := appcontracts.CheckAcceptanceKeys(path, document); err != nil {
		return Acceptance{}, err
	}
	var f acceptanceFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return Acceptance{}, appcontracts.NotAcceptance(path, err)
	}

	var out Acceptance

	var acks []policy.AcknowledgmentRule
	for i := range f.Acknowledgments {
		e := &f.Acknowledgments[i]
		if e.Status != "" && e.Status != "active" {
			continue
		}
		if _, err := policy.ParseExpiryDate(e.ExpiryDate); err != nil {
			return Acceptance{}, &appcontracts.FixableError{
				Err:    fmt.Errorf("acknowledgment %d (%s on %s): %w", i+1, e.ControlID, e.AssetID, err),
				Fix:    "Write expiry_date as YYYY-MM-DD, for example 2026-12-31, or remove it for an acknowledgment that never expires.",
				Reason: "Stave cannot tell when this acknowledgment expires, so it refuses to treat it as permanent.",
			}
		}
		acks = append(acks, e.AcknowledgmentRule)
	}
	if len(acks) > 0 {
		out.Acknowledgments = policy.NewAcknowledgmentConfig(acks)
	}

	exceptions := make([]policy.ExceptionRule, 0, len(f.Exceptions))
	for i, e := range f.Exceptions {
		expires, err := policy.ParseExpiryDate(e.ExpiryDate)
		if err != nil {
			return Acceptance{}, &appcontracts.FixableError{
				Err:    fmt.Errorf("exception %d (%s on %s): %w", i+1, e.ControlID, e.AssetID, err),
				Fix:    "Write expiry_date as YYYY-MM-DD, for example 2026-12-31, or remove it for an exception that never expires.",
				Reason: "Stave cannot tell when this exception expires, so it refuses to treat it as permanent.",
			}
		}
		rule := policy.ExceptionRule{ControlID: e.ControlID, AssetID: e.AssetID, Reason: e.Reason, Expires: expires}
		if err := rule.Validate(); err != nil {
			return Acceptance{}, appcontracts.NewFixableError(fmt.Errorf("exception %d in %q: %w", i+1, path, err), "Correct this entry in the file.", "")
		}
		exceptions = append(exceptions, rule)
	}
	if len(exceptions) > 0 {
		out.Exceptions = policy.NewExceptionConfig(exceptions)
	}

	exemptions := make([]policy.ExemptionRule, 0, len(f.Exemptions))
	for i, e := range f.Exemptions {
		if e.AssetPattern == "" {
			return Acceptance{}, appcontracts.NewFixableError(fmt.Errorf("exemption %d in %q: asset_pattern is required", i+1, path), "Add asset_pattern to this entry, or delete the entry.", "")
		}
		exemptions = append(exemptions, policy.ExemptionRule{Pattern: e.AssetPattern, Reason: e.Reason})
	}
	if len(exemptions) > 0 {
		out.Exemptions = policy.NewExemptionConfig("", exemptions)
	}
	return out, nil
}

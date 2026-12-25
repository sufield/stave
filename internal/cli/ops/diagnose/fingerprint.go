package diagnose

import (
	"context"
	"fmt"
	"strings"

	"github.com/sufield/stave/internal/adapters/controls/controlset"

	"github.com/sufield/stave/internal/core/evaluation/engine"
	"github.com/sufield/stave/internal/facade/applycore"
	"github.com/sufield/stave/internal/platform/crypto"
)

// FingerprintExplainResult holds the policy fingerprint preimage
// and derived diagnosis fields.
type FingerprintExplainResult struct {
	EvalVersion        string                    `json:"eval_version"`
	EvalVersionPresent bool                      `json:"eval_version_present"`
	Controls           []FingerprintControlEntry `json:"controls"`
	ControlCount       int                       `json:"control_count"`
	Preimage           string                    `json:"preimage"`
	Fingerprint        string                    `json:"fingerprint"`
}

// FingerprintControlEntry is one control's contribution to the
// policy fingerprint.
type FingerprintControlEntry struct {
	ID               string `json:"id"`
	Hash             string `json:"hash"`
	AssetTypesHashed bool   `json:"asset_types_hashed"`
}

// FingerprintExplain loads the control catalog and returns the
// policy fingerprint preimage with diagnostic flags.
func FingerprintExplain(ctx context.Context, spec controlset.Spec) (*FingerprintExplainResult, error) {
	controls, err := applycore.LoadControls(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("load controls: %w", err)
	}

	hasher := crypto.NewHasher()
	assessor := engine.NewAssessor(
		engine.WithControls(controls),
		engine.WithHasher(hasher),
	)

	preimageLines := assessor.PolicyPreimage()
	if preimageLines == nil {
		return &FingerprintExplainResult{
			EvalVersion: engine.EvalVersion,
		}, nil
	}

	preimage := strings.Join(preimageLines, "\n")
	fingerprint := string(assessor.FingerprintPolicy())

	evalVersionPresent := strings.Contains(preimage, "eval_version:")

	var controlEntries []FingerprintControlEntry
	for _, line := range preimageLines {
		if strings.HasPrefix(line, "eval_version:") {
			continue
		}
		if id, hash, ok := strings.Cut(line, ":"); ok {
			controlEntries = append(controlEntries, FingerprintControlEntry{
				ID:               id,
				Hash:             hash,
				AssetTypesHashed: true,
			})
		}
	}

	return &FingerprintExplainResult{
		EvalVersion:        engine.EvalVersion,
		EvalVersionPresent: evalVersionPresent,
		Controls:           controlEntries,
		ControlCount:       len(controlEntries),
		Preimage:           preimage,
		Fingerprint:        "sha256:" + fingerprint,
	}, nil
}

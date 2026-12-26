package utils

import (
	"errors"
	"fmt"
	"slices"

	"github.com/sufield/stave/pkg/stave"
)

// CheckDecided fails if Stave could not decide one of controls, or evaluated
// no control on an asset. An assessment that could not decide them must
// never read as clean.
func CheckDecided(assessment *stave.Assessment, controls []string) (err error) {
	for _, f := range assessment.Indeterminate {
		// Stave has more EC2 controls than this app collects data for; those are always undecided.
		if slices.Contains(controls, string(f.ControlID)) {
			err = errors.Join(err, fmt.Errorf("inconclusive: Stave could not decide %s on %s", f.ControlID, f.AssetID))
		}
	}
	for _, u := range assessment.UnevaluatedAssets {
		err = errors.Join(err, fmt.Errorf("inconclusive: no control evaluated %s", u.AssetID))
	}
	return err
}

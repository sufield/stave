package utils

import (
	"errors"
	"fmt"
	"slices"

	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/iam"
)

// CheckDecided fails if Stave could not decide a control in transform's
// catalog, or evaluated no control on an asset. An assessment that could
// not decide everything must never read as clean.
func CheckDecided(assessment *stave.Assessment) error {
	paths, err := iam.Paths()
	if err != nil {
		return err
	}
	for _, f := range assessment.Indeterminate {
		// Stave has more escalation controls than transform has paths; those are always undecided.
		if slices.ContainsFunc(paths, func(p iam.Path) bool {
			return p.Control == string(f.ControlID) || p.Also != nil && p.Also.Control == string(f.ControlID)
		}) {
			err = errors.Join(err, fmt.Errorf("inconclusive: Stave could not decide %s on %s", f.ControlID, f.AssetID))
		}
	}
	for _, u := range assessment.UnevaluatedAssets {
		err = errors.Join(err, fmt.Errorf("inconclusive: no control evaluated %s", u.AssetID))
	}
	return err
}

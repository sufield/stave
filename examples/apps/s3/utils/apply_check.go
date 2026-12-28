package utils

import (
	"errors"
	"fmt"
	"slices"

	"github.com/sufield/stave/pkg/stave"
)

// readControl is the one control that a public ACL of an object could change.
const readControl = "CTL.S3.PUBLIC.001"

// CheckDecided fails if Stave could not decide one of controls, or evaluated
// no control on an asset. An assessment that could not decide them must
// never read as clean. The one exception is readControl on a bucket in
// objectACLs, where transform says it can't tell: the screen lists those.
func CheckDecided(assessment *stave.Assessment, controls, objectACLs []string) (err error) {
	for _, f := range assessment.Indeterminate {
		if f.ControlID == readControl && slices.Contains(objectACLs, string(f.AssetID)) {
			continue
		}
		// Stave has more S3 controls than this app collects data for; those are always undecided.
		if slices.Contains(controls, string(f.ControlID)) {
			err = errors.Join(err, fmt.Errorf("inconclusive: Stave could not decide %s on %s", f.ControlID, f.AssetID))
		}
	}
	for _, u := range assessment.UnevaluatedAssets {
		err = errors.Join(err, fmt.Errorf("inconclusive: no control evaluated %s", u.AssetID))
	}
	return err
}

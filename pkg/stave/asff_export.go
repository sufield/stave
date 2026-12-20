package stave

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sufield/stave/internal/adapters/output/asff"
	"github.com/sufield/stave/internal/core/report"
)

// ErrMissingASFFIdentity marks an ASFF export whose account ID or region
// could not be resolved from the supplied [ASFFIdentity] or the finding
// ARNs. Errors that wrap it also wrap [ErrInvalidInput].
// Used by: stave-grc.
var ErrMissingASFFIdentity = asff.ErrMissingIdentity

// ASFFIdentity is the AWS account and region of the account that will
// import the findings into Security Hub. It sets every finding's
// ProductArn (arn:aws:securityhub:<region>:<account>:product/<account>/
// default) and AwsAccountId. Empty fields fall back to the first finding
// asset ARN that carries them; resolving flags or environment variables
// is the caller's job.
// Used by: stave-grc.
type ASFFIdentity struct {
	AccountID string
	Region    string
}

// ExportASFF converts a `stave apply` assessment (JSON) — atomic and
// chain findings — to an AWS Security Finding Format (2018-10-08) JSON
// array for Security Hub BatchImportFindings. It is the library entry
// point behind `stave-grc export asff`.
//
// A parse failure, or an account/region that neither id nor the finding
// ARNs supply, wraps [ErrInvalidInput] (exit 2).
// Used by: stave-grc.
func ExportASFF(assessmentData []byte, id ASFFIdentity) ([]byte, error) {
	var assessment report.Assessment
	if err := json.Unmarshal(assessmentData, &assessment); err != nil {
		return nil, fmt.Errorf("parse assessment: %w: %w", err, ErrInvalidInput)
	}
	return marshalASFF(&assessment, id)
}

// marshalASFF is shared by [ExportASFF] and the evidence bundle so both
// classify a missing identity the same way.
func marshalASFF(assessment *report.Assessment, id ASFFIdentity) ([]byte, error) {
	out, err := asff.MarshalASFFWithOptions(assessment, asff.ASFFOptions{
		AccountID: id.AccountID,
		Region:    id.Region,
	})
	if err != nil {
		if errors.Is(err, asff.ErrMissingIdentity) {
			return nil, asInvalidInput(err)
		}
		return nil, fmt.Errorf("marshal ASFF: %w", err)
	}
	return out, nil
}

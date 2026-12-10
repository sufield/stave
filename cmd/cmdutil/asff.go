package cmdutil

import (
	"fmt"
	"os"
	"regexp"

	"github.com/sufield/stave/internal/cli/ui"
)

// ASFF identity environment variables, read when the matching flag is
// unset. They are the standard AWS CLI/SDK names.
const (
	EnvASFFAccountID = "AWS_ACCOUNT_ID"
	EnvASFFRegion    = "AWS_REGION"
)

var (
	awsAccountIDPattern = regexp.MustCompile(`^\d{12}$`)
	awsRegionPattern    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
)

// ResolveASFFIdentity resolves the AWS account ID and region stamped into
// ASFF ProductArns: the flag value wins, then the AWS_ACCOUNT_ID /
// AWS_REGION environment variable. Either may resolve to "" — the ASFF
// writer then falls back to finding asset ARNs. Non-empty values are
// format-checked here, at the CLI boundary, so a typo fails fast with a
// ui.UserError (exit 2) instead of producing a ProductArn Security Hub
// rejects. accountFlag/regionFlag name the flags for the error message.
func ResolveASFFIdentity(account, region, accountFlag, regionFlag string) (string, string, error) {
	if account == "" {
		account = os.Getenv(EnvASFFAccountID)
	}
	if region == "" {
		region = os.Getenv(EnvASFFRegion)
	}
	if account != "" && !awsAccountIDPattern.MatchString(account) {
		return "", "", &ui.UserError{Err: fmt.Errorf(
			"invalid AWS account ID %q (from --%s or %s): want 12 digits", account, accountFlag, EnvASFFAccountID)}
	}
	if region != "" && !awsRegionPattern.MatchString(region) {
		return "", "", &ui.UserError{Err: fmt.Errorf(
			"invalid AWS region %q (from --%s or %s): want a region code such as us-east-1", region, regionFlag, EnvASFFRegion)}
	}
	return account, region, nil
}

// ASFFIdentityError wraps a facade missing-identity error as a ui.UserError
// (exit 2) carrying a hint for the flags of the command the user ran.
func ASFFIdentityError(err error, accountFlag, regionFlag string) error {
	return &ui.UserError{Err: fmt.Errorf("%w (pass --%s and --%s, or set %s and %s)",
		err, accountFlag, regionFlag, EnvASFFAccountID, EnvASFFRegion)}
}

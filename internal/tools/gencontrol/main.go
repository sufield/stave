// Command gencontrol scaffolds a new security control with E2E test fixtures,
// using stave.ForgeGenerate. See `make gencontrol`.
//
//	go run ./internal/tools/gencontrol \
//	  --id CTL.IAM.CONSOLE.MFA.001 \
//	  --name "Console Users Must Have MFA Enabled" \
//	  --domain identity --asset-type aws_iam_user --kind user \
//	  --field properties.identity.console_access.mfa_enabled --op eq --value false \
//	  --remediation "Enable MFA for the user via IAM > Users > Security credentials > MFA."
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/sufield/stave/pkg/stave"
)

func main() {
	var cfg stave.ForgeGenerateConfig
	flag.StringVar(&cfg.ID, "id", "", "Control ID (e.g., CTL.S3.PUBLIC.001) (required)")
	flag.StringVar(&cfg.Name, "name", "", "Control name (required)")
	flag.StringVar(&cfg.Domain, "domain", "exposure", "Domain label (exposure, identity, governance)")
	flag.StringVar(&cfg.Severity, "severity", "high", "Severity (critical, high, medium, low, info)")
	flag.StringVar(&cfg.ScopeTags, "scope-tags", "aws,s3", "Comma-separated scope tags")
	flag.StringVar(&cfg.AssetType, "asset-type", "aws_s3_bucket", "Asset type for test fixtures")
	flag.StringVar(&cfg.Kind, "kind", "", "Asset kind filter (e.g., bucket, user, account, password_policy)")
	flag.StringVar(&cfg.KindField, "kind-field", "", "Field path for kind check (default: auto from domain)")
	flag.StringVar(&cfg.Field, "field", "", "Predicate field path (e.g., properties.storage.access.public_read) (required)")
	flag.StringVar(&cfg.Op, "op", "eq", "Predicate operator (eq, ne, lt, gt, missing, present)")
	flag.StringVar(&cfg.Value, "value", "true", "Unsafe value (true, false, or a number/string)")
	flag.StringVar(&cfg.SafeValue, "safe-value", "", "Safe value for compliant snapshot (default: inverse of --value)")
	flag.StringVar(&cfg.Description, "description", "", "Control description (auto-generated if empty)")
	flag.StringVar(&cfg.Remediation, "remediation", "", "Remediation action text (required)")
	flag.StringVar(&cfg.OutDir, "out", "", "Output base directory (default: testdata/e2e/)")
	flag.StringVar(&cfg.Compliance, "compliance", "", "Compliance refs as key=value pairs (e.g., cis_aws_v1.4.0=1.5,hipaa=164.312(d))")
	flag.Parse()
	cfg.Stdout = os.Stdout

	if err := stave.ForgeGenerate(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

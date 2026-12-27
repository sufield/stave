// What Steampipe lacks: aws_iam_policy holds only a policy's default
// version, and Steampipe has no table for the others. A principal that may
// switch versions (iam:SetDefaultPolicyVersion) can only be judged with
// them, so Preprocess makes this one AWS call, GetAccountAuthorizationDetails,
// to fill iam_policy_version. It can be deleted when Steampipe's AWS plugin
// gets a table for policy versions: then a query beside
// iam_policy.sql fills the table during Collect.
package utils

import (
	"context"
	"database/sql"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// addPolicyVersions adds every version of each customer-managed policy to
// iam_policy_version, through the IAM API.
func addPolicyVersions(ctx context.Context, db *sql.DB, c Connection) error {
	client, err := c.Client()
	if err != nil {
		return err
	}
	pages := iam.NewGetAccountAuthorizationDetailsPaginator(client, &iam.GetAccountAuthorizationDetailsInput{
		Filter: []types.EntityType{types.EntityTypeLocalManagedPolicy},
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, p := range page.Policies {
			for _, v := range p.PolicyVersionList {
				if _, err := db.ExecContext(ctx, `INSERT INTO iam_policy_version (policy_arn, version_id, is_default, document) VALUES (?, ?, ?, ?)`,
					aws.ToString(p.Arn), aws.ToString(v.VersionId), v.IsDefaultVersion, aws.ToString(v.Document)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

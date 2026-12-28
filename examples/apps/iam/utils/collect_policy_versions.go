// What Steampipe lacks, from one AWS call, GetAccountAuthorizationDetails:
//
//   - Policy versions: aws_iam_policy holds only a policy's default version,
//     and Steampipe has no table for the others. A principal that may switch
//     versions (iam:SetDefaultPolicyVersion) can only be judged with them.
//     This part can be deleted when Steampipe's AWS plugin gets a table for
//     them: then a query beside iam_policy.sql fills iam_policy_version.
//   - Whole lists: Steampipe reads only the first page of a user's groups,
//     inline policies and attached policies, and of a group's inline and
//     attached policies. checkLists stops a run that misses the rest. It can
//     be deleted when Steampipe reads every page of these five lists.
package utils

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// access is one item of a user's or group's lists, such as "attached policy X".
// Every user and group also has one with no item.
type access struct{ arn, item string }

// addAuthorizationDetails adds every version of each customer-managed policy to
// iam_policy_version, and checks the lists of users and groups.
func addAuthorizationDetails(ctx context.Context, db *sql.DB, c Connection) error {
	client, err := c.Client()
	if err != nil {
		return err
	}
	pages := iam.NewGetAccountAuthorizationDetailsPaginator(client, &iam.GetAccountAuthorizationDetailsInput{
		Filter: []types.EntityType{types.EntityTypeLocalManagedPolicy, types.EntityTypeUser, types.EntityTypeGroup},
	})
	inAWS := map[access]bool{}
	add := func(arn *string, groups []string, inline []types.PolicyDetail, attached []types.AttachedPolicy) {
		inAWS[access{aws.ToString(arn), ""}] = true
		for _, name := range groups {
			inAWS[access{aws.ToString(arn), "group " + name}] = true
		}
		for _, p := range inline {
			inAWS[access{aws.ToString(arn), "inline policy " + aws.ToString(p.PolicyName)}] = true
		}
		for _, p := range attached {
			inAWS[access{aws.ToString(arn), "attached policy " + aws.ToString(p.PolicyArn)}] = true
		}
	}
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, u := range page.UserDetailList {
			add(u.Arn, u.GroupList, u.UserPolicyList, u.AttachedManagedPolicies)
		}
		for _, g := range page.GroupDetailList {
			add(g.Arn, nil, g.GroupPolicyList, g.AttachedManagedPolicies)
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
	return checkLists(ctx, db, inAWS)
}

// checkLists is an error unless Steampipe's users and groups, and their lists,
// are the ones in inAWS.
func checkLists(ctx context.Context, db *sql.DB, inAWS map[access]bool) (err error) {
	rows, err := db.QueryContext(ctx, `
		SELECT arn, '' FROM iam_user
		UNION ALL SELECT arn, 'group ' || json_extract(value, '$.GroupName') FROM iam_user, json_each("groups")
		UNION ALL SELECT arn, 'inline policy ' || json_extract(value, '$.PolicyName') FROM iam_user, json_each(inline_policies)
		UNION ALL SELECT arn, 'attached policy ' || value FROM iam_user, json_each(attached_policy_arns)
		UNION ALL SELECT arn, '' FROM iam_group
		UNION ALL SELECT arn, 'inline policy ' || json_extract(value, '$.PolicyName') FROM iam_group, json_each(inline_policies)
		UNION ALL SELECT arn, 'attached policy ' || value FROM iam_group, json_each(attached_policy_arns)`)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var differ []access // in one of the two only
	for rows.Next() {
		var a access
		if err := rows.Scan(&a.arn, &a.item); err != nil {
			return err
		}
		if !inAWS[a] {
			differ = append(differ, a)
		}
		delete(inAWS, a)
	}
	for a := range inAWS {
		differ = append(differ, a)
	}
	if err := rows.Err(); err != nil || len(differ) == 0 {
		return err
	}
	first := slices.MinFunc(differ, func(a, b access) int { return cmp.Or(cmp.Compare(a.arn, b.arn), cmp.Compare(a.item, b.item)) })
	return fmt.Errorf("%s changed while it was being read, or has a list that Steampipe cut off (%s). Run it again; if this stays, the list is too long for Steampipe",
		first.arn, cmp.Or(first.item, "the whole user or group"))
}

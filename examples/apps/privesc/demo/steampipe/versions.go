package steampipe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"net/http"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// captureVersions fills snap.iam_policy_version with every version of every
// customer-managed policy. Steampipe has no table for non-default versions,
// so this is one paginated GetAccountAuthorizationDetails call against the
// same endpoint, keys and CA. Documents are stored as returned
// (URL-encoded); the transform decodes them. Any error aborts the capture.
func captureVersions(ctx context.Context, db *sql.DB, cfg Config, accessKey, secretKey string) error {
	pem, err := os.ReadFile(cfg.CABundle)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("ca bundle %s: no certificates", cfg.CABundle)
	}
	client := iam.New(iam.Options{
		Region:           "us-east-1",
		BaseEndpoint:     aws.String(cfg.Endpoint),
		Credentials:      credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		HTTPClient:       &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
		RetryMaxAttempts: 1,
	})
	if _, err := db.ExecContext(ctx, `CREATE TABLE snap.iam_policy_version (policy_arn TEXT, version_id TEXT, is_default INTEGER, document TEXT)`); err != nil {
		return err
	}
	pages := iam.NewGetAccountAuthorizationDetailsPaginator(client, &iam.GetAccountAuthorizationDetailsInput{
		Filter: []types.EntityType{types.EntityTypeLocalManagedPolicy},
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("GetAccountAuthorizationDetails: %w", err)
		}
		for _, p := range page.Policies {
			for _, v := range p.PolicyVersionList {
				def := 0
				if v.IsDefaultVersion {
					def = 1
				}
				if _, err := db.ExecContext(ctx, `INSERT INTO snap.iam_policy_version VALUES (?, ?, ?, ?)`,
					aws.ToString(p.Arn), aws.ToString(v.VersionId), def, aws.ToString(v.Document)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

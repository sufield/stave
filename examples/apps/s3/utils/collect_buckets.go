// What Steampipe lacks: it reads only the first page of the list of buckets.
// This lists them again, every page, and stops a run that misses one. It can
// be deleted when aws_s3_bucket reads every page.
package utils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// listBuckets returns the name of every bucket of the account.
func listBuckets(ctx context.Context, c Connection) (names []string, err error) {
	httpClient, err := c.HTTPClient()
	if err != nil {
		return nil, err
	}
	client := s3.New(s3.Options{
		Region:           c.Region,
		BaseEndpoint:     aws.String(c.Endpoint),
		UsePathStyle:     true, // the emulator is at an IP address
		Credentials:      credentials.NewStaticCredentialsProvider(c.KeyID, c.Secret, ""),
		HTTPClient:       httpClient,
		RetryMaxAttempts: c.Retries,
	})
	pages := s3.NewListBucketsPaginator(client, &s3.ListBucketsInput{MaxBuckets: aws.Int32(1000)}) // S3 has pages only for a request with a size
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, b := range page.Buckets {
			names = append(names, aws.ToString(b.Name))
		}
	}
	return names, nil
}

// checkBuckets is an error unless the buckets that Steampipe listed are inAWS.
func checkBuckets(ctx context.Context, db *sql.DB, inAWS []string) error {
	list, err := json.Marshal(append([]string{}, inAWS...)) // nil would be null, not an empty list
	if err != nil {
		return err
	}
	var differs sql.NullString // the first bucket in one of the two only
	if err := db.QueryRowContext(ctx, `
		SELECT min(coalesce(b.name, a.value)) FROM s3_bucket b FULL JOIN json_each(?) a ON a.value = b.name
		 WHERE a.value IS NULL OR b.name IS NULL`, string(list)).Scan(&differs); err != nil {
		return err
	}
	if differs.Valid {
		return fmt.Errorf("bucket %s was made or deleted while the buckets were being read, or is on a page of the list that Steampipe cut off. Run it again; if this stays, the list is too long for Steampipe", differs.String)
	}
	return nil
}

// HTTPClient trusts only the connection's CA.
func (c Connection) HTTPClient() (*http.Client, error) {
	pem, err := os.ReadFile(c.CABundle)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificate in %s", c.CABundle)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, nil
}

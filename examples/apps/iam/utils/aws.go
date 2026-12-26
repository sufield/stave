package utils

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
)

// Connection is how to reach the AWS account to collect from: its endpoint,
// keys, CA, the only account accepted, the region, and the attempts per call.
type Connection struct {
	Endpoint, CredentialsFile, CABundle string
	KeyID, Secret, Account              string
	Region                              string
	Retries                             int
}

// Client is an IAM client that trusts only the connection's CA.
func (c Connection) Client() (*iam.Client, error) {
	pem, err := os.ReadFile(c.CABundle)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificate in %s", c.CABundle)
	}
	return iam.New(iam.Options{
		Region:           c.Region,
		BaseEndpoint:     aws.String(c.Endpoint),
		Credentials:      credentials.NewStaticCredentialsProvider(c.KeyID, c.Secret, ""),
		HTTPClient:       &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
		RetryMaxAttempts: c.Retries,
	}), nil
}

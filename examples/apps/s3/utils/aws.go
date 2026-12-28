package utils

// Connection is how to reach the AWS account to collect from: its endpoint,
// keys, CA, the only account accepted, the region, and the attempts per call.
type Connection struct {
	Endpoint, CredentialsFile, CABundle string
	KeyID, Secret, Account              string
	Region                              string
	Retries                             int
}

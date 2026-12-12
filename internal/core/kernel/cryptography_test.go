package kernel

import "testing"

// Vendor-neutral algorithm parsing tests. AWS-specific assertions
// live in internal/platform/providers/aws/aws_test.go where
// aws.AlgorithmAWSKMS is registered with the kernel.
func TestEncryptionAlgorithm_String(t *testing.T) {
	if AlgorithmAES256.String() != "aes256" {
		t.Errorf("AlgorithmAES256.String() = %q, want %q", AlgorithmAES256.String(), "aes256")
	}
}

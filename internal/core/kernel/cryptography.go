package kernel

// EncryptionAlgorithm represents a standardized name for a cryptographic
// cipher used in cloud storage and backup encryption.
type EncryptionAlgorithm string

const (
	// AlgorithmAES256 is the S3-managed AES-256 encryption (SSE-S3).
	// Vendor-neutral: a primitive cipher name, not an AWS service.
	AlgorithmAES256 EncryptionAlgorithm = "aes256"

	// AlgorithmNone represents an unencrypted state.
	AlgorithmNone EncryptionAlgorithm = "none"
)

// String returns the string representation of the algorithm.
func (a EncryptionAlgorithm) String() string { return string(a) }

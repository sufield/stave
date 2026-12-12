package kernel

import "errors"

// ErrInvalidBucket indicates the bucket name is not valid.
var ErrInvalidBucket = errors.New("invalid bucket name")

// BucketRef is a normalized storage container identity value object.
type BucketRef struct {
	name string
}

// NewBucketRef creates a BucketRef from a bare bucket name.
func NewBucketRef(name string) BucketRef {
	return BucketRef{name: toLowerTrim(name)}
}

// Name returns the bare bucket name.
func (r BucketRef) Name() string { return r.name }

// NamespaceClaim records whether an S3 bucket namespace is registered and owned.
// Used by CTL.S3.BUCKET.TAKEOVER.001 to detect dangling bucket references.
type NamespaceClaim struct {
	Exists bool // bucket exists in S3 namespace
	Owned  bool // bucket is owned by the expected account
}

package controldef

import (
	"testing"
	"time"
)

// An expiry date that cannot be parsed fails closed: the acknowledgment
// is treated as expired, never as permanent.
func TestAcknowledgmentRule_UnparseableExpiryIsExpired(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	r := AcknowledgmentRule{ExpiryDate: "01/02/2027"}
	if !r.IsExpired(now) {
		t.Error("IsExpired = false for unparseable date, want true")
	}
	if (&AcknowledgmentRule{}).IsExpired(now) {
		t.Error("empty expiry_date must stay permanent")
	}
	if (&AcknowledgmentRule{ExpiryDate: "2027-01-02"}).IsExpired(now) {
		t.Error("future date must not be expired")
	}
}

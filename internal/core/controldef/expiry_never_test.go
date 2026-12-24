package controldef

import "testing"

// MarshalText writes the zero date as "never"; a saved assessment must load back.
func TestExpiryDateNeverRoundTrips(t *testing.T) {
	text, err := ExpiryDate{}.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	d := ExpiryDate{}
	if err := d.UnmarshalText(text); err != nil || !d.IsZero() {
		t.Fatalf("UnmarshalText(%q) = %v, zero=%v", text, err, d.IsZero())
	}
}

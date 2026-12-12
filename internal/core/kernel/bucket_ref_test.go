package kernel

import (
	"testing"
)

func TestBucketRefName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"my-bucket", "my-bucket"},
		{"MY-BUCKET", "my-bucket"},
		{"  my-bucket  ", "my-bucket"},
		{"", ""},
	}
	for _, tc := range tests {
		got := NewBucketRef(tc.input).Name()
		if got != tc.want {
			t.Errorf("NewBucketRef(%q).Name() = %q, want %q", tc.input, got, tc.want)
		}
	}
}

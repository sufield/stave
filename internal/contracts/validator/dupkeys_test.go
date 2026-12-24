package validator

import "testing"

func TestFirstDuplicateKey(t *testing.T) {
	cases := []struct {
		raw, want string
		dup       bool
	}{
		{`{"a":1,"b":{"c":[{"d":1},{"d":2}]}}`, "", false},
		{`{"a":1,"a":2}`, "/a", true},
		{`{"assets":[{"p":{"present":true,"present":false}}]}`, "/assets/0/p/present", true},
		{`{"x":{"a/b":{"k":1,"k":2}}}`, "/x/a~1b/k", true},
		{`{"a":`, "", false}, // syntax errors are the decoder's to report
	}
	for _, tc := range cases {
		got, dup := firstDuplicateKey([]byte(tc.raw))
		if dup != tc.dup || got != tc.want {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tc.raw, got, dup, tc.want, tc.dup)
		}
	}
}

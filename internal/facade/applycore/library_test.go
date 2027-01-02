package applycore

import (
	"errors"
	"strings"
	"testing"
)

// sync.Once counts a setup that panicked as done, so a second call would go on
// with half of it.
func TestSetupOnce_FailsEveryCall(t *testing.T) {
	broken := errors.New("broken library")
	for name, tc := range map[string]struct {
		setup func() error
		want  string
	}{
		"panic": {func() error { panic("boom") }, "boom"},
		"error": {func() error { return broken }, "broken library"},
	} {
		calls := 0
		ready := setupOnce(func() error { calls++; return tc.setup() })
		for n := range 2 {
			if err := ready(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, call %d: error %v, want one with %q", name, n+1, err, tc.want)
			}
		}
		if calls != 1 {
			t.Errorf("%s: setup ran %d times, want 1", name, calls)
		}
	}
}

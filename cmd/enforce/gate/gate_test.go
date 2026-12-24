package gate

import (
	"testing"

	ciops "github.com/sufield/stave/internal/cli/ops/ci"
)

func TestParseEnforcementGate(t *testing.T) {
	tests := []struct {
		in      string
		want    ciops.EnforcementGate
		wantErr bool
	}{
		{in: string(ciops.GateStrict), want: ciops.GateStrict},
		{in: "  FAIL_ON_NEW_VIOLATION  ", want: ciops.GateRegression},
		{in: string(ciops.GateSLA), want: ciops.GateSLA},
		{in: "unknown", wantErr: true},
	}
	for _, tc := range tests {
		got, err := ciops.ParseEnforcementGate(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseEnforcementGate(%q): expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseEnforcementGate(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseEnforcementGate(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

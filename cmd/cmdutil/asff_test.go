package cmdutil

import (
	"errors"
	"testing"

	"github.com/sufield/stave/internal/cli/ui"
)

func TestResolveASFFIdentity(t *testing.T) {
	cases := []struct {
		name                 string
		flagAcct, flagRegion string
		envAcct, envRegion   string
		wantAcct, wantRegion string
		wantErr              bool
	}{
		{name: "flags win over env", flagAcct: "111122223333", flagRegion: "us-east-1",
			envAcct: "999988887777", envRegion: "eu-west-1", wantAcct: "111122223333", wantRegion: "us-east-1"},
		{name: "env fallback", envAcct: "999988887777", envRegion: "eu-west-1",
			wantAcct: "999988887777", wantRegion: "eu-west-1"},
		{name: "mixed sources", flagRegion: "ap-southeast-2", envAcct: "999988887777",
			wantAcct: "999988887777", wantRegion: "ap-southeast-2"},
		{name: "nothing set leaves empty for ARN fallback"},
		{name: "gov region", flagAcct: "111122223333", flagRegion: "us-gov-west-1",
			wantAcct: "111122223333", wantRegion: "us-gov-west-1"},
		{name: "short account", flagAcct: "12345", wantErr: true},
		{name: "non-digit account", flagAcct: "11112222333a", wantErr: true},
		{name: "bad region", flagRegion: "US-EAST-1", wantErr: true},
		{name: "bad env region", envRegion: "useast1", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvASFFAccountID, tc.envAcct)
			t.Setenv(EnvASFFRegion, tc.envRegion)
			acct, region, err := ResolveASFFIdentity(tc.flagAcct, tc.flagRegion, "account-id", "region")
			if tc.wantErr {
				var ue *ui.UserError
				if !errors.As(err, &ue) {
					t.Fatalf("err = %v, want ui.UserError", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if acct != tc.wantAcct || region != tc.wantRegion {
				t.Errorf("got (%q, %q), want (%q, %q)", acct, region, tc.wantAcct, tc.wantRegion)
			}
		})
	}
}

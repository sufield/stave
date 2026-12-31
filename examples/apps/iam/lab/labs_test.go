package lab

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/transform/iam"
)

// fakeEmulator is settings for endpoint, with files that hold nothing real.
func fakeEmulator(t *testing.T, endpoint string) (s Settings, dir string) {
	t.Helper()
	dir = t.TempDir()
	for name, text := range map[string]string{
		"emulator_credentials": "[default]\naws_access_key_id = a\naws_secret_access_key = b\n", "ca.pem": "",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Settings{Endpoint: endpoint, CredentialsFile: filepath.Join(dir, "emulator_credentials"),
		CABundle: filepath.Join(dir, "ca.pem"), Account: "000000000000"}, dir
}

func TestOnlyTheEmulatorIsAccepted(t *testing.T) {
	for _, ok := range []string{"https://127.0.0.1:9297", "https://localhost:9297", "https://[::1]:9297", "https://emulator:9297"} {
		s, _ := fakeEmulator(t, ok)
		conn, err := LocalEmulator(s, "us-east-1", 3)
		if err != nil {
			t.Errorf("%s: %v", ok, err)
		}
		for field, v := range reflect.ValueOf(conn).Fields() {
			if v.IsZero() {
				t.Errorf("%s: the connection has no %s", ok, field.Name)
			}
		}
	}
	for _, bad := range []string{"http://127.0.0.1:9297", "https://iam.amazonaws.com", "https://10.0.0.5:9297",
		"https://127.0.0.1.example.com", "https://127.0.0.1@iam.amazonaws.com", "https://emulator.example.com"} {
		s, _ := fakeEmulator(t, bad)
		if _, err := LocalEmulator(s, "us-east-1", 3); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A stopped emulator deletes its keys: the error must say so.
func TestStoppedEmulator(t *testing.T) {
	s, dir := fakeEmulator(t, "https://127.0.0.1:9297")
	if err := os.Remove(filepath.Join(dir, "emulator_credentials")); err != nil {
		t.Fatal(err)
	}
	if _, err := LocalEmulator(s, "us-east-1", 3); err == nil || !strings.Contains(err.Error(), "is the AWS emulator running?") {
		t.Errorf("stopped emulator: %v", err)
	}
}

// Every one of a lab's findings must be there, and no other.
func TestDiff(t *testing.T) {
	const account, bob, carol = "000000000000", "user/bob", "role/carol"
	l := Lab{Principals: []string{bob, carol}, Controls: []string{"CTL.X", "CTL.Y"}}
	find := func(principal, control string) stave.Finding {
		return stave.Finding{AssetID: stave.AssetID("arn:aws:iam::" + account + ":" + principal), ControlID: stave.ControlID(control)}
	}
	all := []stave.Finding{find(carol, "CTL.Y"), find(bob, "CTL.X"), find(bob, "CTL.Y"), find(carol, "CTL.X")}
	for _, c := range []struct {
		name           string
		lab            Lab
		findings       []stave.Finding
		missing, extra string
		detected       bool
	}{
		{"all", l, all, "", "", true},
		{"none", Lab{}, nil, "", "", false},
		{"the lab's own is missing", l, []stave.Finding{all[0], all[2], all[3]}, "user/bob  CTL.X", "", false},
		{"another is missing", l, all[1:], "role/carol  CTL.Y", "", true},
		{"another control", l, append(all[:4:4], find(bob, "CTL.Z")), "", "user/bob  CTL.Z", true},
		{"another principal", l, append(all[:4:4], find("user/eve", "CTL.X")), "", "user/eve  CTL.X", true},
		{"a role that the user can assume", Lab{Principals: l.Principals, Controls: l.Controls, Target: "user"}, all, "user/bob  CTL.IAM.ESCALATE.ASSUMEROLE.001", "", true},
		{"a harmless scenario", Lab{}, all[:1], "", "role/carol  CTL.Y", false},
	} {
		missing, extra := c.lab.Diff(c.findings, account)
		if strings.Join(missing, ",") != c.missing || strings.Join(extra, ",") != c.extra {
			t.Errorf("%s: missing %q, extra %q", c.name, missing, extra)
		}
		if got := len(c.lab.Principals) > 0 && c.lab.DetectedIn(c.findings, account); got != c.detected {
			t.Errorf("%s: detected %v", c.name, got)
		}
	}
}

func TestFindLabs(t *testing.T) {
	for _, name := range []string{"4", "privesc4", "PRIVESC4", "privesc4-CreateAccessKey", "privesc4-CreateAccessKey.tf", "CreateAccessKey", "4, privesc4"} {
		if labs, err := FindLabs(name); err != nil || len(labs) != 1 || labs[0].Number != 4 {
			t.Errorf("%s: %v, %v", name, labs, err)
		}
	}
	if labs, err := FindLabs("privesc1"); err != nil || labs[0].Number != 1 {
		t.Errorf("privesc1 must not be ambiguous with privesc10: %v, %v", labs, err)
	}
	for _, bad := range []string{"", "0", "32", "nope", "sageMaker", "4,nope"} {
		if _, err := FindLabs(bad); err == nil || strings.Count(err.Error(), "\n") != 31 {
			t.Errorf("%q: want an error listing the 31 labs, got %v", bad, err)
		}
	}
	// make demo takes it by its name; it is not one of the 31.
	if labs, err := FindLabs(OwnDeny.Name); err != nil || len(labs) != 1 || labs[0].Name != "own-deny" {
		t.Errorf("own-deny: %v, %v", labs, err)
	}
	labs, err := FindLabs("all")
	if err != nil || len(labs) != 31 {
		t.Fatalf("all: %d labs, %v", len(labs), err)
	}
	for i, l := range labs {
		if _, err := os.Stat("scenarios/" + l.Name + ".tf"); err != nil || l.Number != i+1 {
			t.Errorf("%s: number %d at %d, %v", l.Name, l.Number, i+1, err)
		}
	}
}

// A lab whose user needs a stronger group or role, or one that they can use, has
// it, of the kind that its path takes, and no other lab has one. The emulator's
// own admin is the stronger user of every lab.
func TestTargets(t *testing.T) {
	paths, err := iam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range allLabs {
		want := ""
		for _, p := range paths {
			if p.Control != l.Controls[0] || !p.Compare && !p.Usable {
				continue
			}
			switch {
			case p.Usable: // privesc9 and privesc12: a role that the user can use
				want = "user"
			case p.Target == "group":
				want = "group"
			case p.Target == "service_role":
				want = p.Service
			case p.Target == "role": // privesc14: any role that the user can't use yet
				want = "ec2.amazonaws.com"
			}
		}
		if l.Target != want {
			t.Errorf("%s: target %q, want %q", l.Name, l.Target, want)
		}
		alone, err := os.ReadFile("scenarios/" + l.Name + ".tf")
		if err != nil {
			t.Fatal(err)
		}
		got, err := l.terraform("scenarios")
		if err != nil || !strings.HasPrefix(string(got), string(alone)) {
			t.Errorf("%s: %v, or its own file is changed", l.Name, err)
		}
		added := string(got[len(alone):])
		if want == "" && added != "" || !strings.Contains(added, want) {
			t.Errorf("%s: want target %q, got added: %s", l.Name, want, added)
		}
	}
}

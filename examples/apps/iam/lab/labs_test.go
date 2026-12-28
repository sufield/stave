package lab

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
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

func TestDetectedIn(t *testing.T) {
	const account = "000000000000"
	l := Lab{Principal: "user/carol", Control: "CTL.X"}
	other := []stave.Finding{{AssetID: "arn:aws:iam::000000000000:user/alice", ControlID: "CTL.X"}}
	if l.DetectedIn(other, account) {
		t.Error("carol has no finding, but the lab counts as detected")
	}
	if !l.DetectedIn([]stave.Finding{{AssetID: stave.AssetID(l.principalARN(account)), ControlID: "CTL.X"}}, account) {
		t.Error("carol's finding was not counted")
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

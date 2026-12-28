package lab

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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
	for _, bad := range []string{"http://127.0.0.1:9297", "https://ec2.amazonaws.com", "https://10.0.0.5:9297",
		"https://127.0.0.1.example.com", "https://127.0.0.1@ec2.amazonaws.com", "https://emulator.example.com"} {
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

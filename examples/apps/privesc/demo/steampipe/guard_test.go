package steampipe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckEndpoint(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://127.0.0.1:9297":        true,
		"https://localhost:9297":        true,
		"https://[::1]:9297":            true,
		"":                              false,
		"http://127.0.0.1:9297":         false,
		"https://iam.amazonaws.com":     false,
		"https://10.0.0.5:9297":         false,
		"https://127.0.0.1.nip.io:9297": false,
	} {
		if err := CheckEndpoint(raw); (err == nil) != ok {
			t.Errorf("CheckEndpoint(%q) = %v, want ok=%v", raw, err, ok)
		}
	}
}

func TestReadKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "creds")
	os.WriteFile(p, []byte("[other]\naws_access_key_id = X\n[default]\naws_access_key_id = AKID\naws_secret_access_key = SECRET\n"), 0o600)
	id, sec, err := ReadKeys(p)
	if err != nil || id != "AKID" || sec != "SECRET" {
		t.Fatalf("ReadKeys = %q %q %v", id, sec, err)
	}
	os.WriteFile(p, []byte("[other]\naws_access_key_id = X\n"), 0o600)
	if _, _, err := ReadKeys(p); err == nil {
		t.Fatal("want an error without [default] keys")
	}
}

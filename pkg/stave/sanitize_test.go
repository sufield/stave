package stave

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeSnapshot_MissingFileErrors(t *testing.T) {
	_, _, err := SanitizeSnapshot("/nonexistent/snapshot.json", "", "")
	if err == nil {
		t.Fatal("expected an error for a missing snapshot file")
	}
}

func TestSanitizeSnapshot_KeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "sanitize.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{7}, SanitizeKeyMinBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(key string) []byte {
		t.Helper()
		out, _, err := SanitizeSnapshot(singleSnapAfter, "", key)
		if err != nil {
			t.Fatalf("SanitizeSnapshot(key=%q): %v", key, err)
		}
		return out
	}
	if !bytes.Equal(run(keyPath), run(keyPath)) {
		t.Error("two runs with the same --key-file must give identical output")
	}
	if bytes.Equal(run(""), run("")) {
		t.Error("runs without a key file must use a fresh random key each time")
	}

	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := SanitizeSnapshot(singleSnapAfter, "", short)
	if err == nil || !strings.Contains(err.Error(), "head -c 32 /dev/urandom") {
		t.Fatalf("short key: want an error that says how to make a key, got %v", err)
	}
}

// An AWS account ID in a property must not come out as the old unkeyed
// hash, which anyone could recompute for a guessed account ID.
func TestSanitizeSnapshot_AccountIDNotGuessable(t *testing.T) {
	data, err := os.ReadFile(singleSnapAfter)
	if err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatal(err)
	}
	assets := snap["assets"].([]any)
	props := assets[0].(map[string]any)["properties"].(map[string]any)
	props["trusted_principal"] = "arn:aws:iam::111122223333:root"
	path := filepath.Join(t.TempDir(), "snap.json")
	data, _ = json.Marshal(snap)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := SanitizeSnapshot(path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("stave-sanitize:111122223333"))
	for _, bad := range []string{"111122223333", hex.EncodeToString(sum[:])[:12]} {
		if bytes.Contains(out, []byte(bad)) {
			t.Errorf("sanitized output contains %q", bad)
		}
	}
}

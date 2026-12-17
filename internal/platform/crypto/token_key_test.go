package crypto

import (
	"bytes"
	"testing"
)

func TestKeyedToken(t *testing.T) {
	k1, k2 := NewTokenKey(), NewTokenKey()
	if len(k1) != TokenKeyBytes || bytes.Equal(k1, k2) {
		t.Fatalf("NewTokenKey: want two different %d-byte keys", TokenKeyBytes)
	}
	if KeyedToken(k1, "acme") != KeyedToken(k1, "acme") {
		t.Error("same key and value must give the same token")
	}
	if KeyedToken(k1, "acme") == KeyedToken(k2, "acme") {
		t.Error("different keys must give different tokens")
	}
	if KeyedToken(k1, "acme") == ShortToken("acme") {
		t.Error("keyed token must not equal the unkeyed hash")
	}
	if got := len(KeyedToken(k1, "acme")); got != 2*shortTokenBytes {
		t.Errorf("token length = %d, want %d", got, 2*shortTokenBytes)
	}
	if !bytes.Equal(ProcessTokenKey(), ProcessTokenKey()) {
		t.Error("ProcessTokenKey must return the same key within a process")
	}
}

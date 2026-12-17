package sanitize

import (
	"testing"

	"github.com/sufield/stave/internal/platform/crypto"
)

// A token must not be recomputable from a guessed name: it is keyed with
// a secret, and two sanitizers agree only when they share the key.
func TestSanitizer_TokensAreKeyed(t *testing.T) {
	guess := "SANITIZED_" + crypto.ShortToken("acme-customer-uploads")
	def := New(WithIDSanitization(true))
	if got := def.Value("acme-customer-uploads"); got == guess {
		t.Fatalf("default token %s equals the unkeyed hash of the name", got)
	}
	if got := def.ID("arn:aws:s3:::acme-customer-uploads"); got == "arn:aws:s3:::"+guess {
		t.Fatalf("ARN token %s equals the unkeyed hash of the bucket name", got)
	}

	key := crypto.NewTokenKey()
	a := New(WithIDSanitization(true), WithTokenKey(key))
	b := New(WithIDSanitization(true), WithTokenKey(key))
	if a.Value("acme") != b.Value("acme") {
		t.Error("sanitizers with the same key must give the same token")
	}
	if a.Value("acme") == New(WithIDSanitization(true), WithTokenKey(crypto.NewTokenKey())).Value("acme") {
		t.Error("sanitizers with different keys must give different tokens")
	}
}

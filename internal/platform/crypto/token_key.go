package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sync"
)

// TokenKeyBytes is the length of a sanitize token key.
const TokenKeyBytes = 32

// KeyedToken returns a 16-hex-char token for value, keyed with key
// (HMAC-SHA256). Unlike ShortToken, someone who guesses the value cannot
// recompute the token without the key, so tokens in shared output do not
// confirm guesses of bucket names or account IDs.
func KeyedToken(key []byte, value string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil)[:shortTokenBytes])
}

// NewTokenKey returns a new random token key.
func NewTokenKey() []byte {
	key := make([]byte, TokenKeyBytes)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error
	return key
}

// ProcessTokenKey returns a random token key made once per process. It
// is the default when the caller supplies no key, so tokens agree
// within one run and cannot be recomputed after it.
var ProcessTokenKey = sync.OnceValue(NewTokenKey)

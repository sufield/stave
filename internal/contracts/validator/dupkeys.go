package validator

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

// firstDuplicateKey returns the JSON Pointer of the first object key that
// appears twice in the same object. encoding/json keeps the last value, so
// `{"present": true, "present": false}` would read as false; the contract
// rejects such input instead of guessing. ok is false when every key is
// unique or raw is not valid JSON (the decoder reports syntax errors).
func firstDuplicateKey(raw []byte) (pointer string, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	path, found, err := scanValue(dec, nil)
	if err != nil || !found {
		return "", false
	}
	return path, true
}

// scanValue walks one JSON value. It returns the pointer of the first
// duplicate key found inside it.
func scanValue(dec *json.Decoder, path []string) (string, bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return "", false, nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return "", false, err
			}
			key, _ := keyTok.(string)
			child := append(path[:len(path):len(path)], key)
			if seen[key] {
				return pointerOf(child), true, nil
			}
			seen[key] = true
			if p, found, err := scanValue(dec, child); err != nil || found {
				return p, found, err
			}
		}
	case '[':
		for i := 0; dec.More(); i++ {
			if p, found, err := scanValue(dec, append(path[:len(path):len(path)], strconv.Itoa(i))); err != nil || found {
				return p, found, err
			}
		}
	}
	if _, err := dec.Token(); err != nil && !errors.Is(err, io.EOF) {
		return "", false, err
	}
	return "", false, nil
}

func pointerOf(path []string) string {
	var b strings.Builder
	for _, p := range path {
		b.WriteByte('/')
		b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(p))
	}
	return b.String()
}

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A malformed message gets one parse error, and the request after it
// is still answered. A json.Decoder would repeat the error forever.
func TestRun_MalformedMessageDoesNotBlockNext(t *testing.T) {
	t.Parallel()
	in := strings.NewReader("{bad json}\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")
	var out bytes.Buffer
	if err := run(context.Background(), in, &out, false); err != nil {
		t.Fatalf("run: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d responses, want 2 (one parse error, one answer):\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"code":-32700`) {
		t.Errorf("first response = %s, want a parse error", lines[0])
	}
	if !strings.Contains(lines[1], `"id":2`) || strings.Contains(lines[1], `"error"`) {
		t.Errorf("second response = %s, want the tools/list answer", lines[1])
	}
}

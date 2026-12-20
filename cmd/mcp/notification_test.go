package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// JSON-RPC notifications (no "id") must get no reply. MCP clients send
// notifications/initialized right after initialize; the server used to
// answer it with an id-less "method not found" error.
func TestRun_NotificationsGetNoReply(t *testing.T) {
	in := strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","method":"some/unknown_notification"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")
	var out bytes.Buffer
	if err := run(context.Background(), in, &out, false); err != nil {
		t.Fatalf("run: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("responses = %d, want 2 (initialize and tools/list only):\n%s", len(lines), out.String())
	}
	for _, l := range lines {
		if !strings.Contains(l, `"id":`) {
			t.Errorf("response without id: %s", l)
		}
	}
}

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// One request larger than the per-message limit must get an error
// reply and leave the server serving later requests; it used to make
// run() return and the process exit.
func TestRun_OversizedLineDoesNotStopServer(t *testing.T) {
	huge := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"x":"` + strings.Repeat("a", maxMessageBytes+1) + `"}}`
	in := strings.NewReader(huge + "\n" + `{"jsonrpc":"2.0","id":2,"method":"initialize"}` + "\n")
	var out bytes.Buffer
	if err := run(context.Background(), in, &out, false); err != nil {
		t.Fatalf("run returned %v; the server must keep serving", err)
	}

	var resps []map[string]any
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("bad response line %q: %v", sc.Text(), err)
		}
		resps = append(resps, m)
	}
	if len(resps) != 2 {
		t.Fatalf("responses = %d, want 2 (an error for the oversized line, then initialize)", len(resps))
	}
	if resps[0]["error"] == nil {
		t.Errorf("first response = %v, want an error for the oversized message", resps[0])
	}
	if resps[1]["result"] == nil || resps[1]["id"] != float64(2) {
		t.Errorf("second response = %v, want initialize result for id 2", resps[1])
	}
}

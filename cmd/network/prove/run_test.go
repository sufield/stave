package prove

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func Test_executeAndRender_ValidationFailure(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRenderer("text")
	if err != nil {
		t.Fatalf("unexpected NewRenderer error: %v", err)
	}

	cfg := stave.NetworkProveConfig{SnapshotsDir: ""}
	err = executeAndRender(context.Background(), &buf, cfg, r)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "network prove:") {
		t.Errorf("unexpected error message: %v", err)
	}
}

package stave_test

import (
	"io/fs"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// stave-utils (quarterly, csl) reads BuiltinControlsFS as
// embedded/<service>/...; keep that path contract.
func TestBuiltinControlsFS_EmbeddedServiceDirs(t *testing.T) {
	fsys := stave.BuiltinControlsFS()
	entries, err := fs.ReadDir(fsys, "embedded")
	if err != nil {
		t.Fatalf("ReadDir(embedded): %v", err)
	}
	dirs := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			dirs[e.Name()] = true
		}
	}
	for _, svc := range []string{"s3", "iam", "ec2"} {
		if !dirs[svc] {
			t.Errorf("embedded/%s missing from BuiltinControlsFS", svc)
		}
	}
	if _, err := fs.ReadFile(fsys, "embedded/s3/public/CTL.S3.PUBLIC.001.yaml"); err != nil {
		t.Errorf("read a known control by its embedded path: %v", err)
	}
}

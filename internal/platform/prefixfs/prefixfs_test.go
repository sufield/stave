package prefixfs

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestFS_ConformsAndKeepsPaths(t *testing.T) {
	inner := fstest.MapFS{
		"a.yaml":      {Data: []byte("a")},
		"s3/b.yaml":   {Data: []byte("b")},
		"s3/x/c.yaml": {Data: []byte("c")},
	}
	fsys := New("embedded", inner)
	if err := fstest.TestFS(fsys, "embedded/a.yaml", "embedded/s3/b.yaml", "embedded/s3/x/c.yaml"); err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(fsys, "embedded/s3/x/c.yaml")
	if err != nil || string(data) != "c" {
		t.Fatalf("ReadFile = %q, %v", data, err)
	}
	if _, err := fs.ReadFile(fsys, "a.yaml"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("path outside the prefix: want ErrNotExist, got %v", err)
	}
	root, err := fs.ReadDir(fsys, ".")
	if err != nil || len(root) != 1 || root[0].Name() != "embedded" || !root[0].IsDir() {
		t.Fatalf("root = %v, %v; want one directory named embedded", root, err)
	}
}

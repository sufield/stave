// Package prefixfs serves an fs.FS under one extra top-level directory.
//
// The control and chain catalogs are embedded from their canonical
// directories (internal/controls, internal/chains), but callers and the
// public BuiltinControlsFS contract address them as "embedded/<path>".
// prefixfs.New("embedded", fsys) keeps those paths without a copy of the
// tree.
package prefixfs

import (
	"errors"
	"io"
	"io/fs"
	"strings"
	"time"
)

// FS exposes inner under the directory prefix.
type FS struct {
	prefix string
	inner  fs.FS
}

// New returns an FS where inner's root appears as the directory prefix.
// prefix must be a single valid path element such as "embedded".
func New(prefix string, inner fs.FS) FS {
	if !fs.ValidPath(prefix) || prefix == "." || strings.Contains(prefix, "/") {
		panic("prefixfs: prefix must be one path element, got " + prefix)
	}
	return FS{prefix: prefix, inner: inner}
}

// inner maps name to a path in the inner FS. ok is false when name is
// the synthetic root or outside the prefix.
func (f FS) innerPath(name string) (string, bool) {
	if name == f.prefix {
		return ".", true
	}
	if rest, ok := strings.CutPrefix(name, f.prefix+"/"); ok {
		return rest, true
	}
	return "", false
}

// Open implements fs.FS.
func (f FS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return &rootDir{prefix: f.prefix}, nil
	}
	p, ok := f.innerPath(name)
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	file, err := f.inner.Open(p)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: unwrapPathErr(err)}
	}
	if p == "." {
		return renamedDir{File: file, name: f.prefix}, nil
	}
	return file, nil
}

// ReadFile implements fs.ReadFileFS.
func (f FS) ReadFile(name string) ([]byte, error) {
	p, ok := f.innerPath(name)
	if !ok || p == "." || !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	data, err := fs.ReadFile(f.inner, p)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: unwrapPathErr(err)}
	}
	return data, nil
}

// ReadDir implements fs.ReadDirFS.
func (f FS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return []fs.DirEntry{fs.FileInfoToDirEntry(dirInfo{name: f.prefix})}, nil
	}
	p, ok := f.innerPath(name)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	entries, err := fs.ReadDir(f.inner, p)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: unwrapPathErr(err)}
	}
	return entries, nil
}

func unwrapPathErr(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// rootDir is the synthetic "." directory holding only the prefix.
type rootDir struct {
	prefix string
	done   bool
}

func (d *rootDir) Stat() (fs.FileInfo, error) { return dirInfo{name: "."}, nil }
func (d *rootDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: ".", Err: errors.New("is a directory")}
}
func (d *rootDir) Close() error { return nil }

func (d *rootDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.done {
		if n > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	d.done = true
	return []fs.DirEntry{fs.FileInfoToDirEntry(dirInfo{name: d.prefix})}, nil
}

// renamedDir is inner's root directory reported under the prefix name.
type renamedDir struct {
	fs.File
	name string
}

func (d renamedDir) Stat() (fs.FileInfo, error) {
	info, err := d.File.Stat()
	if err != nil {
		return nil, err //nolint:wrapcheck // pass the inner FS error through unchanged
	}
	return renamedInfo{FileInfo: info, name: d.name}, nil
}

func (d renamedDir) ReadDir(n int) ([]fs.DirEntry, error) {
	rd, ok := d.File.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: d.name, Err: errors.New("not a directory")}
	}
	return rd.ReadDir(n) //nolint:wrapcheck // pass the inner FS error through unchanged
}

type renamedInfo struct {
	fs.FileInfo
	name string
}

func (i renamedInfo) Name() string { return i.name }

type dirInfo struct{ name string }

func (i dirInfo) Name() string       { return i.name }
func (i dirInfo) Size() int64        { return 0 }
func (i dirInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (i dirInfo) ModTime() time.Time { return time.Time{} }
func (i dirInfo) IsDir() bool        { return true }
func (i dirInfo) Sys() any           { return nil }

//go:build windows

package fsutil

import "os"

// isSystemSymlink has no ownership signal on Windows; every symlink in
// a write path is refused unless --allow-symlink-output is set.
func isSystemSymlink(os.FileInfo) bool { return false }

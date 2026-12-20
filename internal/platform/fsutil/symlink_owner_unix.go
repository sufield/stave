//go:build !windows

package fsutil

import (
	"os"
	"syscall"
)

// isSystemSymlink reports whether a symlink is owned by root, i.e. part
// of the system layout rather than planted by an unprivileged user.
func isSystemSymlink(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

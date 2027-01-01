package fsutil

import (
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"
)

// ErrLocked means that another command holds the lock of a file.
var ErrLocked = errors.New("file is locked")

// lockWait is how long UpdateFile waits for other commands. One change takes
// milliseconds.
const lockWait = 10 * time.Second

// UpdateFile replaces the file at path with what change makes of its content,
// which is nil when there is no file. Changes at the same time wait for each
// other, so none is lost, and a reader sees the old or the new file, never a
// part. When change fails, the file stays as it was.
//
// As in git, the new content is written to path.lock, which only one command
// can create, and renaming it over path also releases the lock.
func UpdateFile(path string, opts WriteOptions, change func(old []byte) ([]byte, error)) (err error) {
	if opts.AllowSymlink {
		// Replace the file that a link points to, not the link.
		if target, linkErr := filepath.EvalSymlinks(path); linkErr == nil {
			path = target
		}
	} else if err = CheckSymlinkSafety(path); err != nil {
		return err
	}

	lock, err := createLock(path+".lock", opts.Perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = lock.Close() // may be closed already
			err = errors.Join(err, os.Remove(lock.Name()))
		}
	}()

	old, err := ReadFileLimited(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		old = nil
	case err != nil:
		return err
	default:
		info, statErr := os.Stat(path)
		if statErr != nil {
			return fmt.Errorf("stat: %w", statErr)
		}
		if err = lock.Chmod(info.Mode().Perm() & opts.Perm); err != nil {
			return fmt.Errorf("chmod: %w", err)
		}
	}

	data, err := change(old)
	if err != nil {
		return err
	}
	if _, err = lock.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err = lock.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	if err = lock.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err = os.Rename(lock.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// createLock creates the lock file, and waits while another command has it.
func createLock(name string, perm os.FileMode) (*os.File, error) {
	for deadline := time.Now().Add(lockWait); ; {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // next to the file that the user named
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create lock: %w", err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: %s still exists after %s, so nothing was changed.\n"+
				"Fix: if no other stave command is running, one was interrupted: delete that file and try again", ErrLocked, name, lockWait)
		}
		time.Sleep(time.Millisecond * time.Duration(2+rand.IntN(20))) //nolint:gosec // not a secret
	}
}

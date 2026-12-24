// Package fsutil provides filesystem safety primitives for Stave CLI.
//
// All file writes in Stave pass through this package to enforce:
//   - Symlink protection (refuse to write through symlinks by default)
//   - Overwrite protection (refuse to clobber existing files without --force)
//   - Path traversal prevention (JoinWithinRoot)
//   - Path normalization (CleanUserPath)
//   - Bucket name validation for read-path safety
package fsutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// mbShift is the log2(bytes-per-megabyte) bit-shift exponent
// (2^20 = 1 MiB). Used as `limit << mbShift` to convert MB → bytes
// and `bytes >> mbShift` for the reverse — NOT a raw byte count.
// Centralised so error messages and limit calculations refer to
// the same exponent rather than each open-coding `>> 20` / `<< 20`.
const mbShift = 20

// DefaultMaxInputFileBytes is the conservative default safety limit for input
// files (256 MB). Override via SetMaxInputFileBytes for environments that
// process larger snapshots (e.g., enterprise CI with thousands of assets).
const DefaultMaxInputFileBytes int64 = 256 << mbShift

// maxInputFileBytes is the active safety limit. Stored atomically so
// the bootstrap-time SetMaxInputFileBytes write does not race with
// concurrent reads from worker goroutines that may have already
// reached ReadFileLimited / LimitedReadAll.
var maxInputFileBytes atomic.Int64

func init() {
	maxInputFileBytes.Store(DefaultMaxInputFileBytes)
}

// SetMaxInputFileBytes overrides the input file safety limit. Call this once
// during CLI bootstrap, before any file reads. Values <= 0 are ignored.
func SetMaxInputFileBytes(n int64) {
	if n > 0 {
		maxInputFileBytes.Store(n)
	}
}

var (
	// ErrFileTooLarge indicates input exceeded the internal safety size limit.
	ErrFileTooLarge = errors.New("input exceeds internal safety limit")
	// ErrPathTraversal indicates a relative path escaped the allowed root.
	ErrPathTraversal = errors.New("path traversal detected")
	// ErrSymlinkForbidden indicates a write target is a symlink and symlinks are disallowed.
	ErrSymlinkForbidden = errors.New("refusing to write through symlink")
	// ErrFileExists indicates overwrite-protected output already exists.
	ErrFileExists = errors.New("output file already exists")
)

// --- READ SAFETY ---

// ReadFileLimited reads a file after verifying it does not exceed the
// active safety limit (default 256 MB). Returns a descriptive error
// if the file is too large. Override the limit with
// SetMaxInputFileBytes.
//
// The earlier shape used an os.Stat-then-os.ReadFile pair; that
// pattern has a TOCTOU window between the size check and the read,
// so a racing writer could grow the file past the limit and the
// read would still succeed at the new larger size. Switching to
// os.Open + io.LimitReader (the same pattern as LimitedReadAll)
// closes the window: the read itself is bounded, and a one-byte
// probe afterwards tells us whether the limit was exceeded.
func ReadFileLimited(path string) ([]byte, error) {
	// #nosec G304 -- this helper intentionally reads caller-supplied paths after size checks.
	f, err := os.Open(path)
	if err != nil {
		return nil, err //nolint:wrapcheck // os.Open returns *PathError with full context; wrapping breaks os.IsNotExist callers
	}
	defer f.Close()

	limit := maxInputFileBytes.Load()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, err //nolint:wrapcheck // io.ReadAll context is sufficient
	}

	// Probe for overflow: if any byte remains beyond the limit,
	// reject. Mirrors LimitedReadAll's overflow handling.
	var probe [1]byte
	n, probeErr := f.Read(probe[:])
	if n > 0 {
		return nil, fmt.Errorf(
			"%w: file %q exceeds the internal safety limit of %dMB; "+
				"to prevent resource exhaustion, Stave does not process files larger than this — "+
				"please check if this file was generated correctly",
			ErrFileTooLarge,
			filepath.Base(path), limit>>mbShift)
	}
	if probeErr != nil && !errors.Is(probeErr, io.EOF) {
		return nil, probeErr //nolint:wrapcheck // low-level IO; caller wraps
	}
	return data, nil
}

// ReadFileOrStdin reads from a file path if non-empty, otherwise from stdin.
// Both paths enforce the active safety limit to prevent resource exhaustion.
func ReadFileOrStdin(file string, stdin io.Reader) ([]byte, error) {
	if file != "" {
		return ReadFileLimited(file)
	}
	return LimitedReadAll(stdin, "stdin")
}

// LimitedReadAll reads from r up to the active safety limit (default 256 MB).
// Returns ErrFileTooLarge if the stream exceeds the limit.
//
// Uses a two-phase approach to prevent resource exhaustion:
//  1. Read up to the limit via io.LimitReader, which caps io.ReadAll's
//     internal buffer at exactly the limit — preventing the capacity
//     doubling that occurs when reading limit+1 bytes.
//  2. Probe one additional byte from the original reader to detect
//     overflow without allocating beyond the limit.
func LimitedReadAll(r io.Reader, sourceName string) ([]byte, error) {
	// Phase 1: read up to the limit. The LimitReader ensures io.ReadAll
	// never grows its buffer past maxInputFileBytes.
	data, err := io.ReadAll(io.LimitReader(r, maxInputFileBytes.Load()))
	if err != nil {
		return nil, fmt.Errorf("read all: %w", err)
	}

	// Phase 2: probe for overflow. If even one more byte is available,
	// the stream exceeds the limit — reject without further allocation.
	// Capture the probe error: a reader that returns (0, someError)
	// rather than (0, io.EOF) used to be silently treated as
	// "no overflow" because the error was discarded. That hid genuine
	// I/O failures (a torn network stream, a closed file) behind what
	// looked like a successful bounded read.
	var probe [1]byte
	n, probeErr := r.Read(probe[:])
	if n > 0 {
		return nil, fmt.Errorf(
			"%w: input from %s exceeds the internal safety limit of %dMB; "+
				"to prevent resource exhaustion, Stave does not process input larger than this — "+
				"please check if this input was generated correctly",
			ErrFileTooLarge,
			sourceName, maxInputFileBytes.Load()>>mbShift)
	}
	if probeErr != nil && !errors.Is(probeErr, io.EOF) {
		return nil, fmt.Errorf("read %s: %w", sourceName, probeErr)
	}

	return data, nil
}

// CleanUserPath performs lexical path cleanup via filepath.Clean.
// It does NOT expand ~ (tilde), does NOT resolve symlinks, and does NOT
// make paths absolute. Use filepath.Abs() when absolute paths are needed.
// Returns the input unchanged for empty strings and "-" (stdin sentinel).
func CleanUserPath(p string) string {
	if p == "" || p == "-" {
		return p
	}
	return filepath.Clean(p)
}

// JoinWithinRoot joins a root directory and a relative path, then verifies
// the result does not escape root. Returns an error if:
//   - relPath is absolute
//   - the joined path resolves outside root after cleaning (lexical)
//   - the joined path, after symlink resolution, resolves outside root
//
// The symlink-resolution pass (evalWithinRoot) is essential for the
// control-loading path: registry entries are relative paths trusted to
// stay within root, but a lexically-in-root entry that is (or descends
// through) a symlink to outside root would otherwise be accepted and
// the out-of-root file read as a control. Lexical Rel cannot see this;
// only resolving the link does.
func JoinWithinRoot(root, relPath string) (string, error) {
	relPath = filepath.Clean(relPath)
	if filepath.IsAbs(relPath) || strings.HasPrefix(relPath, string(filepath.Separator)) {
		return "", fmt.Errorf("path must be relative: %s", relPath)
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root: %w", err)
	}

	joined := filepath.Join(absRoot, relPath)
	rel, err := filepath.Rel(absRoot, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %s", ErrPathTraversal, relPath)
	}

	if err := evalWithinRoot(absRoot, joined); err != nil {
		return "", fmt.Errorf("%w: %s", ErrPathTraversal, relPath)
	}

	return joined, nil
}

// --- WRITE SAFETY ---

// SafeCreateFile creates a file using provided write options, enforcing:
//   - Symlink protection: refuses if target is a symlink (unless AllowSymlink),
//     with post-open handle verification to close the TOCTOU window
//   - Overwrite protection: atomic O_EXCL prevents clobbering (unless Overwrite)
//
// Returns an open file handle. Caller must close it.
func SafeCreateFile(path string, opts WriteOptions) (*os.File, error) {
	if !opts.AllowSymlink {
		if err := CheckSymlinkSafety(path); err != nil {
			return nil, err
		}
	}

	// Test hook: inject a path swap between the symlink check and the open to
	// exercise the TOCTOU window. Nil in production.
	testHooks.mu.Lock()
	beforeOpen := testHooks.beforeOpen
	testHooks.mu.Unlock()
	if beforeOpen != nil {
		beforeOpen(path)
	}

	// No O_TRUNC: truncation happens AFTER verifyHandle (below), never before,
	// so a symlink swapped in after CheckSymlinkSafety cannot cause O_TRUNC to
	// clear an attacker-chosen target. openNoFollow makes the open itself fail
	// (ELOOP) if the final component is a symlink — atomic on unix; on platforms
	// without it, verifyHandle + truncate-after-verify are the backstop.
	flags := os.O_WRONLY | os.O_CREATE
	if !opts.AllowSymlink {
		// openNoFollow only when symlinks are disallowed; AllowSymlink callers
		// explicitly opt into following the link.
		flags |= openNoFollow
	}
	if !opts.Overwrite {
		flags |= os.O_EXCL
	}

	// #nosec G304 -- intentionally opens caller-supplied output paths after safety checks.
	f, err := os.OpenFile(path, flags, opts.Perm)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%w: %s (use --force to overwrite)", ErrFileExists, path)
		}
		return nil, fmt.Errorf("open file: %w", err)
	}

	if !opts.AllowSymlink {
		if err := verifyHandle(f, path); err != nil {
			// Best-effort close; returning the security error takes priority.
			_ = f.Close()
			return nil, err
		}
	}

	// Truncate only after the handle is verified as the intended (non-symlink)
	// target, so an overwrite can never clear a file we haven't confirmed.
	if opts.Overwrite {
		// O_CREATE's perm applies only to a new file. Narrow an existing
		// file to opts.Perm (never widen it) before writing, so a 0644 file
		// cannot receive a 0600 secret such as a private key.
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat: %w", statErr)
		}
		if mode := info.Mode().Perm() & opts.Perm; mode != info.Mode().Perm() {
			if chmodErr := f.Chmod(mode); chmodErr != nil {
				_ = f.Close()
				return nil, fmt.Errorf("chmod: %w", chmodErr)
			}
		}
		if truncErr := f.Truncate(0); truncErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("truncate: %w", truncErr)
		}
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("seek: %w", seekErr)
		}
	}

	return f, nil
}

// SafeWriteFile writes data using provided write options, enforcing:
//   - Symlink protection: refuses if target is a symlink (unless AllowSymlink)
//   - Overwrite protection: atomic O_EXCL prevents clobbering (unless Overwrite)
func SafeWriteFile(path string, data []byte, opts WriteOptions) error {
	f, err := SafeCreateFile(path, opts)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		if closeErr != nil {
			return errors.Join(fmt.Errorf("write: %w", writeErr), fmt.Errorf("close: %w", closeErr))
		}
		return fmt.Errorf("write: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close: %w", closeErr)
	}
	return nil
}

// testHooks bundles fsutil's test-only injection points with the mutex that
// guards them. Both hooks are nil in production (zero cost beyond a nil check);
// tests install them under testHooks.mu to drive the TOCTOU symlink-swap races
// that are otherwise non-deterministic. -race flagged unsynchronised reads when
// a parallel test set a hook on a sibling goroutine, hence the lock. This is the
// idiomatic Go stdlib testHook* pattern (cf. net/http, time): kept package-level
// rather than threaded through the SafeMkdirAll / SafeCreateFile signatures,
// which are a production API that must not carry a test concern. Consolidating
// the two hooks with their shared lock into one holder replaces the former loose
// mutex that was named after only one of the two fields it guarded.
var testHooks struct {
	mu         sync.Mutex
	afterLstat func(component string) // SafeMkdirAll: fired between the Lstat check and Mkdir
	beforeOpen func(path string)      // SafeCreateFile: fired between the symlink check and open
}

// SafeMkdirAll creates a directory tree, checking every path component for
// symlinks during creation (unless AllowSymlink). This prevents TOCTOU races
// that could occur between a pre-check and os.MkdirAll.
func SafeMkdirAll(path string, opts WriteOptions) error {
	if opts.AllowSymlink {
		if err := os.MkdirAll(path, opts.Perm); err != nil {
			return fmt.Errorf("mkdir all: %w", err)
		}
		return nil
	}

	cleanPath := filepath.Clean(path)

	ancestor, err := findDeepestExistingAncestor(cleanPath)
	if err != nil {
		return err
	}

	// 2. Get relative path from ancestor to cleanPath
	rel, err := filepath.Rel(ancestor, cleanPath)
	if err != nil {
		return fmt.Errorf("failed to get relative path from %q to %q: %w", ancestor, cleanPath, err)
	}
	if rel == "." {
		return nil // Target already exists and is valid
	}

	// 3. Create components from ancestor down
	var components []string
	rest := rel
	for rest != "" {
		var part string
		part, rest, _ = strings.Cut(rest, string(filepath.Separator))
		if part != "" {
			components = append(components, part)
		}
	}
	current := ancestor
	return createComponentsSafely(current, components, opts.Perm)
}

func createComponentsSafely(base string, components []string, perm os.FileMode) error {
	current := base
	var createdByUs []string
	for _, part := range components {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)

		fi, err := os.Lstat(current)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %s (use --allow-symlink-output to override)", ErrSymlinkForbidden, current)
			}
			if !fi.IsDir() {
				return fmt.Errorf("path component is not a directory: %s", current)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("security check failed for %q: %w", current, err)
		}
		testHooks.mu.Lock()
		hook := testHooks.afterLstat
		testHooks.mu.Unlock()
		if hook != nil {
			hook(current)
		}
		if mkErr := os.Mkdir(current, perm); mkErr != nil && !os.IsExist(mkErr) {
			return fmt.Errorf("mkdir: %w", mkErr)
		}
		createdByUs = append(createdByUs, current)

		for _, p := range createdByUs {
			pfi, plstatErr := os.Lstat(p)
			if plstatErr != nil {
				return fmt.Errorf("post-mkdir verification failed for %q: %w", p, plstatErr)
			}
			if pfi.Mode()&os.ModeSymlink != 0 {
				_ = os.Remove(current)
				_ = os.Remove(p)
				return fmt.Errorf("%w: %s became a symlink during creation", ErrSymlinkForbidden, p)
			}
		}
	}
	return nil
}

func findDeepestExistingAncestor(cleanPath string) (string, error) {
	ancestor := cleanPath
	for range maxPathDepth {
		fi, err := os.Lstat(ancestor)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("%w: %s (use --allow-symlink-output to override)", ErrSymlinkForbidden, ancestor)
			}
			if !fi.IsDir() {
				return "", fmt.Errorf("path component is not a directory: %s", ancestor)
			}
			return ancestor, nil
		}
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("security check failed for %q: %w", ancestor, err)
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return ancestor, nil
		}
		ancestor = parent
	}
	return ancestor, nil
}

// SafeOpenAppend opens a file for appending, enforcing symlink protection
// with post-open handle verification. Used for log files which are append-only.
//
// Caller must close the returned file to avoid leaking file descriptors.
func SafeOpenAppend(path string, opts WriteOptions) (*os.File, error) {
	if !opts.AllowSymlink {
		if err := CheckSymlinkSafety(path); err != nil {
			return nil, err
		}
	}

	// #nosec G304 -- intentionally appends to caller-supplied output paths after safety checks.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, opts.Perm)
	if err != nil {
		return nil, fmt.Errorf("failed to open %q for appending: %w", path, err)
	}

	if !opts.AllowSymlink {
		if err := verifyHandle(f, path); err != nil {
			// Best-effort close; returning the security error takes priority.
			_ = f.Close()
			return nil, err
		}
	}

	return f, nil
}

// maxPathDepth is a safety cap to prevent infinite loops on malformed paths.
// It is not a policy limit on path depth — 512 is unreachable on any real
// filesystem (Linux PATH_MAX is 4096 bytes).
const maxPathDepth = 512

// CheckSymlinkSafety refuses a write path that goes through a symlink
// in any existing component: the target itself or any directory above
// it. Checking only the target let `d/link/report.json` (link pointing
// elsewhere) overwrite the file behind the link when it already existed.
// Symlinks owned by root are allowed: they are system layout (macOS
// /var -> /private/var, /tmp), not something an unprivileged user can
// plant. Callers that obtain a file handle should also use verifyHandle
// for TOCTOU-safe confirmation.
func CheckSymlinkSafety(path string) error {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("security check failed for %q: %w", path, err)
	}

	// Collect the components from the root down to the target.
	var chain []string
	for cur := abs; ; {
		chain = append(chain, cur)
		if len(chain) > maxPathDepth {
			return fmt.Errorf("security check failed for %q: path depth exceeds safety limit of %d components", path, maxPathDepth)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	for i := len(chain) - 1; i >= 0; i-- {
		cur := chain[i]
		fi, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return nil // nothing below this exists yet
		}
		if err != nil {
			return fmt.Errorf("security check failed for %q: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 && !isSystemSymlink(fi) {
			return fmt.Errorf("%w: %s (use --allow-symlink-output to override)", ErrSymlinkForbidden, cur)
		}
	}
	return nil
}

// verifyHandle confirms the opened file handle points to the same inode as the
// path's Lstat, detecting symlink swaps between pre-check and open (TOCTOU).
func verifyHandle(f *os.File, path string) error {
	handleInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("security check failed: %w", err)
	}
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("security check failed: %w", err)
	}
	if !os.SameFile(handleInfo, pathInfo) {
		return fmt.Errorf("%w: %s (path changed between check and open)", ErrSymlinkForbidden, path)
	}
	return nil
}

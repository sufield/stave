package stave

import (
	"errors"
	"fmt"
	"time"

	"github.com/sufield/stave/internal/adapters/observations"
)

// validate finds the wrong settings that need no control to be loaded. Each
// error wraps [ErrInvalidInput].
func (c *Config) validate() error {
	switch {
	case c.SnapshotsDir == "" && c.Snapshot == nil:
		return &FixableError{
			Err:    errors.New("neither SnapshotsDir nor Snapshot is set"),
			Fix:    "Set SnapshotsDir to a folder of obs.v0.1 JSON files, or Snapshot to a reader of one snapshot.",
			Reason: "Without a snapshot there is nothing to evaluate.",
		}
	case c.SnapshotsDir != "" && c.Snapshot != nil:
		return &FixableError{
			Err:    errors.New("SnapshotsDir and Snapshot are both set"),
			Fix:    "Set only one of them.",
			Reason: "Stave evaluates one of the two, and the result would say nothing about the other.",
		}
	case c.SkipChains && c.ChainsDir != "":
		return &FixableError{
			Err:    errors.New("ChainsDir and SkipChains are both set"),
			Fix:    "Leave SkipChains false to evaluate the chains, or leave ChainsDir empty.",
			Reason: "SkipChains evaluates no chain, so the chains in ChainsDir would be ignored.",
		}
	}
	if err := checkMaxUnsafe(c.MaxUnsafe); err != nil {
		return err
	}
	if c.Snapshot != nil {
		return nil
	}
	return checkSnapshotsDir("SnapshotsDir", c.SnapshotsDir)
}

func checkMaxUnsafe(d time.Duration) error {
	if d >= 0 {
		return nil
	}
	return &FixableError{
		Err:    fmt.Errorf("MaxUnsafe is negative: %s", d),
		Fix:    "Set it to how long an asset may stay unsafe, such as 168 * time.Hour.",
		Reason: "An asset can't be unsafe for less than no time.",
	}
}

// checkSnapshotsDir checks that dir, the value of field, has a snapshot file.
func checkSnapshotsDir(field, dir string) error {
	if dir == "" {
		return &FixableError{
			Err:    fmt.Errorf("%s is not set", field),
			Fix:    "Set it to a folder of obs.v0.1 JSON files.",
			Reason: "Without a snapshot there is nothing to check.",
		}
	}
	files, err := observations.ListFiles(dir)
	if err == nil && len(files) == 0 {
		err = fmt.Errorf("%w: no snapshots in %s (expected .json files with schema_version: obs.v0.1)", ErrNoSnapshots, dir)
	}
	if err != nil {
		return &FixableError{
			Err:    err,
			Fix:    "Correct " + field + ". It is the folder that holds the JSON files itself, not its parent.",
			Reason: "Without a snapshot there is nothing to check.",
		}
	}
	return nil
}

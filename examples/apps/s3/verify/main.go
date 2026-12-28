// Command verify checks whether the fix that make demo printed worked. It
// takes a new snapshot of the lab, runs the same pipeline on it, and compares
// the result with the first one, in lab/out/before.db. It only reads: it never
// changes anything in AWS and never runs a fix.
//
// Exit codes: 0 FIXED, 1 NOT FIXED, 2 there is no lab to check, or bad input,
// collection or evaluation failed, or Ctrl-C, 5 neither: the repaired bucket
// could not be fully checked, or is not in the new snapshot.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/sufield/stave/examples/apps/s3/lab"
	"github.com/sufield/stave/examples/apps/s3/pipeline"
	"github.com/sufield/stave/examples/apps/s3/utils"
)

func main() {
	if len(os.Args) > 1 {
		fail(fmt.Errorf("unexpected argument %q; there are none", os.Args[1]))
	}
	// pipeline.env and lab/lab.env, read once: Go has no defaults.
	ps, err := utils.ReadSettings()
	if err != nil {
		fail(err)
	}
	ls, err := lab.ReadSettings()
	if err != nil {
		fail(err)
	}
	before, after := filepath.Join(ls.Out, "before.db"), filepath.Join(ls.Out, "after.db")
	if _, err := os.Stat(before); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "Run make demo first.")
		os.Exit(2)
	}
	conn, err := lab.LocalEmulator(ls, ps.Region, ps.Retries) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}

	// Ctrl-C stops the pipeline, which then removes its half-filled database.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	verdict, err := verify(ctx, ps, conn, before, after)
	if err != nil {
		fail(err)
	}
	switch verdict {
	case utils.Fixed:
	case utils.NotFixed:
		os.Exit(1)
	default:
		os.Exit(5)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "verify:", err)
	os.Exit(2)
}

// verify runs the pipeline on a new snapshot, saved at after, prints what
// changed since before, and returns the verdict on the screen.
func verify(ctx context.Context, ps utils.Settings, conn utils.Connection, before, after string) (verdict string, err error) {
	// An old result must not pass for this run's.
	if err := os.Remove(after); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := pipeline.Run(ctx, ps, conn, after); err != nil {
		return "", err
	}
	if verdict, err = pipeline.Compare(ctx, os.Stdout, before, after); err != nil {
		return "", fmt.Errorf("compare: %w", err)
	}
	return verdict, nil
}

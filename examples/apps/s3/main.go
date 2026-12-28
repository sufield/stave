// Command s3 shows a Go program that uses Steampipe, SQLite, transform and
// Stave as libraries. On the AWS emulator it sets up a bucket that anyone on
// the internet can read and list, runs the pipeline, prints the problems and
// the command that fixes them, and leaves the lab running. A person runs the
// command; verify/ then checks that it worked.
//
// Exit codes: 0 it found a problem, 1 it did not, 2 bad input, setup,
// collection or evaluation failed, or Ctrl-C, 5 it found no problem, but could
// not fully check every bucket. Only 0 leaves the lab running.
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
	conn, err := lab.LocalEmulator(ls, ps.Region, ps.Retries) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}

	ctx := stopOnInterrupt()
	result, err := demo(ctx, ps, ls, conn)
	switch {
	case err != nil:
		fail(err)
	case result.Problems > 0:
		return
	case ctx.Err() != nil:
		fmt.Fprintln(os.Stderr, "Stopped. The lab is removed.")
		os.Exit(2)
	case result.Unchecked > 0:
		fmt.Fprintln(os.Stderr, "No problem was found, but not everything could be checked. The lab is removed.")
		os.Exit(5)
	default:
		fmt.Fprintln(os.Stderr, "The problem this demo is about was not found. The lab is removed.")
		os.Exit(1)
	}
}

// stopOnInterrupt returns a context that the first Ctrl-C cancels, so that
// the program cleans up and exits. The second one exits at once.
func stopOnInterrupt() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		fmt.Fprintln(os.Stderr, "\nStopping. Removing the lab...\nPress Ctrl-C again to quit at once.")
		cancel()
		<-signals
		fmt.Fprintln(os.Stderr, "\nQuit. make demo now removes the emulator, and the lab with it. If it can't, run:\n  "+lab.RemoveAll)
		os.Exit(2)
	}()
	return ctx
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "s3:", err)
	os.Exit(2)
}

// demo sets the lab up, runs the pipeline, and prints the problems, the fix and
// the buckets it could not fully check. The lab is left running only if there
// is a problem. After a Ctrl-C it returns an error only if the lab could not be
// removed.
func demo(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (result pipeline.Result, err error) {
	before, after := filepath.Join(ls.Out, "before.db"), filepath.Join(ls.Out, "after.db")
	for _, db := range []string{before, after} { // an old result must not pass for this run's
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			return result, err
		}
	}

	fmt.Fprintln(os.Stderr, "Setting up the lab, about 10 seconds...")
	destroy, err := lab.Deploy(ctx, conn, ls)
	if errors.Is(err, context.Canceled) {
		return result, nil // stopped before it made anything
	}
	if err != nil {
		return result, err
	}
	defer func() {
		if result.Problems > 0 && err == nil && ctx.Err() == nil {
			return // left running, for the fix and make verify
		}
		if ctx.Err() != nil {
			result, err = pipeline.Result{}, nil // the interrupt itself
		}
		fmt.Fprintln(os.Stderr)
		err = errors.Join(err, destroy())
		// With no before.db, make verify says to run make demo first.
		if rm := os.Remove(before); !errors.Is(rm, os.ErrNotExist) {
			err = errors.Join(err, rm)
		}
	}()
	if ctx.Err() != nil {
		return result, nil
	}

	if result, err = pipeline.Run(ctx, ps, conn, before); err != nil {
		return result, err
	}
	fmt.Println()
	if err := utils.PrintReport(ctx, os.Stdout, before); err != nil {
		return result, fmt.Errorf("report: %w", err)
	}
	return result, nil
}

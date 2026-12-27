// Command ec2 shows a Go program that uses Steampipe, SQLite, transform and
// Stave as libraries. On the AWS emulator it sets up a public instance that
// leaks its role's keys, runs the pipeline (collect -> preprocess ->
// transform -> apply -> findings -> remediate), prints the problem and the
// command that fixes it, and leaves the lab running. A person runs the
// command; verify/ then checks that it worked.
//
// Exit codes: 0 it found the attack chain, 1 it did not, 2 bad input, setup,
// collection or evaluation failed, or Ctrl-C. Only 0 leaves the lab running.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/sufield/stave/pkg/stave"

	"github.com/sufield/stave/examples/apps/ec2/lab"
	"github.com/sufield/stave/examples/apps/ec2/pipeline"
	"github.com/sufield/stave/examples/apps/ec2/utils"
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
	conn, err := lab.LocalEmulator(ls) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	conn.Region, conn.Retries = ps.Region, ps.Retries
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}
	log.SetOutput(utils.ChainWarningFilter{Out: os.Stderr, Prefix: ps.ControlPrefix})

	ctx := stopOnInterrupt()
	found, err := demo(ctx, ps, ls, conn)
	switch {
	case err != nil:
		fail(err)
	case found:
		return
	case ctx.Err() != nil:
		fmt.Fprintln(os.Stderr, "Stopped. The lab is removed.")
		os.Exit(2)
	default:
		fmt.Println("The attack chain this demo is about was not found. The lab is removed.")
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
		fmt.Fprintln(os.Stderr, "\nQuit before the lab was removed. To remove everything, run:\n  "+lab.RemoveAll)
		os.Exit(2)
	}()
	return ctx
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ec2:", err)
	os.Exit(2)
}

// demo sets the lab up, runs the pipeline, and prints the problem and the fix if
// it found the attack chain. The lab is left running only then. After a Ctrl-C it returns
// an error only if the lab could not be removed.
func demo(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (found bool, err error) {
	before, after := filepath.Join(ls.Out, "before.db"), filepath.Join(ls.Out, "after.db")
	for _, db := range []string{before, after} { // an old result must not pass for this run's
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}

	fmt.Fprintln(os.Stderr, "Setting up the lab, about 30 seconds...")
	destroy, err := lab.Deploy(ctx, conn, ls)
	if errors.Is(err, context.Canceled) {
		return false, nil // stopped before it made anything
	}
	if err != nil {
		return false, err
	}
	defer func() {
		if found && err == nil && ctx.Err() == nil {
			return // left running, for the fix and make verify
		}
		if ctx.Err() != nil {
			found, err = false, nil // the interrupt itself
		}
		fmt.Fprintln(os.Stderr)
		err = errors.Join(err, destroy())
		// With no before.db, make verify says to run make demo first.
		if rm := os.Remove(before); !errors.Is(rm, os.ErrNotExist) {
			err = errors.Join(err, rm)
		}
	}()
	if ctx.Err() != nil {
		return false, nil
	}

	chains, err := pipeline.Run(ctx, ps, conn, before)
	if err != nil {
		return false, err
	}
	if !slices.ContainsFunc(chains, func(c stave.ChainFinding) bool { return string(c.ChainID) == ls.Chain }) {
		return false, nil
	}
	fmt.Println()
	if err := utils.PrintReport(ctx, os.Stdout, before); err != nil {
		return false, fmt.Errorf("report: %w", err)
	}
	return true, nil
}

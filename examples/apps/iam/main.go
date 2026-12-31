// Command iam shows a Go program that uses Steampipe, SQLite, transform and
// Stave as libraries. On the AWS emulator it sets up one lab, where a user or
// role can become account admin, runs the pipeline, prints the problems and the
// commands that fix them, and leaves the lab running. A person runs the
// commands; verify/ then checks that they worked.
//
// Exit codes: 0 it found the lab's problem, 1 it did not, 2 bad input, setup,
// collection or evaluation failed, or Ctrl-C. Only 0 leaves the lab running.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/sufield/stave/examples/apps/iam/lab"
	"github.com/sufield/stave/examples/apps/iam/pipeline"
	"github.com/sufield/stave/examples/apps/iam/utils"
)

func main() {
	name := flag.String("lab", "", "the lab to set up: its number or name; without it, IAM_LAB in lab/lab.env")
	flag.Parse()
	if flag.NArg() > 0 {
		fail(fmt.Errorf("unexpected argument %q; the only flag is -lab", flag.Arg(0)))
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
	if flag.NFlag() == 0 { // no -lab
		*name = ls.Lab
	}
	labs, err := lab.FindLabs(*name)
	if err != nil {
		fail(err)
	}
	if len(labs) != 1 {
		fail(fmt.Errorf("%q is %d labs; choose one, such as LAB=4", *name, len(labs)))
	}
	conn, err := lab.LocalEmulator(ls, ps.Region, ps.Retries) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}

	ctx := stopOnInterrupt()
	found, err := demo(ctx, ps, ls, conn, labs[0])
	switch {
	case err != nil:
		fail(err)
	case found:
		return
	case ctx.Err() != nil:
		fmt.Fprintln(os.Stderr, "Stopped.")
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "The problem this lab is about was not found.")
		os.Exit(1)
	}
}

// stopOnInterrupt returns a context that the first Ctrl-C cancels, so that
// the program cleans up and exits. The second one exits at once; make demo
// removes the emulator, and the lab with it, in both cases.
func stopOnInterrupt() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		fmt.Fprintln(os.Stderr, "\nStopping...\nPress Ctrl-C again to stop faster. The lab is removed either way.")
		cancel()
		<-signals
		fmt.Fprintln(os.Stderr, "\nStopped.")
		os.Exit(2)
	}()
	return ctx
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "iam:", err)
	os.Exit(2)
}

// demo sets l up, runs the pipeline, and prints the problems and the fix if it
// found the one l is about. The lab is left running only then. After a Ctrl-C
// it returns an error only if the lab could not be removed.
func demo(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection, l lab.Lab) (found bool, err error) {
	before, after := filepath.Join(ls.Out, "before.db"), filepath.Join(ls.Out, "after.db")
	for _, db := range []string{before, after} { // an old result must not pass for this run's
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}

	client, err := conn.Client()
	if err != nil {
		return false, err
	}
	title := l.Name
	if l.Number > 0 {
		title = fmt.Sprintf("lab %d, %s", l.Number, l.Name)
	}
	fmt.Fprintf(os.Stderr, "Setting up %s...\n", title)
	destroy, err := lab.Deploy(ctx, l, conn, client, ls)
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
			// A stopped Steampipe reports errors that aren't the user's problem.
			found, err = false, nil
		}
		err = errors.Join(err, destroy())
		// With no before.db, make verify says to run make demo first.
		if rm := os.Remove(before); !errors.Is(rm, os.ErrNotExist) {
			err = errors.Join(err, rm)
		}
	}()
	if ctx.Err() != nil {
		return false, nil
	}

	findings, err := pipeline.Run(ctx, ps, conn, before)
	if err != nil {
		return false, err
	}
	if !l.DetectedIn(findings, ls.Account) {
		return false, nil
	}
	fmt.Println()
	if err := utils.PrintReport(ctx, os.Stdout, before); err != nil {
		return false, fmt.Errorf("report: %w", err)
	}
	return true, nil
}

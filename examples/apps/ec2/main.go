// Command ec2 shows a Go program that uses Steampipe, SQLite, transform and
// Stave as libraries. On the AWS emulator it sets up a public instance that
// leaks its role's keys, runs the pipeline (collect -> preprocess ->
// transform -> apply -> findings -> remediate), prints the findings and the
// command that fixes them, waits while a person runs it, and runs the same
// pipeline again to show that the attack chain is gone.
//
// Exit codes: 0 the first run found the chain and the second shows it is
// gone, 1 the second run still finds it or the first did not, 2 bad input,
// or setup, collection or evaluation failed.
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fixed, err := demo(ctx, ps, ls, conn)
	if err != nil {
		fail(err)
	}
	if !fixed {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "ec2:", err)
	os.Exit(2)
}

// demo sets the lab up, runs the pipeline before and after the fix, and says
// whether the first run found the attack chain and the second did not.
func demo(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (fixed bool, err error) {
	before, after := filepath.Join(ls.Out, "before.db"), filepath.Join(ls.Out, "after.db")
	for _, db := range []string{before, after} { // an old result must not pass for this run's
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}

	// Set the lab up on the emulator, and destroy it whatever happens next.
	fmt.Fprintln(os.Stderr, "setting up the lab")
	destroy, err := lab.Deploy(ctx, conn, ls)
	if err != nil {
		return false, err
	}
	defer func() {
		fmt.Fprintln(os.Stderr, "destroying the lab")
		err = errors.Join(err, destroy())
	}()

	fmt.Println("\nBefore the fix")
	chains, err := runPipeline(ctx, ps, conn, before)
	if err != nil {
		return false, err
	}
	if err := utils.PrintReport(ctx, os.Stdout, before); err != nil {
		return false, fmt.Errorf("report: %w", err)
	}
	found := func(c stave.ChainFinding) bool { return string(c.ChainID) == ls.Chain }
	if !slices.ContainsFunc(chains, found) {
		fmt.Printf("\nThe first run did not find %s, so there is nothing to fix.\n", ls.Chain)
		return false, nil
	}

	if err := lab.WaitForFix(ctx, before); err != nil {
		return false, err
	}

	// The same pipeline on a new snapshot.
	if chains, err = runPipeline(ctx, ps, conn, after); err != nil {
		return false, err
	}
	if err := utils.PrintChanges(ctx, os.Stdout, queries, before, after); err != nil {
		return false, fmt.Errorf("compare: %w", err)
	}
	return !slices.ContainsFunc(chains, found), nil
}

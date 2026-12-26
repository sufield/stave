// Command iam shows a Go program that uses Steampipe, SQLite, transform and
// Stave as libraries. For each IAM Vulnerable lab it sets the lab up on the
// AWS emulator, runs the pipeline (collect -> preprocess -> transform ->
// apply -> findings -> remediate), prints the findings and the commands that
// fix them, and destroys the lab. It never runs those commands.
//
// Exit codes: 0 every lab gave its expected result, 1 at least one did not,
// 2 bad input, or setup, collection or evaluation failed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/sufield/stave/examples/apps/iam/lab"
	"github.com/sufield/stave/examples/apps/iam/utils"
)

func main() {
	// pipeline.env and lab/lab.env, read once: Go has no defaults.
	ps, err := utils.ReadSettings()
	if err != nil {
		fail(err)
	}
	ls, err := lab.ReadSettings()
	if err != nil {
		fail(err)
	}
	names := flag.String("labs", ls.Labs, "labs to run: numbers or names separated by commas, or all")
	flag.Parse()
	if flag.NArg() > 0 {
		fail(fmt.Errorf("unexpected argument %q; the only flag is -labs", flag.Arg(0)))
	}
	labs, err := lab.FindLabs(*names)
	if err != nil {
		fail(err)
	}
	for _, l := range labs { // an old result must not pass for this run's
		if err := os.Remove(l.DB(ls.Out)); err != nil && !errors.Is(err, os.ErrNotExist) {
			fail(err)
		}
	}
	conn, err := lab.LocalEmulator(ls) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	conn.Region, conn.Retries = ps.Region, ps.Retries
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	detected := 0
	for _, l := range labs {
		fmt.Fprintln(os.Stderr, "running", l.Name)
		ok, err := runLab(ctx, ps, ls, conn, l)
		if err != nil {
			fail(fmt.Errorf("%s: %w", l.Name, err))
		}
		if ok {
			detected++
		}
	}
	fmt.Println("\nRun one fix at a time. Then take a new snapshot before the next one, because each fix is written from this snapshot.")
	fmt.Printf("\n%d of %d labs detected\n", detected, len(labs))
	if detected < len(labs) {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "iam:", err)
	os.Exit(2)
}

// runLab sets one lab up, runs the pipeline on it, prints its report, and
// says whether the lab's expected finding is there.
func runLab(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection, l lab.Lab) (detected bool, err error) {
	// Set the lab up on the emulator, and destroy it whatever happens next.
	client, err := conn.Client()
	if err != nil {
		return false, err
	}
	destroy, err := lab.Deploy(ctx, l, conn, client, ls)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, destroy()) }()

	findings, err := runPipeline(ctx, ps, conn, l.DB(ls.Out))
	if err != nil {
		return false, err
	}

	// Compare with the expected result, then print the report view.
	detected = l.DetectedIn(findings, ls.Account)
	verdict := "as expected"
	if !detected {
		verdict = "NOT as expected"
	}
	fmt.Printf("\n%s: %s\n", l.Name, verdict)
	if err := utils.PrintReport(ctx, os.Stdout, l.DB(ls.Out)); err != nil {
		return false, fmt.Errorf("report: %w", err)
	}
	return detected, nil
}

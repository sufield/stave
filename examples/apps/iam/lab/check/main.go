// Command check sets labs up on the AWS emulator one after the other, runs the
// pipeline on each, compares its findings with the lab's entry in lab/labs.go,
// and removes the lab. It tests the pipeline: it prints no fix and runs none.
//
// Exit codes: 0 every lab's problem was found, 1 at least one was not, 2 bad
// input, setup, collection or evaluation failed, or Ctrl-C.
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
	// pipeline.env and lab/lab.env, read once: Go has no defaults.
	ps, err := utils.ReadSettings()
	if err != nil {
		fail(err)
	}
	ls, err := lab.ReadSettings()
	if err != nil {
		fail(err)
	}
	names := flag.String("labs", ls.CheckLabs, "labs to check: numbers or names separated by commas, or all")
	flag.Parse()
	if flag.NArg() > 0 {
		fail(fmt.Errorf("unexpected argument %q; the only flag is -labs", flag.Arg(0)))
	}
	labs, err := lab.FindLabs(*names)
	if err != nil {
		fail(err)
	}
	// An old result must not pass for this run's. make check-labs also removed
	// the lab of make demo: with no before.db, make verify says to run it first.
	old := []string{filepath.Join(ls.Out, "before.db"), filepath.Join(ls.Out, "after.db")}
	for _, l := range labs {
		old = append(old, l.DB(ls.Out))
	}
	for _, db := range old {
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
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
		ok, err := check(ctx, ps, ls, conn, l)
		if err != nil {
			fail(fmt.Errorf("%s: %w", l.Name, err))
		}
		result := "found"
		if ok {
			detected++
		} else {
			result = "NOT FOUND"
		}
		fmt.Printf("%-9s  %s\n", result, l.Name)
	}
	fmt.Printf("\n%d of %d labs detected\n", detected, len(labs))
	if detected < len(labs) {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "check:", err)
	os.Exit(2)
}

// check sets l up, runs the pipeline on it, removes it, and says whether its
// expected finding is there.
func check(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection, l lab.Lab) (detected bool, err error) {
	client, err := conn.Client()
	if err != nil {
		return false, err
	}
	destroy, err := lab.Deploy(ctx, l, conn, client, ls)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, destroy()) }()
	findings, err := pipeline.Run(ctx, ps, conn, l.DB(ls.Out))
	return l.DetectedIn(findings, ls.Account), err
}

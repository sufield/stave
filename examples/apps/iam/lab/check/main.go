// Command check sets labs up on the AWS emulator one after the other, runs the
// pipeline on each, compares all its findings with the lab's entry in lab/labs.go,
// and removes the lab. It does the same with three harmless scenarios, where nothing
// must be found, with a user who can delete the Deny on themselves, and with users who
// can create the role or group that makes them admin. Then it refuses each AWS call that the pipeline makes, and cuts
// long lists off, to check that the run stops, and checks that every permissions
// boundary is collected. It prints no fix and runs none.
//
// Exit codes: 0 every check passed, 1 if not, 2 bad input, setup, collection or
// evaluation failed, or Ctrl-C.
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

// harmless are the scenarios where nothing must be found.
var harmless = []string{"harmless-user", "harmless-role", "harmless-policy"}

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
	for _, name := range append(harmless, lab.OwnDeny.Name) {
		old = append(old, lab.Lab{Name: name}.DB(ls.Out))
	}
	for _, l := range lab.NewTargets {
		old = append(old, l.DB(ls.Out))
	}
	for _, db := range old {
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			fail(err)
		}
	}
	conn, err := lab.LocalEmulator(ls, ps.Region, ps.Retries) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	os.Setenv("STEAMPIPE_LOG_LEVEL", "OFF") // it logs every refused call; Run's error names it
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	right := 0
	for _, l := range labs {
		missing, extra, err := check(ctx, ps, ls, conn, l)
		if err != nil {
			fail(fmt.Errorf("%s: %w", l.Name, err))
		}
		result := "found"
		if len(missing)+len(extra) == 0 {
			right++
		} else {
			result = "WRONG"
		}
		fmt.Printf("%-9s  %s\n", result, l.Name)
		for _, m := range missing {
			fmt.Printf("%-9s  missing  %s\n", "", m)
		}
		for _, e := range extra {
			fmt.Printf("%-9s  extra    %s\n", "", e)
		}
	}
	// Each alone: together, the user of the first could take over the user of the second.
	harmful := 0
	for _, name := range harmless {
		_, extra, err := check(ctx, ps, ls, conn, lab.Lab{Name: name})
		if err != nil {
			fail(fmt.Errorf("%s: %w", name, err))
		}
		harmful += len(extra)
		for _, e := range extra {
			fmt.Printf("%-9s  %s: extra %s\n", "WRONG", name, e)
		}
	}
	if harmful == 0 {
		fmt.Printf("%-9s  %d scenarios with nothing to gain: nothing was found\n", "harmless", len(harmless))
	}
	missing, extra, err := check(ctx, ps, ls, conn, lab.OwnDeny)
	if err != nil {
		fail(fmt.Errorf("%s: %w", lab.OwnDeny.Name, err))
	}
	for _, m := range missing {
		fmt.Printf("%-9s  %s: missing %s\n", "WRONG", lab.OwnDeny.Name, m)
	}
	for _, e := range extra {
		fmt.Printf("%-9s  %s: extra %s\n", "WRONG", lab.OwnDeny.Name, e)
	}
	ownDeny := len(missing) + len(extra)
	if ownDeny == 0 {
		fmt.Printf("%-9s  a Deny that the user can delete: the path behind it was found\n", "own deny")
	}
	newTargets := 0
	for _, l := range lab.NewTargets {
		missing, extra, err := check(ctx, ps, ls, conn, l)
		if err != nil {
			fail(fmt.Errorf("%s: %w", l.Name, err))
		}
		for _, m := range missing {
			fmt.Printf("%-9s  %s: missing %s\n", "WRONG", l.Name, m)
		}
		for _, e := range extra {
			fmt.Printf("%-9s  %s: extra %s\n", "WRONG", l.Name, e)
		}
		newTargets += len(missing) + len(extra)
	}
	if newTargets == 0 {
		fmt.Printf("%-9s  a role and a group that the user can create: both paths were found\n", "new")
	}
	calls, wrong, err := checkRefused(ctx, ps, ls, conn)
	if err != nil {
		fail(fmt.Errorf("refused calls: %w", err))
	}
	for _, w := range wrong {
		fmt.Printf("%-9s  %s\n", "NOT SAFE", w)
	}
	if len(wrong) == 0 {
		fmt.Printf("%-9s  %d AWS calls, each refused in %d ways: every run stopped\n", "refused", calls, len(answers))
	}
	cut, err := checkCut(ctx, ps, ls, conn)
	if err != nil {
		fail(fmt.Errorf("cut lists: %w", err))
	}
	for _, c := range cut {
		fmt.Printf("%-9s  %s\n", "NOT SAFE", c)
	}
	if len(cut) == 0 {
		fmt.Printf("%-9s  %d lists, each cut off after its first page: every run stopped\n", "cut off", len(cutLists))
	}
	boundaries, err := checkBoundaries(ctx, ps, ls, conn)
	if err != nil {
		fail(fmt.Errorf("boundaries: %w", err))
	}
	for _, b := range boundaries {
		fmt.Printf("%-9s  %s\n", "NOT SAFE", b)
	}
	if len(boundaries) == 0 {
		fmt.Printf("%-9s  4 permissions boundaries, on users and on roles: each one was applied\n", "boundary")
	}
	fmt.Printf("\n%d of %d labs have every finding they should, and no other\n", right, len(labs))
	if right < len(labs) || harmful+ownDeny+newTargets+len(wrong)+len(cut)+len(boundaries) > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "check:", err)
	os.Exit(2)
}

// check sets l up, runs the pipeline on it, removes it, and says which of its
// findings are missing and which ones it should not have.
func check(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection, l lab.Lab) (missing, extra []string, err error) {
	client, err := conn.Client()
	if err != nil {
		return nil, nil, err
	}
	destroy, err := lab.Deploy(ctx, l, conn, client, ls)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, destroy()) }()
	findings, err := pipeline.Run(ctx, ps, conn, l.DB(ls.Out))
	missing, extra = l.Diff(findings, ls.Account)
	return missing, extra, err
}

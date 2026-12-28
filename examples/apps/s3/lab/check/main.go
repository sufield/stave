// Command check tests that a snapshot is complete or there is none. It sets the
// lab up on the AWS emulator, refuses each AWS call that the pipeline makes, one
// at a time, and cuts the list of buckets off after its first page. Every run
// must stop, name the call or the bucket, and leave no file: "AWS refused" and
// "there is more" must never read as "there is none". Then it removes the lab.
//
// Exit codes: 0 every run stopped, 1 if not, 2 bad input, setup or collection
// failed, or Ctrl-C.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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
	// make check-lab also removed the lab of make demo: with no before.db, make
	// verify says to run it first.
	for _, db := range []string{"before.db", "after.db"} {
		if err := os.Remove(filepath.Join(ls.Out, db)); err != nil && !errors.Is(err, os.ErrNotExist) {
			fail(err)
		}
	}
	conn, err := lab.LocalEmulator(ls, ps.Region, ps.Retries) // refuses anything but the local emulator
	if err != nil {
		fail(err)
	}
	if err := utils.RestartClean(conn); err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ok, err := check(ctx, ps, ls, conn)
	if err != nil {
		fail(err)
	}
	if !ok {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "check:", err)
	os.Exit(2)
}

// check sets the lab up, runs the pipeline behind a proxy that answers one call
// wrongly each time, and removes the lab.
func check(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (ok bool, err error) {
	destroy, err := lab.Deploy(ctx, conn, ls)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, destroy()) }()
	p, stop, err := listen(conn)
	if err != nil {
		return false, err
	}
	defer stop()
	conn.Endpoint = p.address

	db := filepath.Join(ls.Out, "check.db")
	defer os.Remove(db)
	run := func() (left []string, err error) {
		if err := os.Remove(db); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		_, err = pipeline.Run(ctx, ps, conn, db)
		left, _ = filepath.Glob(db + "*")
		return left, err
	}
	if _, err := run(); err != nil {
		return false, fmt.Errorf("with every call answered: %w", err)
	}
	calls := p.seen()
	ok = true
	// wantStopped runs the pipeline, which must fail and say name.
	wantStopped := func(what, name string) error {
		left, err := run()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil || !strings.Contains(err.Error(), name) || len(left) > 0 {
			ok = false
			fmt.Printf("NOT SAFE  %s: error %v, files %v\n", what, err, left)
		}
		return nil
	}
	for _, call := range calls {
		for i, answer := range answers {
			p.set(call, i, false)
			action, _, _ := strings.Cut(call, " ")
			if call == "HeadBucket" && answer.code == "NoSuchBucket" {
				action = "bucket not found" // all that the AWS SDK says
			}
			if err := wantStopped(call+" "+answer.code, action); err != nil {
				return false, err
			}
		}
	}
	p.set("", 0, true)
	if err := wantStopped("the list of buckets cut off", "bucket "+hidden); err != nil {
		return false, err
	}
	if ok {
		fmt.Printf("refused  %d AWS calls, each in %d ways: every run stopped\n         %s\ncut off  the list of buckets after its first page: the run stopped\n",
			len(calls), len(answers), strings.Join(calls, ", "))
	}
	return ok, nil
}

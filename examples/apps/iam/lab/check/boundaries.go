package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sufield/stave/examples/apps/iam/lab"
	"github.com/sufield/stave/examples/apps/iam/pipeline"
	"github.com/sufield/stave/examples/apps/iam/utils"
)

// checkBoundaries runs the pipeline on lab/scenarios/boundaries.tf: users and
// roles with four different permissions boundaries, one of them AWS's own. It
// returns what is wrong: the pipeline's error, or a boundary judged wrongly.
func checkBoundaries(ctx context.Context, ps utils.Settings, ls lab.Settings, conn utils.Connection) (wrong []string, err error) {
	client, err := conn.Client()
	if err != nil {
		return nil, err
	}
	destroy, err := lab.Deploy(ctx, lab.Lab{Name: "boundaries"}, conn, client, ls)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, destroy()) }()
	db := filepath.Join(ls.Out, "boundaries.db")
	defer os.Remove(db)
	findings, err := pipeline.Run(ctx, ps, conn, db)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return []string{fmt.Sprintf("boundaries: %v", err)}, nil
	}
	// Not the "blocked" ones: their boundary doesn't allow it.
	open := lab.Lab{
		Principals: []string{"user/boundaries-open-one", "user/boundaries-open-two", "role/boundaries-open-one", "role/boundaries-open-two"},
		Controls:   []string{"CTL.IAM.ESCALATE.CREATEACCESSKEY.001"},
	}
	missing, extra := open.Diff(findings, ls.Account)
	for _, m := range missing {
		wrong = append(wrong, "boundaries: missing "+m)
	}
	for _, e := range extra {
		wrong = append(wrong, "boundaries: extra "+e)
	}
	return wrong, nil
}

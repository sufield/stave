package plan

import (
	"errors"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/cmd/cmdutil/compose"

	"github.com/spf13/cobra"

	"github.com/sufield/stave/internal/cli/ui"
)

var (
	errNoInput   = errors.New("provide --services (e.g. iam,s3), --pack <name>, --observations <dir> or --packs")
	errBothInput = errors.New("use only one of --services, --pack, --observations and --packs")
)

type options struct {
	services []string
	pack     string
	format   string
	controls compose.ControlFlags
	spec     compose.ControlSpec

	observations string // readiness of collected snapshots
	chains       string
	noPager      bool
	packs        bool // list concern packs
}

func addFlags(cmd *cobra.Command, o *options) {
	f := cmd.Flags()
	f.StringSliceVar(&o.services, "services", nil,
		"AWS services to preview (comma-separated), e.g. iam,s3,ec2")
	f.StringVar(&o.pack, "pack", "", "preview a named pack instead of services")
	f.StringVarP(&o.format, "format", "f", "text", "output format: text, json")
	cliflags.MustComplete(cmd, "format", cliflags.FormatsTextJSON...)
	o.controls.Register(cmd, true)
	f.StringVarP(&o.observations, "observations", "o", "",
		"report what the catalog can and cannot evaluate against these snapshots")
	f.StringVar(&o.chains, "chains", "", "chain catalog directory, with --observations, instead of the built-in chains")
	f.BoolVar(&o.noPager, "no-pager", false, "never page output, even on a terminal")
	f.BoolVar(&o.packs, "packs", false, "list concern packs and their control counts")
}

func (o *options) Prepare(cmd *cobra.Command) error {
	spec, err := o.controls.Spec(cmd)
	if err != nil {
		return err //nolint:wrapcheck // names the flag and carries the fix (exit 2).
	}
	o.spec = spec
	if (len(o.services) > 0 || o.pack != "" || o.packs) && !cmd.Flags().Changed("observations") {
		o.observations = "" // STAVE_OBSERVATIONS is for all commands; the flags choose this mode
	}
	modes := 0
	for _, set := range []bool{len(o.services) > 0, o.pack != "", o.observations != "", o.packs} {
		if set {
			modes++
		}
	}
	switch {
	case modes == 0:
		return &ui.UserError{Err: errNoInput}
	case modes > 1:
		return &ui.UserError{Err: errBothInput}
	}
	if _, err := NewRenderer(o.format); err != nil {
		return &ui.UserError{Err: err}
	}
	if o.observations == "" {
		return cliflags.RequireWith(cmd, "observations", "chains", "no-pager") //nolint:wrapcheck // names both flags (exit 2).
	}
	return compose.CheckObservations(cmd, o.observations) //nolint:wrapcheck // names the flag and carries the fix (exit 2).
}

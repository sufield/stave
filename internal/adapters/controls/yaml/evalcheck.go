package yaml

import (
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/sufield/stave/internal/collectorcontract"
	contractschema "github.com/sufield/stave/internal/contracts/schema"
	appcontracts "github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/controlcheck"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/diag"
)

// contractTypes indexes the collector contract's field types.
var contractTypes = sync.OnceValues(func() (func(field string) string, error) {
	contract, err := collectorcontract.Load()
	if err != nil {
		return nil, fmt.Errorf("load collector contract: %w", err)
	}
	idx := contract.FieldIndex()
	return func(field string) string {
		if e := idx[field]; e != nil {
			return e.Type
		}
		return ""
	}, nil
})

// ContractFieldType returns the collector contract's type for a field
// (a path without the "properties." prefix), or "" when it is not listed.
func ContractFieldType() (func(field string) string, error) { return contractTypes() }

// WithWarnings writes the evaluation-safety warnings to w, one line per
// control and rule. Without it, or with a nil w, they go to slog at debug level.
func WithWarnings(w io.Writer) LoaderOption {
	return func(l *ControlLoader) { l.warnings = w }
}

// evalCheck runs the rules that can change a verdict (controlcheck.Eval)
// on a user control. An error-level finding refuses the control; a
// warning-level one (the control declares a spec version before the rule)
// is reported and the control still loads.
func (l *ControlLoader) evalCheck(data []byte, path string, ctl *policy.ControlDefinition) error {
	contractType, err := contractTypes()
	if err != nil {
		return err
	}
	findings := controlcheck.Check(ctl, controlcheck.Eval, controlcheck.Lookups{
		ContractType: contractType,
		AssetField:   contractschema.AssetField,
	})
	if len(findings) == 0 {
		return nil
	}
	seen := map[diag.RuleID]bool{}
	for _, f := range Locate(data, path, findings) {
		line, _ := f.Resource.Get("line")
		if f.IsError() {
			return &appcontracts.FixableError{
				Err:    fmt.Errorf("%s:%s: %s: %s", path, line, f.RuleID, f.Message),
				Fix:    f.Remediation,
				Reason: "The control declares dsl_version " + ctl.DSLVersion + ", for which this defect is an error: evaluating the control could report an unsafe asset as safe.",
			}
		}
		if seen[f.RuleID] {
			continue
		}
		seen[f.RuleID] = true
		if l.warnings == nil {
			slog.Debug("control evaluation-safety warning", "control_id", ctl.ID, "rule", f.RuleID, "path", path, "line", line)
			continue
		}
		fmt.Fprintf(l.warnings, "warning: %s: %s at %s:%s: %s. Fix: %s\n", ctl.ID, f.RuleID, path, line, f.Message, f.Remediation)
	}
	return nil
}

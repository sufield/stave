package exempt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	ctlbuiltin "github.com/sufield/stave/internal/adapters/controls/builtin"
	"github.com/sufield/stave/internal/adapters/controls/controlset"
	"github.com/sufield/stave/internal/adapters/predicate"
	appexempt "github.com/sufield/stave/internal/app/exempt"
	"github.com/sufield/stave/internal/cli/ui"
	"github.com/sufield/stave/internal/controldata"
	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/contracts"
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/pkg/stave"
)

// AcknowledgmentInput parameterizes [AddAcknowledgment]. Compensating is a
// comma-separated list of compensating control IDs (split internally).
type AcknowledgmentInput struct {
	ControlID     stave.ControlID
	AssetID       string
	Reason        string
	Approver      string
	Expires       string
	Compensating  string
	ReviewCadence string          // e.g. "annual", "quarterly", "90d"
	Controls      controlset.Spec // --controls: where the user's own controls are
}

// ExceptionInput parameterizes [AddException].
type ExceptionInput struct {
	ControlID stave.ControlID
	AssetID   string
	Expires   string
	Reason    string

	Controls controlset.Spec // --controls: where the user's own controls are
}

// update changes the acceptance file. now is the time of the change, RFC3339.
func update(file string, allowSymlink bool, command string, change func(f *appexempt.AcceptanceFile, now string) error) error {
	now := time.Now().UTC().Format(time.RFC3339)
	err := appexempt.Update(file, command, now, allowSymlink, func(f *appexempt.AcceptanceFile) error { return change(f, now) })
	if errors.Is(err, fsutil.ErrLocked) {
		return &ui.UserError{Err: err}
	}
	return err //nolint:wrapcheck // names the file.
}

// AddAcknowledgment appends a formal risk acceptance to the acceptance file
// and saves it with an audit trail. It is the library entry point behind
// `stave exempt acknowledge`.
func AddAcknowledgment(file string, allowSymlink bool, in AcknowledgmentInput) error {
	var comps []kernel.ControlID
	for id := range strings.SplitSeq(in.Compensating, ",") {
		if id = strings.TrimSpace(id); id != "" {
			comps = append(comps, kernel.ControlID(id))
		}
	}
	if err := checkControls(in.Controls, in.ControlID, comps); err != nil {
		return err
	}
	reviewBy, err := computeReviewBy(in.ReviewCadence, time.Now().UTC())
	if err != nil {
		return err
	}
	return update(file, allowSymlink, "stave exempt acknowledge", func(f *appexempt.AcceptanceFile, now string) error {
		if err := f.AddAcknowledgment(appexempt.AcknowledgmentEntry{
			ControlID:            in.ControlID,
			AssetID:              asset.ID(in.AssetID),
			Reason:               in.Reason,
			Approver:             in.Approver,
			ExpiryDate:           in.Expires,
			ReviewBy:             reviewBy,
			ReviewCadence:        in.ReviewCadence,
			CompensatingControls: comps,
		}, now); err != nil {
			return err //nolint:wrapcheck // says what is wrong.
		}
		return nil
	})
}

// computeReviewBy derives the next review date from a cadence string.
// Returns "" if cadence is empty.
func computeReviewBy(cadence string, now time.Time) (string, error) {
	if cadence == "" {
		return "", nil
	}
	switch strings.ToLower(cadence) {
	case "annual", "yearly":
		return now.AddDate(1, 0, 0).Format("2006-01-02"), nil
	case "semi-annual", "biannual":
		return now.AddDate(0, 6, 0).Format("2006-01-02"), nil
	case "quarterly":
		return now.AddDate(0, 3, 0).Format("2006-01-02"), nil
	case "monthly":
		return now.AddDate(0, 1, 0).Format("2006-01-02"), nil
	default:
		d, err := kernel.ParseDuration(cadence)
		if err != nil || d < 24*time.Hour {
			return "", contracts.NewFixableError(fmt.Errorf("--review-cadence %q sets no review date", cadence),
				"Use annual, semi-annual, quarterly, monthly, or a duration of at least a day, such as 90d.", "")
		}
		return now.Add(d).Format("2006-01-02"), nil
	}
}

// checkControls refuses an ID that no control has: the entry would never
// apply. spec names the folders with the user's own controls, if any.
func checkControls(spec controlset.Spec, id kernel.ControlID, compensating []kernel.ControlID) error {
	known, err := ctlbuiltin.ControlIDs()
	if err != nil {
		return fmt.Errorf("list built-in controls: %w", err)
	}
	if dirs := spec.Dirs(); len(dirs) > 0 {
		own, err := controlset.Spec{Sources: dirs}.Load(context.Background(), nil)
		if err != nil {
			return &ui.UserError{Err: fmt.Errorf("--controls: %w", err)}
		}
		for i := range own {
			known = append(known, own[i].ID)
		}
	}
	check := func(flag string, id kernel.ControlID) error {
		if slices.Contains(known, id) {
			return nil
		}
		return contracts.NewFixableError(fmt.Errorf("%s: no control has the ID %q", flag, id),
			"Correct the ID (docs/controls/reference lists the built-in ones), or for a control of your own, give its folder with --controls.",
			"The entry would never apply.")
	}
	if err := check("--control-id", id); err != nil {
		return err
	}
	for _, c := range compensating {
		if err := check("--compensating", c); err != nil {
			return err
		}
	}
	return nil
}

// AddException appends an operational suppression to the acceptance file. It
// is the library entry point behind `stave exempt except`.
func AddException(file string, allowSymlink bool, in ExceptionInput) error {
	if err := checkControls(in.Controls, in.ControlID, nil); err != nil {
		return err
	}
	return update(file, allowSymlink, "stave exempt except", func(f *appexempt.AcceptanceFile, now string) error {
		if err := f.AddException(appexempt.ExceptionEntry{
			ControlID:  in.ControlID,
			AssetID:    in.AssetID,
			ExpiryDate: in.Expires,
			Reason:     in.Reason,
		}, now); err != nil {
			return err //nolint:wrapcheck // says what is wrong.
		}
		return nil
	})
}

// AddAssetExemption appends a scope exclusion (exempted asset pattern) to the
// acceptance file. It is the library entry point behind `stave exempt asset`.
func AddAssetExemption(file string, allowSymlink bool, pattern, reason string) error {
	return update(file, allowSymlink, "stave exempt asset", func(f *appexempt.AcceptanceFile, _ string) error {
		if err := f.AddExemption(appexempt.ExemptionEntry{AssetPattern: pattern, Reason: reason}); err != nil {
			return err //nolint:wrapcheck // says what is wrong.
		}
		return nil
	})
}

// RemoveAcceptance marks an acknowledgment (control_id@asset_id) as revoked,
// preserving it with an audit trail. It is the library entry point behind
// `stave exempt remove`.
func RemoveAcceptance(file string, allowSymlink bool, id string) error {
	return update(file, allowSymlink, "stave exempt remove", func(f *appexempt.AcceptanceFile, now string) error {
		if err := f.Remove(id, now); err != nil {
			return err //nolint:wrapcheck // says what is wrong.
		}
		return nil
	})
}

// ListAcceptances renders the active acceptances (filtered by listType and
// showExpired) in the requested format (table | json). It is the library
// entry point behind `stave exempt list`.
func ListAcceptances(file, format, listType string, showExpired bool) ([]byte, error) {
	f, err := appexempt.Load(file)
	if err != nil {
		return nil, err //nolint:wrapcheck // names the file and carries the fix.
	}
	var buf bytes.Buffer
	if err := appexempt.WriteList(&buf, f, format, listType, showExpired, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("write list: %w", err)
	}
	return buf.Bytes(), nil
}

// ExemptValidationResult separates structural errors from overdue-review warnings.
type ExemptValidationResult struct {
	Errors   []string
	Warnings []string
}

// HasErrors reports whether any validation errors were found.
func (r *ExemptValidationResult) HasErrors() bool {
	return r != nil && len(r.Errors) > 0
}

// HasWarnings reports whether any validation warnings were found.
func (r *ExemptValidationResult) HasWarnings() bool {
	return r != nil && len(r.Warnings) > 0
}

// IsValid reports whether the validation passed without errors (or warnings if strict).
func (r *ExemptValidationResult) IsValid(strict bool) bool {
	if r == nil {
		return false
	}
	if r.HasErrors() {
		return false
	}
	if strict && r.HasWarnings() {
		return false
	}
	return true
}

// HasNoIssues reports whether there are neither errors nor warnings.
func (r *ExemptValidationResult) HasNoIssues() bool {
	return r != nil && !r.HasErrors() && !r.HasWarnings()
}

// ValidateAcceptances checks the acceptance file for required fields, date
// formats, and structural correctness, cross-referencing compensating
// controls against the built-in catalog. It is the library entry point
// behind `stave exempt validate`.
func ValidateAcceptances(file string) (*ExemptValidationResult, error) {
	f, err := appexempt.Load(file)
	if err != nil {
		return nil, err //nolint:wrapcheck // names the file and carries the fix.
	}
	knownIDs := make(map[stave.ControlID]struct{})
	store := ctlbuiltin.NewControlStore(controldata.FS, ".", ctlbuiltin.WithAliasResolver(predicate.ResolverFunc()))
	if controls, loadErr := store.All(); loadErr == nil {
		for i := range controls {
			knownIDs[controls[i].ID] = struct{}{}
		}
	}
	return &ExemptValidationResult{
		Errors:   f.ValidateWithCatalog(knownIDs),
		Warnings: f.OverdueReviews(time.Now().UTC()),
	}, nil
}

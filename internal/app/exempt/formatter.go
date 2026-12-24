package exempt

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// WriteList renders an acceptance file as either a structured table
// (default) or JSON. The listType filters which sections appear:
// "all" shows acknowledgments + exceptions + exemptions; specific
// types restrict to one section. showExpired includes revoked /
// expired acknowledgments in the table view.
//
// JSON output ignores listType and showExpired — JSON consumers
// filter their own view from the full document. Mixing wire-format
// and view-filtering on the same flag would diverge between
// human-readable and machine-readable output.
func WriteList(w io.Writer, f *AcceptanceFile, format, listType string, showExpired bool) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(f)
	}

	acks, exceptions, exemptions := f.ActiveCount()
	fmt.Fprintf(w, "Risk Acceptances: %d acknowledgments, %d exceptions, %d exemptions\n\n",
		acks, exceptions, exemptions)

	if listType == "all" || listType == "acknowledgment" {
		writeAcknowledgments(w, f.Acknowledgments, showExpired)
	}
	if listType == "all" || listType == "exception" {
		writeExceptions(w, f.Exceptions)
	}
	if listType == "all" || listType == "exemption" {
		writeExemptions(w, f.Exemptions)
	}
	return nil
}

func writeAcknowledgments(w io.Writer, acks []AcknowledgmentEntry, showExpired bool) {
	for i := range acks {
		a := &acks[i]
		if !showExpired && a.IsInactive() {
			continue
		}
		fmt.Fprintf(w, "  [ACK]  %-40s  expires %s  %s  %s\n",
			a.ID, a.ExpiryDate, a.Approver, strings.ToUpper(string(a.Status)))
	}
}

func writeExceptions(w io.Writer, exceptions []ExceptionEntry) {
	for _, e := range exceptions {
		exp := "never"
		if e.ExpiryDate != "" {
			exp = e.ExpiryDate
		}
		fmt.Fprintf(w, "  [EXC]  %s@%s  expires %s\n", e.ControlID, e.AssetID, exp)
	}
}

func writeExemptions(w io.Writer, exemptions []ExemptionEntry) {
	for _, e := range exemptions {
		fmt.Fprintf(w, "  [EXM]  %s  %s\n", e.AssetPattern, e.Reason)
	}
}

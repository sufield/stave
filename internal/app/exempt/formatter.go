package exempt

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// WriteList renders an acceptance file as either a structured table
// (default) or JSON. The listType filters which sections appear:
// "all" shows acknowledgments + exceptions + exemptions; specific
// types restrict to one section. showExpired includes what is revoked or past
// its expiry date at now. Both mean the same in the table and in JSON.
func WriteList(w io.Writer, f *AcceptanceFile, format, listType string, showExpired bool, now time.Time) error {
	listed := *f
	listed.Acknowledgments = slices.Clone(f.Acknowledgments)
	for i := range listed.Acknowledgments {
		a := &listed.Acknowledgments[i]
		if days, ok := a.DaysRemaining(now); ok && days.IsExpired() && a.IsActive() {
			a.Status = AckStatusExpired // the file isn't rewritten when the date passes
		}
	}
	if !showExpired {
		listed.Acknowledgments = slices.DeleteFunc(listed.Acknowledgments, func(a AcknowledgmentEntry) bool { return a.IsInactive() })
		listed.Exceptions = slices.DeleteFunc(slices.Clone(f.Exceptions), func(e ExceptionEntry) bool { return e.isExpired(now) })
	}
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if listType != "all" && listType != "acknowledgment" {
			listed.Acknowledgments = nil
		}
		if listType != "all" && listType != "exception" {
			listed.Exceptions = nil
		}
		if listType != "all" && listType != "exemption" {
			listed.Exemptions = nil
		}
		return enc.Encode(&listed)
	}

	acks, exceptions, exemptions := listed.ActiveCount()
	fmt.Fprintf(w, "Risk Acceptances: %d acknowledgments, %d exceptions, %d exemptions\n\n",
		acks, exceptions, exemptions)

	if listType == "all" || listType == "acknowledgment" {
		writeAcknowledgments(w, listed.Acknowledgments)
	}
	if listType == "all" || listType == "exception" {
		writeExceptions(w, listed.Exceptions)
	}
	if listType == "all" || listType == "exemption" {
		writeExemptions(w, f.Exemptions)
	}
	return nil
}

func writeAcknowledgments(w io.Writer, acks []AcknowledgmentEntry) {
	for i := range acks {
		a := &acks[i]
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

func (e ExceptionEntry) isExpired(now time.Time) bool {
	days, ok := (&AcknowledgmentEntry{ExpiryDate: e.ExpiryDate}).DaysRemaining(now)
	return ok && days.IsExpired()
}

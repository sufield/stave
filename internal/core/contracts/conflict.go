package contracts

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
)

// RejectConflicts returns an error when two snapshots captured at the same
// time describe one asset or identity differently: nothing says which is
// right, so the file name would decide. An exact copy is harmless. files[i]
// says where snapshots[i] comes from.
func RejectConflicts(snapshots []asset.Snapshot, files []string) error {
	type key struct {
		at   time.Time
		kind string
		id   asset.ID
	}
	type place struct {
		file string
		a    asset.Asset
	}
	perTime := map[time.Time]int{}
	for i := range snapshots {
		perTime[snapshots[i].CapturedAt.UTC()]++
	}
	seen := map[key]place{}
	conflicts := map[key]bool{}
	var msg func(id string, fields []string) string // about the first conflict
	var id string
	var fields []string
	check := func(k key, file string, a asset.Asset) {
		prev, ok := seen[k]
		if !ok {
			seen[k] = place{file, a}
			return
		}
		differ := differingFields(prev.a, a)
		if len(differ) == 0 {
			return
		}
		conflicts[k] = true
		if msg != nil {
			return
		}
		id, fields = string(k.id), differ
		msg = func(id string, fields []string) string {
			more := ""
			if n := len(conflicts) - 1; n > 0 {
				more = fmt.Sprintf(" (and %d more like this)", n)
			}
			return fmt.Sprintf("%s and %s were both captured at %s but describe %s %q differently: %s%s",
				prev.file, file, k.at.Format(time.RFC3339), k.kind, id, strings.Join(fields, ", "), more)
		}
	}
	for i := range snapshots {
		snap := &snapshots[i]
		at := snap.CapturedAt.UTC()
		if perTime[at] < 2 {
			continue
		}
		for _, a := range snap.Assets {
			check(key{at, "asset", a.ID}, files[i], a)
		}
		for _, ident := range snap.Identities {
			check(key{at, "identity", ident.ID}, files[i], asset.Asset{ID: ident.ID, Type: ident.Type, Vendor: ident.Vendor, Properties: ident.Properties, Source: ident.Source})
		}
	}
	if msg == nil {
		return nil
	}
	return &FixableError{
		Err:    errors.New(msg(id, fields)),
		Fix:    "Delete the file that is wrong, or collect again: each run needs its own captured_at.",
		Reason: "With two answers for the same moment, Stave would have to guess, and could miss a finding.",
		Sanitized: func(s kernel.Sanitizer) string {
			if n, ok := s.(interface{ AddNames(...asset.Snapshot) }); ok {
				n.AddNames(snapshots...) // a property path can hold a name as a key
			}
			masked := make([]string, len(fields))
			for i, f := range fields {
				masked[i] = kernel.SanitizePropertyPath(f, s)
			}
			return msg(s.ID(id), masked)
		},
	}
}

// differingFields names what differs between two entries for one ID.
func differingFields(a, b asset.Asset) []string {
	var out []string
	for _, d := range asset.DiffAssets(a, b) {
		out = append(out, strings.TrimPrefix(strings.TrimPrefix(d.Attribute, "_meta."), "properties."))
	}
	if !reflect.DeepEqual(a.Source, b.Source) {
		out = append(out, "source")
	}
	return out
}

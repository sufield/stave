package pack

import (
	"cmp"
	"slices"
	"strings"
)

// plan.go supports `stave plan`: which controls would evaluate for a set of
// services/packs. It is a view over pack resolution — it never evaluates
// anything, and it does not count: consumers aggregate the rows.

// ServiceControl is one control that would evaluate, with its service and
// severity.
type ServiceControl struct {
	ControlID string `json:"control_id"`
	Service   string `json:"service"`
	Severity  string `json:"severity"`
}

// ControlsByService returns one row per control in controlIDs, sorted by
// service then control ID. If services is non-empty, controls for other
// services are left out (they won't evaluate without that data).
func ControlsByService(controlIDs []string, catalog []ControlMeta, services []string) []ServiceControl {
	sevOf := make(map[string]string, len(catalog))
	for _, c := range catalog {
		sevOf[c.ID] = c.Severity
	}
	want := map[string]bool{}
	for _, s := range services {
		want[strings.ToLower(strings.TrimSpace(s))] = true
	}
	var out []ServiceControl
	for _, id := range controlIDs {
		svc := ServiceForControlID(id)
		if svc == "" || (len(want) > 0 && !want[svc]) {
			continue
		}
		out = append(out, ServiceControl{ControlID: id, Service: svc, Severity: strings.ToLower(sevOf[id])})
	}
	slices.SortFunc(out, func(a, b ServiceControl) int {
		return cmp.Or(cmp.Compare(a.Service, b.Service), cmp.Compare(a.ControlID, b.ControlID))
	})
	return out
}

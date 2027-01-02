package derive

import (
	"strings"

	"github.com/sufield/stave/internal/core/asset"
)

// EnrichServiceLinkedRoles sets identity.role.is_service_linked to true on each
// IAM role whose ARN shows that it is one. AWS keeps the path /aws-service-role/
// for these roles, so an own role can't have it. On any other role it writes
// nothing: the field stays as the collector left it.
//
// Raw snapshots are never mutated.
func EnrichServiceLinkedRoles(snapshots []asset.Snapshot) []asset.Snapshot {
	out := make([]asset.Snapshot, len(snapshots))
	for i, snap := range snapshots {
		out[i] = snap
		copied := false
		for j, a := range snap.Assets {
			if !a.IsType(IAMRoleType) || !hasServiceLinkedPath(string(a.ID)) {
				continue
			}
			if !copied {
				out[i].Assets = append([]asset.Asset(nil), snap.Assets...)
				copied = true
			}
			a.Properties = cloneStringAnyMap(a.Properties)
			childMap(childMap(a.Properties, "identity"), "role")["is_service_linked"] = true
			out[i].Assets[j] = a
		}
	}
	return out
}

// hasServiceLinkedPath reports whether arn is arn:<partition>:iam::<account>:role/aws-service-role/...
func hasServiceLinkedPath(arn string) bool {
	parts := strings.SplitN(arn, ":", 6)
	return len(parts) == 6 && parts[0] == "arn" && parts[2] == "iam" && strings.HasPrefix(parts[5], "role/aws-service-role/")
}

// childMap returns the map at key in m, and adds it if there is none.
func childMap(m map[string]any, key string) map[string]any {
	child, _ := m[key].(map[string]any)
	if child == nil {
		child = map[string]any{}
		m[key] = child
	}
	return child
}

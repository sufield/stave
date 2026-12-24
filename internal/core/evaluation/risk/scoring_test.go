package risk

import "testing"

func TestPermissionHas(t *testing.T) {
	full := PermFullControl
	if !full.Has(PermRead) {
		t.Error("FullControl should have Read")
	}
	if !full.Has(PermWrite | PermAdminWrite) {
		t.Error("FullControl should have Write|AdminWrite")
	}
	readOnly := PermRead
	if readOnly.Has(PermWrite) {
		t.Error("Read should not have Write")
	}
}

func TestPermissionOverlap(t *testing.T) {
	readOnly := PermRead
	if !readOnly.Overlap(PermRead | PermWrite) {
		t.Error("Read should overlap Read|Write")
	}
	if readOnly.Overlap(PermWrite | PermDelete) {
		t.Error("Read should not overlap Write|Delete")
	}
	writeDelete := PermWrite | PermDelete
	if !writeDelete.Overlap(PermWrite | PermAdminWrite | PermDelete) {
		t.Error("Write|Delete should overlap Write|AdminWrite|Delete")
	}
}

type testResolver struct {
	perms map[string]Permission
}

func (r testResolver) Resolve(action string) (Permission, bool) {
	p, ok := r.perms[action]
	return p, ok
}

func TestResolveActions(t *testing.T) {
	resolver := testResolver{perms: map[string]Permission{
		"*":            PermFullControl,
		"s3:getobject": PermRead,
		"s3:putobject": PermWrite,
		"s3:deletefoo": PermDelete,
	}}

	tests := []struct {
		name    string
		actions []string
		want    Permission
	}{
		{"wildcard", []string{"*"}, PermFullControl},
		{"single read", []string{"s3:getobject"}, PermRead},
		{"combined", []string{"s3:getobject", "s3:putobject"}, PermRead | PermWrite},
		{"unknown", []string{"ec2:run"}, 0},
		{"early exit on full control", []string{"*", "s3:getobject"}, PermFullControl},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolveActions(tt.actions, resolver)
			if got != tt.want {
				t.Errorf("ResolveActions(%v) = %v, want %v", tt.actions, got, tt.want)
			}
		})
	}
}

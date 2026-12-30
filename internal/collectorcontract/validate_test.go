package collectorcontract

import (
	"testing"

	"github.com/sufield/stave/internal/core/asset"
	"github.com/sufield/stave/internal/core/kernel"
)

var everyField = Lookups{Applies: func(string, string) bool { return true }}

func TestLoad(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if len(c.Entries) == 0 {
		t.Fatal("expected non-empty contract entries")
	}
	if c.Version != "1.0" {
		t.Errorf("expected version 1.0, got %q", c.Version)
	}
}

func TestFieldIndex(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	idx := c.FieldIndex()
	if _, ok := idx["identity.scp.denies_assume_root"]; !ok {
		t.Error("expected identity.scp.denies_assume_root in index")
	}
}

func TestValidateSnapshots_PassBoolean(t *testing.T) {
	c := &Contract{
		Entries: []Entry{{Field: "has_public_ip", Type: "boolean"}},
	}
	snaps := []asset.Snapshot{{
		Assets: []asset.Asset{{
			ID:   "i-123",
			Type: kernel.AssetType("aws_ec2_instance"),
			Properties: map[string]any{
				"has_public_ip": true,
			},
		}},
	}}
	r := ValidateSnapshots(snaps, c, everyField)
	if r.Pass != 1 {
		t.Errorf("expected 1 pass, got %d", r.Pass)
	}
	if r.HasViolations() {
		t.Error("expected no violations")
	}
}

func TestValidateSnapshots_WrongType(t *testing.T) {
	c := &Contract{
		Entries: []Entry{{Field: "has_public_ip", Type: "boolean"}},
	}
	snaps := []asset.Snapshot{{
		Assets: []asset.Asset{{
			ID:   "i-123",
			Type: kernel.AssetType("aws_ec2_instance"),
			Properties: map[string]any{
				"has_public_ip": "true",
			},
		}},
	}}
	r := ValidateSnapshots(snaps, c, everyField)
	if r.WrongType != 1 {
		t.Errorf("expected 1 wrong type, got %d", r.WrongType)
	}
	if !r.HasViolations() {
		t.Error("expected violations")
	}
}

func TestValidateSnapshots_NullField(t *testing.T) {
	c := &Contract{
		Entries: []Entry{{
			Field:     "has_public_ip",
			Type:      "boolean",
			Consumers: []string{"CTL.EC2.PUBLIC.001"},
		}},
	}
	snaps := []asset.Snapshot{{
		Assets: []asset.Asset{{
			ID:   "i-123",
			Type: kernel.AssetType("aws_ec2_instance"),
			Properties: map[string]any{
				"has_public_ip": nil,
			},
		}},
	}}
	r := ValidateSnapshots(snaps, c, everyField)
	if r.Null != 1 {
		t.Errorf("expected 1 null, got %d", r.Null)
	}
	if !r.HasWarnings() {
		t.Error("expected warnings")
	}
	if r.HasViolations() {
		t.Error("null should be a warning, not a violation")
	}
}

func TestValidateSnapshots_MissingApplicable(t *testing.T) {
	c := &Contract{
		Entries: []Entry{{Field: "has_public_ip", Type: "boolean"}},
	}
	snaps := []asset.Snapshot{{
		Assets: []asset.Asset{{
			ID:         "i-123",
			Type:       kernel.AssetType("aws_ec2_instance"),
			Properties: map[string]any{},
		}},
	}}
	r := ValidateSnapshots(snaps, c, everyField)
	if r.Missing != 1 {
		t.Errorf("expected 1 missing, got %d", r.Missing)
	}
	if r.HasViolations() {
		t.Error("a field that wasn't collected is no violation")
	}
}

func TestValidateSnapshots_MissingNotApplicable(t *testing.T) {
	c := &Contract{
		Entries: []Entry{{Field: "has_public_ip", Type: "boolean"}},
	}
	snaps := []asset.Snapshot{{
		Assets: []asset.Asset{{
			ID:         "bucket-1",
			Type:       kernel.AssetType("aws_s3_bucket"),
			Properties: map[string]any{},
		}},
	}}
	r := ValidateSnapshots(snaps, c, Lookups{Applies: func(string, string) bool { return false }})
	if r.Missing != 0 || r.Pass != 0 {
		t.Errorf("a field the schema does not declare is neither missing nor passed: missing %d, pass %d", r.Missing, r.Pass)
	}
	if r.NotApplicable != 1 {
		t.Errorf("expected 1 not applicable, got %d", r.NotApplicable)
	}
	if r.CoveragePercent() != 0 {
		t.Errorf("coverage counts only applicable fields, got %d%%", r.CoveragePercent())
	}
}

// Contract fields are dotted paths into nested properties.
func TestValidateSnapshots_NestedPath(t *testing.T) {
	c := &Contract{Entries: []Entry{
		{Field: "storage.encryption.at_rest_enabled", Type: "boolean"},
		{Field: "storage.access.public_read", Type: "boolean"},
		{Field: "storage.versioning.enabled", Type: "boolean"},
	}}
	snaps := []asset.Snapshot{{Assets: []asset.Asset{{
		ID: "bucket-1", Type: kernel.AssetType("aws_s3_bucket"),
		Properties: map[string]any{"storage": map[string]any{
			"encryption": map[string]any{"at_rest_enabled": "true"},
			"access":     map[string]any{"public_read": false},
		}},
	}}}}
	r := ValidateSnapshots(snaps, c, everyField)
	if r.Pass != 1 || r.WrongType != 1 || r.Missing != 1 {
		t.Errorf("want pass 1, wrong type 1, not collected 1; got pass %d, wrong type %d, not collected %d", r.Pass, r.WrongType, r.Missing)
	}
	if r.CoveragePercent() != 33 {
		t.Errorf("coverage = %d%%, want 33%%", r.CoveragePercent())
	}
}

// A wrong type on a field whose contract type the catalog disputes is
// reported as disputed, not as the collector's error.
func TestValidateSnapshots_DisputedType(t *testing.T) {
	c := &Contract{Entries: []Entry{{Field: "reachability.sovereignty.target_sensitivity", Type: "boolean"}}}
	snaps := []asset.Snapshot{{Assets: []asset.Asset{{
		ID: "x", Type: kernel.AssetType("aws_s3_bucket"),
		Properties: map[string]any{"reachability": map[string]any{"sovereignty": map[string]any{"target_sensitivity": "phi"}}},
	}}}}
	r := ValidateSnapshots(snaps, c, Lookups{
		Applies:  everyField.Applies,
		Disputed: func(f string) bool { return f == "reachability.sovereignty.target_sensitivity" },
	})
	if r.Disputed != 1 || r.WrongType != 0 || r.HasViolations() {
		t.Errorf("want 1 disputed and no violation; got disputed %d, wrong type %d", r.Disputed, r.WrongType)
	}
}

func TestValidateSnapshots_NumberInsteadOfBool(t *testing.T) {
	c := &Contract{
		Entries: []Entry{{Field: "is_encrypted", Type: "boolean"}},
	}
	snaps := []asset.Snapshot{{
		Assets: []asset.Asset{{
			ID:   "vol-1",
			Type: kernel.AssetType("aws_ebs_volume"),
			Properties: map[string]any{
				"is_encrypted": float64(1),
			},
		}},
	}}
	r := ValidateSnapshots(snaps, c, everyField)
	if r.WrongType != 1 {
		t.Errorf("expected 1 wrong type for number-as-bool, got %d", r.WrongType)
	}
}

func TestCheckBoolean(t *testing.T) {
	tests := []struct {
		val    any
		status Status
	}{
		{true, StatusPass},
		{false, StatusPass},
		{"true", StatusWrongType},
		{"false", StatusWrongType},
		{float64(1), StatusWrongType},
		{float64(0), StatusWrongType},
		{42, StatusWrongType},
	}
	for _, tt := range tests {
		s, _ := checkBoolean(tt.val)
		if s != tt.status {
			t.Errorf("checkBoolean(%v): got %d, want %d", tt.val, s, tt.status)
		}
	}
}

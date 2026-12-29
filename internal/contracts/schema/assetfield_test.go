package schema

import (
	"testing"

	"github.com/sufield/stave/internal/core/kernel"
)

func TestSuggestAssetType(t *testing.T) {
	for in, want := range map[string]string{
		// The service is known, so only its own types are close.
		"aws_rds_db_instance":    "aws_rds_instance",
		"aws_s3_buckett":         "aws_s3_bucket",
		"aws_rds_cluster":        "", // not aws_eks_cluster
		"aws_ecs_cluster":        "",
		"aws_dms_instance":       "",
		"aws_fsx_volume":         "",
		"aws_acmpca_certificate": "", // not aws_acm_certificate
		// The service is not known, so it may be misspelled.
		"aws_db_instance":       "aws_rds_instance",
		"aws_alb":               "aws_elb",
		"aws_guarduty_detector": "aws_guardduty_detector",
		"aws_rds_my_instance_x": "",
		"gws_s3_bucket":         "", // another provider
		"aws_s3_bucket":         "", // known
		"aws":                   "",
		"":                      "",
	} {
		for range 20 { // the answer must not depend on map order
			if got := suggestAssetType(in); got != want {
				t.Errorf("suggestAssetType(%q) = %q, want %q", in, got, want)
				break
			}
		}
	}
}

func TestAssetTypeHint(t *testing.T) {
	kinds := func(types ...kernel.AssetType) map[string][]kernel.AssetType {
		return map[string][]kernel.AssetType{"k": types}
	}
	for _, tc := range []struct {
		assetType string
		byKind    map[string][]kernel.AssetType
		want      string
	}{
		{"aws_rds_db_instance", nil, "Did you mean aws_rds_instance?"},
		{"aws_rds_db_instance", kinds("a"), "Controls for kind k apply to a."}, // the kind wins
		{"x", kinds("a", "b"), "Controls for kind k apply to a, b."},
		{"x", kinds("a", "b", "c"), "Controls for kind k apply to a, b, c."},
		{"x", kinds("a", "b", "c", "d"), "Controls for kind k apply to 4 other types."},
		{"x", map[string][]kernel.AssetType{"z": {"b"}, "m": {"a"}}, "Controls for kind m apply to a. Controls for kind z apply to b."},
		{"x", nil, ""},
	} {
		if got := AssetTypeHint(tc.assetType, tc.byKind); got != tc.want {
			t.Errorf("AssetTypeHint(%q, %v) = %q, want %q", tc.assetType, tc.byKind, got, tc.want)
		}
	}
}

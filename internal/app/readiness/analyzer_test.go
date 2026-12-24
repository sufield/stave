package readiness

import (
	"slices"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
	policy "github.com/sufield/stave/internal/core/controldef"
	"github.com/sufield/stave/internal/core/kernel"
)

func ctl(id string, types ...kernel.AssetType) policy.ControlDefinition {
	return policy.ControlDefinition{
		ID:                   kernel.ControlID(id),
		ApplicableAssetTypes: types,
	}
}

func snap(assets ...asset.Asset) asset.Snapshot {
	return asset.Snapshot{
		CapturedAt: time.Date(2026, 5, 14, 0, 0, 0, 0, time.UTC),
		Assets:     assets,
	}
}

func a(id, t string) asset.Asset {
	return asset.Asset{
		ID:   asset.ID(id),
		Type: kernel.AssetType(t),
	}
}

func TestAnalyze_ControlStatuses(t *testing.T) {
	controls := []policy.ControlDefinition{
		ctl("CTL.S3.001", "aws_s3_bucket"),
		ctl("CTL.IAM.001", "aws_iam_role"),
		ctl("CTL.GENERIC.001"),
	}
	r := Analyze(controls, nil, asset.Snapshots{snap(a("b1", "aws_s3_bucket"))})
	want := []Status{StatusCanFire, StatusBlocked, StatusIndeterminate}
	for i, w := range want {
		if r.Controls[i].Status != w {
			t.Errorf("%s: status %q, want %q", r.Controls[i].ControlID, r.Controls[i].Status, w)
		}
	}
	if !slices.Equal(r.ObservedAssetTypes, []kernel.AssetType{"aws_s3_bucket"}) {
		t.Errorf("observed = %v", r.ObservedAssetTypes)
	}
}

func TestAnalyze_EmptySnapshots(t *testing.T) {
	r := Analyze([]policy.ControlDefinition{ctl("CTL.S3.001", "aws_s3_bucket")}, nil, nil)
	if r.Controls[0].Status != StatusBlocked || len(r.ObservedAssetTypes) != 0 {
		t.Errorf("got %+v", r)
	}
}

func TestAnalyze_ChainStatuses(t *testing.T) {
	controls := []policy.ControlDefinition{
		ctl("CTL.S3.001", "aws_s3_bucket"),
		ctl("CTL.IAM.001", "aws_iam_role"),
		ctl("CTL.GENERIC.001"),
	}
	chain := func(id string, members ...kernel.ControlID) policy.ChainDefinition {
		return policy.ChainDefinition{ID: kernel.ChainID(id), ControlIDs: members}
	}
	chains := []policy.ChainDefinition{
		chain("fires", "CTL.S3.001"),
		chain("blocked", "CTL.S3.001", "CTL.IAM.001", "CTL.GENERIC.001"),
		chain("indeterminate", "CTL.S3.001", "CTL.GENERIC.001", "CTL.MISSING.001"),
	}
	r := Analyze(controls, chains, asset.Snapshots{snap(a("b1", "aws_s3_bucket"))})

	if r.Chains[0].Status != StatusCanFire {
		t.Errorf("fires: %+v", r.Chains[0])
	}
	if c := r.Chains[1]; c.Status != StatusBlocked || !slices.Equal(c.BlockedBy, []kernel.ControlID{"CTL.IAM.001"}) {
		t.Errorf("blocked: %+v", c)
	}
	if c := r.Chains[2]; c.Status != StatusIndeterminate ||
		!slices.Equal(c.IndeterminateMembers, []kernel.ControlID{"CTL.GENERIC.001", "CTL.MISSING.001"}) {
		t.Errorf("indeterminate: %+v", c)
	}
}

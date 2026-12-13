package network

import (
	"errors"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/asset"
)

func TestBuildGraph_NoGraphTypes_ReturnsError(t *testing.T) {
	saved := GraphTypes
	t.Cleanup(func() { GraphTypes = saved })
	GraphTypes.Instance = ""

	g, err := BuildGraph([]asset.Snapshot{bastionEnforcedSnapshot()})
	if !errors.Is(err, ErrNoGraphTypes) {
		t.Fatalf("expected ErrNoGraphTypes, got %v", err)
	}
	if g != nil {
		t.Fatalf("expected no graph, got %+v", g)
	}
}

func TestBuildGraph_SameAssetTwoSnapshots_LatestCapturedAtWins(t *testing.T) {
	newer := hostAsset("i-1", "vpc-new", "subnet-new", []string{"sg-1"}, nil)
	older := hostAsset("i-1", "vpc-old", "subnet-old", []string{"sg-1"}, nil)
	// The later snapshot in input order (as a later file name would sort)
	// carries the earlier capture time, so it must lose.
	g := mustBuildGraph(t, []asset.Snapshot{
		{CapturedAt: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), Assets: []asset.Asset{newer}},
		{CapturedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Assets: []asset.Asset{older}},
	})
	if got := g.Hosts["i-1"].VPCID; got != "vpc-new" {
		t.Fatalf("expected the latest capture (vpc-new), got %s", got)
	}
}

func TestBuildGraph_SameSGTwoSnapshots_RulesNotDoubled(t *testing.T) {
	sg := sgAsset("sg-1", []SGRule{
		{Direction: "ingress", Protocol: "tcp", Port: 22, SourceType: "cidr", SourceValue: "10.0.0.0/8"},
	})
	g := mustBuildGraph(t, []asset.Snapshot{
		{CapturedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Assets: []asset.Asset{sg}},
		{CapturedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), Assets: []asset.Asset{sg}},
	})
	if n := len(g.SGRules["sg-1"]); n != 1 {
		t.Fatalf("expected 1 rule, got %d", n)
	}
}

func TestBuildGraph_InstanceWithoutSecurityGroups_RecordedIncomplete(t *testing.T) {
	g := mustBuildGraph(t, []asset.Snapshot{{Assets: []asset.Asset{
		hostAsset("i-nosg", "vpc-1", "subnet-1", nil, nil),
		hostAsset("i-ok", "vpc-1", "subnet-1", []string{"sg-1"}, nil),
	}}})
	if len(g.Incomplete) != 1 {
		t.Fatalf("expected 1 incomplete asset, got %+v", g.Incomplete)
	}
	got := g.Incomplete[0]
	if got.ID != "i-nosg" || got.Missing != "compute.instance.security_groups" {
		t.Fatalf("unexpected incomplete entry: %+v", got)
	}
	if _, ok := g.Hosts["i-nosg"]; !ok {
		t.Fatal("incomplete host must still be in the graph")
	}
}

func TestProveBastionSSH_IncompleteHost_EvidenceGated(t *testing.T) {
	snap := bastionEnforcedSnapshot()
	if r, err := mustBuildGraph(t, []asset.Snapshot{snap}).ProveBastionSSH(22); err != nil || r.Result != VerdictUNSAT {
		t.Fatalf("precondition: expected UNSAT without the gap, got %v %v", r, err)
	}
	snap.Assets = append(snap.Assets, hostAsset("i-prod-unknown", "vpc-prod", "subnet-prod", nil,
		map[string]string{"stave:environment": "production"}))

	r, err := mustBuildGraph(t, []asset.Snapshot{snap}).ProveBastionSSH(22)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.Result != VerdictEvidenceGated {
		t.Fatalf("expected EVIDENCE_GATED, got %s", r.Result)
	}
}

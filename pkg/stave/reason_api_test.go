package stave_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
	"github.com/sufield/stave/pkg/stave/cliapi"
)

// The reasoning entry points behind stave-reason. They are library API
// now; the stave binary no longer calls them, so these tests are what
// keep them exercised.

const (
	reasonObsDir    = "../../testdata/e2e/e2e-s3-golden-path/observations"
	reasonIAMSnap   = "../../testdata/e2e/e2e-forge-ghost-temporal-permission-001-fail/observations/2026-01-01T000000Z.json"
	reasonChainEval = "../../testdata/e2e/graph-ontology/experiment-02-active-chain/assessment.json"
	reasonPolicy    = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}`
)

var reasonNow = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

func mustJSON(t *testing.T, name string, b []byte) {
	t.Helper()
	if !json.Valid(b) {
		t.Fatalf("%s: output is not JSON: %.200s", name, b)
	}
}

func TestInspectPrimitives(t *testing.T) {
	for name, fn := range map[string]func([]byte) ([]byte, error){
		"exposure": stave.InspectExposure,
		"risk":     stave.InspectRisk,
	} {
		out, err := fn([]byte(reasonPolicy))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		mustJSON(t, name, out)
	}
	acl := `[{"grantee":"http://acs.amazonaws.com/groups/global/AllUsers","permission":"READ"}]`
	out, err := stave.InspectACL([]byte(acl))
	if err != nil {
		t.Fatalf("acl: %v", err)
	}
	mustJSON(t, "acl", out)
	if _, err := stave.InspectACL([]byte("not json")); err == nil {
		t.Error("InspectACL accepted invalid JSON")
	}
}

func TestNetEffectivePermissions(t *testing.T) {
	out, err := stave.ResolvePrincipal(stave.NepPrincipalConfig{Snapshot: reasonIAMSnap, PrincipalARN: "arn:aws:iam::111122223333:role/data-role", Format: "json"})
	if err != nil {
		t.Fatalf("ResolvePrincipal: %v", err)
	}
	mustJSON(t, "principal", out)
	if out, err = stave.NepSummary(stave.NepSummaryConfig{Snapshot: reasonIAMSnap, Format: "json"}); err != nil {
		t.Fatalf("NepSummary: %v", err)
	}
	mustJSON(t, "summary", out)
	if out, _, _, err = stave.ResolveResourceAccess(stave.NepResourceConfig{Snapshot: reasonIAMSnap, ResourceARN: "arn:aws:s3:::x", Format: "json"}); err != nil {
		t.Fatalf("ResolveResourceAccess: %v", err)
	}
	mustJSON(t, "resource", out)
}

func TestBuildAttackPath_ActiveChain(t *testing.T) {
	data, err := os.ReadFile(reasonChainEval)
	if err != nil {
		t.Skipf("fixture: %v", err)
	}
	out, err := stave.BuildAttackPath(data, "", reasonChainEval, "json", reasonNow)
	if err != nil {
		t.Fatalf("BuildAttackPath: %v", err)
	}
	mustJSON(t, "attack path", out)
}

func TestSMTExports(t *testing.T) {
	var buf bytes.Buffer
	if err := stave.ExportUniversalSMT(context.Background(), &buf, stave.UniversalSMTConfig{SnapshotsDir: reasonObsDir, FormulaDir: "../../data/universals"}); err != nil {
		t.Fatalf("ExportUniversalSMT: %v", err)
	}
	if !strings.Contains(buf.String(), "(check-sat)") {
		t.Errorf("universal SMT has no check-sat: %.200s", buf.String())
	}
	buf.Reset()
	if err := stave.ExportSMT(context.Background(), &buf, stave.ExportSMTConfig{SnapshotsDir: reasonObsDir, Query: "conflict"}); err != nil {
		t.Fatalf("ExportSMT: %v", err)
	}
	if !strings.Contains(buf.String(), "(check-sat)") {
		t.Errorf("conflict query has no check-sat: %.200s", buf.String())
	}
	if err := stave.ExportSMT(context.Background(), &buf, stave.ExportSMTConfig{SnapshotsDir: reasonObsDir, Query: "nope"}); err == nil {
		t.Error("ExportSMT accepted an unknown query")
	}
}

func TestExportSIR_JSON(t *testing.T) {
	out, _, err := cliapi.ExportSIR(context.Background(), cliapi.ExportSIRConfig{ObservationsDir: reasonObsDir, Format: "json", EvalTime: reasonNow})
	if err != nil {
		t.Fatalf("ExportSIR: %v", err)
	}
	mustJSON(t, "sir", out)
}

func TestNetworkHelpers(t *testing.T) {
	if !stave.IsSupportedNetworkProperty(stave.NetworkPropertyBastionSSH) || stave.IsSupportedNetworkProperty("nope") {
		t.Error("IsSupportedNetworkProperty")
	}
	if stave.FormatNetworkPort(22) == "" {
		t.Error("FormatNetworkPort")
	}
}

func TestApplyResult_IsIncomplete(t *testing.T) {
	var r *cliapi.ApplyResult
	if !r.IsIncomplete() {
		t.Error("nil result must be incomplete")
	}
}

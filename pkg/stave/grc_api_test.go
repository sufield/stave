package stave_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
)

// The stave-grc tool (projects/stave-grc) is the only caller of these
// entry points; the stave binary no longer registers the commands. Each
// test runs one entry point against repo fixtures and checks the output
// names what the command is for.

const (
	grcAssessment   = "../../testdata/e2e/e2e-s3-public-bucket/expected.out.json"
	grcObservations = "../../testdata/e2e/e2e-s3-public-bucket/observations"
)

// grcHistory writes n copies of the fixture assessment, one day apart, so
// the trend commands have a series to read.
func grcHistory(t *testing.T, n int) string {
	t.Helper()
	data, err := os.ReadFile(grcAssessment)
	if err != nil {
		t.Fatal(err)
	}
	const evalTime = `"eval_time": "2026-01-11T00:00:00Z"`
	if !bytes.Contains(data, []byte(evalTime)) {
		t.Fatalf("fixture %s no longer has %s", grcAssessment, evalTime)
	}
	dir := t.TempDir()
	base := time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)
	for i := range n {
		ts := base.AddDate(0, 0, i)
		out := bytes.Replace(data, []byte(evalTime), []byte(`"eval_time": "`+ts.Format(time.RFC3339)+`"`), 1)
		name := filepath.Join(dir, ts.Format("2006-01-02")+".json")
		if err := os.WriteFile(name, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func grcAcceptances(t *testing.T) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "acks.yaml")
	err := stave.AddAcknowledgment(file, stave.AcknowledgmentInput{
		ControlID: "CTL.S3.PUBLIC.001",
		AssetID:   "res:aws:s3:bucket:public-bucket",
		Reason:    "static website",
		Approver:  "ciso@example.com",
		Expires:   time.Now().UTC().AddDate(0, 0, 10).Format("2006-01-02"),
	})
	if err != nil {
		t.Fatalf("AddAcknowledgment: %v", err)
	}
	return file
}

func TestGRCAPI_Trends(t *testing.T) {
	ctx := context.Background()
	hist := grcHistory(t, 8)

	assessments, err := stave.LoadAssessments(ctx, hist)
	if err != nil || len(assessments) != 8 {
		t.Fatalf("LoadAssessments: %v (%d)", err, len(assessments))
	}
	assessments[0], assessments[7] = assessments[7], assessments[0]
	stave.SortAssessmentsByTime(assessments)
	if !assessments[0].Run.EvalTime.Before(assessments[7].Run.EvalTime) {
		t.Fatal("SortAssessmentsByTime did not order by eval time")
	}

	out, _, err := stave.TrendReport(ctx, stave.TrendConfig{HistoryDir: hist, Format: "json", MinRuns: 2})
	if err != nil || len(out) == 0 {
		t.Fatalf("TrendReport: %v", err)
	}
	if out, _, err = stave.ForecastPosture(ctx, stave.TrendForecastConfig{HistoryDir: hist, HorizonDays: 30, Format: "json"}); err != nil || len(out) == 0 {
		t.Fatalf("ForecastPosture: %v", err)
	}
	if out, _, err = stave.ClassifyOscillation(ctx, stave.TrendOscillationConfig{HistoryDir: hist, MinOscillations: 2, Format: "json"}); err != nil || len(out) == 0 {
		t.Fatalf("ClassifyOscillation: %v", err)
	}
	if out, _, err = stave.PredictReadiness(ctx, stave.TrendPredictConfig{HistoryDir: hist, Profile: "hipaa", TargetReadiness: 90, WindowDays: 30, Format: "json"}); err != nil || len(out) == 0 {
		t.Fatalf("PredictReadiness: %v", err)
	}

	if out, err = stave.RenderMetrics(ctx, hist); err != nil {
		t.Fatalf("RenderMetrics: %v", err)
	}
	mustContainOut(t, "RenderMetrics", out, "stave_")

	if out, err = stave.MapTelemetryHistory(hist, "", ""); err != nil {
		t.Fatalf("MapTelemetryHistory: %v", err)
	}
	mustContainOut(t, "MapTelemetryHistory", out, "CTL.S3.PUBLIC.001")
}

func TestGRCAPI_TelemetryAndCompare(t *testing.T) {
	data, err := os.ReadFile(grcAssessment)
	if err != nil {
		t.Fatal(err)
	}
	out, err := stave.MapTelemetry(data, "", "")
	if err != nil {
		t.Fatalf("MapTelemetry: %v", err)
	}
	mustContainOut(t, "MapTelemetry", out, "CTL.S3.PUBLIC.001")

	out, err = stave.CompareRemediationImpact(context.Background(), grcAssessment, grcAssessment)
	if err != nil || len(out) == 0 {
		t.Fatalf("CompareRemediationImpact: %v", err)
	}
}

func TestGRCAPI_ScoreInputs(t *testing.T) {
	w, err := stave.ParseWeights("severity=0.5,sla=0.2,chain=0.2,coverage=0.1")
	if err != nil {
		t.Fatalf("ParseWeights: %v", err)
	}
	if _, err := stave.ParseWeights("severity=abc"); err == nil {
		t.Fatalf("ParseWeights accepted a non-number (got %+v)", w)
	}
	if _, err := stave.BuiltinChainBudget(); err != nil {
		t.Fatalf("BuiltinChainBudget: %v", err)
	}
	ids, err := stave.CatalogControlIDs(context.Background(), "", true)
	if err != nil || len(ids) == 0 {
		t.Fatalf("CatalogControlIDs: %v (%d ids)", err, len(ids))
	}
}

func TestGRCAPI_Acceptances(t *testing.T) {
	file := grcAcceptances(t)
	out, err := stave.UpcomingAcceptances(file, 30, time.Now().UTC())
	if err != nil {
		t.Fatalf("UpcomingAcceptances: %v", err)
	}
	mustContainOut(t, "UpcomingAcceptances", out, "CTL.S3.PUBLIC.001")
	if out, err = stave.AcceptanceHistory(file, "json"); err != nil {
		t.Fatalf("AcceptanceHistory: %v", err)
	}
	mustContainOut(t, "AcceptanceHistory", out, "CTL.S3.PUBLIC.001")
	if out, err = stave.ExportRiskRegister(file, grcAssessment, "", "Stave test", time.Now().UTC()); err != nil {
		t.Fatalf("ExportRiskRegister: %v", err)
	}
	mustContainOut(t, "ExportRiskRegister", out, "poam")
}

func TestGRCAPI_ExportComplianceAndReport(t *testing.T) {
	ctx := context.Background()
	snap := filepath.Join(grcObservations, "2026-01-11T000000Z.json")
	out, _, err := stave.ExportCompliance(ctx, stave.ComplianceExportConfig{SnapshotPath: snap, ProfileIDs: []string{"hipaa"}, Format: "json"})
	if err != nil || len(out) == 0 {
		t.Fatalf("ExportCompliance: %v", err)
	}

	out, err = stave.BuildReport(ctx, stave.ReportInput{
		HistoryDir:   grcHistory(t, 3),
		SnapshotPath: snap,
		ChainsDir:    "../../internal/chains",
		Title:        "Posture",
		Format:       "markdown",
	}, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildReport: %v", err)
	}
	mustContainOut(t, "BuildReport", out, "Posture")
}

func TestGRCAPI_Bundles(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := stave.GenerateAttestKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privPath, pubPath, err := stave.SaveAttestKeyPair(filepath.Join(t.TempDir(), "k"), pub, priv, stave.AttestKeyWriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stave.LoadPrivateKeyPEM(privPath); err != nil {
		t.Fatalf("LoadPrivateKeyPEM: %v", err)
	}
	privPEM, _ := os.ReadFile(privPath)
	pubPEM, _ := os.ReadFile(pubPath)

	assessment, err := os.ReadFile(grcAssessment)
	if err != nil {
		t.Fatal(err)
	}
	res, err := stave.BuildEvidenceBundleWithASFF(ctx, assessment, grcObservations, privPEM,
		&stave.ASFFIdentity{AccountID: "123456789012", Region: "us-east-1"})
	if err != nil {
		t.Fatalf("BuildEvidenceBundleWithASFF: %v", err)
	}
	if !res.HasViolations() || len(res.ASFFData) == 0 {
		t.Fatalf("bundle: violations=%d asff=%d bytes", res.Violations, len(res.ASFFData))
	}
	verified, err := stave.VerifyEvidenceBundle(res.BundleData, pubPEM)
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle: %v", err)
	}
	if !verified.Signed || !verified.SignatureValid || !verified.ManifestValid {
		t.Fatalf("signed bundle did not verify: %+v", verified)
	}

	audit, err := stave.AssembleAuditBundle(ctx, stave.AuditBundleInput{
		Framework:  "hipaa",
		Period:     "2026-01",
		Start:      time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		End:        time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		HistoryDir: grcHistory(t, 3),
		ExemptPath: grcAcceptances(t),
		OutDir:     t.TempDir(),
		DryRun:     true,
	})
	if err != nil {
		t.Fatalf("AssembleAuditBundle: %v (%+v)", err, audit)
	}
}

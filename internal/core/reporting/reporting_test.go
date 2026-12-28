package reporting

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sufield/stave/internal/core/evaluation"
	"github.com/sufield/stave/internal/core/evaluation/remediation"
	"github.com/sufield/stave/internal/core/ports"
	"github.com/sufield/stave/internal/core/report"
)

// --- Mocks ---

type mockEvalLoader struct {
	findings []BaselineFinding
	err      error
}

func (m *mockEvalLoader) LoadFindings(_ context.Context, _ string) ([]BaselineFinding, error) {
	return m.findings, m.err
}

type mockBaselineLoader struct {
	findings []BaselineFinding
	err      error
}

func (m *mockBaselineLoader) LoadBaseline(_ context.Context, _ string) ([]BaselineFinding, bool, error) {
	return m.findings, true, m.err
}

type mockBaselineWriter struct{ err error }

func (m *mockBaselineWriter) WriteBaseline(_ context.Context, _ string, _ []BaselineFinding, _ time.Time, _ string) error {
	return m.err
}

type mockReportLoader struct {
	data *report.Assessment
	err  error
}

func (m *mockReportLoader) LoadEvaluation(_ context.Context, _ string) (*report.Assessment, error) {
	return m.data, m.err
}

func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

var fixedClock = ports.FixedClock(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))

// --- Baseline Save ---

func TestBaselineSave(t *testing.T) {
	findings := []BaselineFinding{{ControlID: "CTL.A", AssetID: "b"}}
	t.Run("happy", func(t *testing.T) {
		resp, err := BaselineSave(context.Background(), BaselineSaveRequest{EvaluationPath: "e.json", OutputPath: "b.json"}, BaselineSaveDeps{Loader: &mockEvalLoader{findings: findings}, Writer: &mockBaselineWriter{}, Clock: fixedClock})
		assertNoErr(t, err)
		if resp.FindingsCount != 1 {
			t.Errorf("FindingsCount: got %d", resp.FindingsCount)
		}
	})
	t.Run("load error", func(t *testing.T) {
		_, err := BaselineSave(context.Background(), BaselineSaveRequest{EvaluationPath: "e.json"}, BaselineSaveDeps{Loader: &mockEvalLoader{err: errors.New("fail")}, Writer: &mockBaselineWriter{}, Clock: fixedClock})
		assertErr(t, err)
	})
	t.Run("write error", func(t *testing.T) {
		_, err := BaselineSave(context.Background(), BaselineSaveRequest{EvaluationPath: "e.json"}, BaselineSaveDeps{Loader: &mockEvalLoader{findings: findings}, Writer: &mockBaselineWriter{err: errors.New("fail")}, Clock: fixedClock})
		assertErr(t, err)
	})
	t.Run("ctx", func(t *testing.T) {
		_, err := BaselineSave(canceled(), BaselineSaveRequest{}, BaselineSaveDeps{Loader: &mockEvalLoader{}, Writer: &mockBaselineWriter{}, Clock: fixedClock})
		assertCanceled(t, err)
	})
}

// --- Baseline Check ---

func TestBaselineCheck(t *testing.T) {
	base := []BaselineFinding{{ControlID: "CTL.A", AssetID: "b"}}
	curr := &report.Assessment{Findings: []remediation.Finding{{Finding: evaluation.Finding{ControlID: "CTL.A", AssetID: "b"}}, {Finding: evaluation.Finding{ControlID: "CTL.B", AssetID: "c"}}}}
	t.Run("happy", func(t *testing.T) {
		resp, err := BaselineCheck(context.Background(), BaselineCheckRequest{EvaluationPath: "e.json", BaselinePath: "b.json"}, BaselineCheckDeps{EvalLoader: &mockReportLoader{data: curr}, BaselineLoader: &mockBaselineLoader{findings: base}, Clock: fixedClock})
		assertNoErr(t, err)
		if resp.Summary.NewFindings != 1 {
			t.Errorf("NewFindings: got %d", resp.Summary.NewFindings)
		}
	})
	t.Run("eval error", func(t *testing.T) {
		_, err := BaselineCheck(context.Background(), BaselineCheckRequest{EvaluationPath: "e.json", BaselinePath: "b.json"}, BaselineCheckDeps{EvalLoader: &mockReportLoader{err: errors.New("fail")}, BaselineLoader: &mockBaselineLoader{}, Clock: fixedClock})
		assertErr(t, err)
	})
	t.Run("baseline error", func(t *testing.T) {
		_, err := BaselineCheck(context.Background(), BaselineCheckRequest{EvaluationPath: "e.json", BaselinePath: "b.json"}, BaselineCheckDeps{EvalLoader: &mockReportLoader{data: curr}, BaselineLoader: &mockBaselineLoader{err: errors.New("fail")}, Clock: fixedClock})
		assertErr(t, err)
	})
	t.Run("ctx", func(t *testing.T) {
		_, err := BaselineCheck(canceled(), BaselineCheckRequest{}, BaselineCheckDeps{EvalLoader: &mockReportLoader{}, BaselineLoader: &mockBaselineLoader{}, Clock: fixedClock})
		assertCanceled(t, err)
	})
}

// --- CI Diff ---

func TestCIDiff(t *testing.T) {
	t.Run("happy", func(t *testing.T) {
		_, err := CIDiff(context.Background(), CIDiffRequest{CurrentPath: "c.json", BaselinePath: "b.json"}, CIDiffDeps{CurrentLoader: &mockReportLoader{data: &report.Assessment{}}, BaselineLoader: &mockReportLoader{data: &report.Assessment{}}, Clock: fixedClock})
		assertNoErr(t, err)
	})
	t.Run("current error", func(t *testing.T) {
		_, err := CIDiff(context.Background(), CIDiffRequest{CurrentPath: "c.json"}, CIDiffDeps{CurrentLoader: &mockReportLoader{err: errors.New("fail")}, BaselineLoader: &mockReportLoader{data: &report.Assessment{}}, Clock: fixedClock})
		assertErr(t, err)
	})
	t.Run("baseline error", func(t *testing.T) {
		_, err := CIDiff(context.Background(), CIDiffRequest{CurrentPath: "c.json", BaselinePath: "b.json"}, CIDiffDeps{CurrentLoader: &mockReportLoader{data: &report.Assessment{}}, BaselineLoader: &mockReportLoader{err: errors.New("fail")}, Clock: fixedClock})
		assertErr(t, err)
	})
	t.Run("ctx", func(t *testing.T) {
		_, err := CIDiff(canceled(), CIDiffRequest{}, CIDiffDeps{CurrentLoader: &mockReportLoader{data: &report.Assessment{}}, BaselineLoader: &mockReportLoader{data: &report.Assessment{}}, Clock: fixedClock})
		assertCanceled(t, err)
	})
}

// --- Report ---

func TestReport(t *testing.T) {
	t.Run("happy", func(t *testing.T) {
		_, err := Report(context.Background(), ReportRequest{InputFile: "e.json"}, ReportDeps{Loader: &mockReportLoader{data: &report.Assessment{}}})
		assertNoErr(t, err)
	})
	t.Run("error", func(t *testing.T) {
		_, err := Report(context.Background(), ReportRequest{InputFile: "e.json"}, ReportDeps{Loader: &mockReportLoader{err: errors.New("fail")}})
		assertErr(t, err)
	})
	t.Run("ctx", func(t *testing.T) {
		_, err := Report(canceled(), ReportRequest{}, ReportDeps{Loader: &mockReportLoader{}})
		assertCanceled(t, err)
	})
}

// --- Mid-function cancellation tests ---

// cancelingLoader cancels the context after returning successfully,
// so the mid-function ctx.Err() check fires.
type cancelingLoader struct {
	findings []BaselineFinding
	cancel   context.CancelFunc
}

func (m *cancelingLoader) LoadFindings(_ context.Context, _ string) ([]BaselineFinding, error) {
	m.cancel()
	return m.findings, nil
}

func (m *cancelingLoader) LoadEvaluation(_ context.Context, _ string) (*report.Assessment, error) {
	m.cancel()
	return &report.Assessment{}, nil
}

func TestBaselineSave_MidCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	loader := &cancelingLoader{findings: []BaselineFinding{{ControlID: "A"}}, cancel: cancel}
	_, err := BaselineSave(ctx, BaselineSaveRequest{EvaluationPath: "e.json"}, BaselineSaveDeps{Loader: loader, Writer: &mockBaselineWriter{}, Clock: fixedClock})
	assertCanceled(t, err)
}

func TestBaselineCheck_MidCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	loader := &cancelingLoader{findings: []BaselineFinding{}, cancel: cancel}
	_, err := BaselineCheck(ctx, BaselineCheckRequest{EvaluationPath: "e.json", BaselinePath: "b.json"}, BaselineCheckDeps{EvalLoader: loader, BaselineLoader: &mockBaselineLoader{}, Clock: fixedClock})
	assertCanceled(t, err)
}

func TestCIDiff_MidCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	loader := &cancelingLoader{findings: []BaselineFinding{}, cancel: cancel}
	_, err := CIDiff(ctx, CIDiffRequest{CurrentPath: "c.json", BaselinePath: "b.json"}, CIDiffDeps{CurrentLoader: loader, BaselineLoader: &mockReportLoader{data: &report.Assessment{}}, Clock: fixedClock})
	assertCanceled(t, err)
}

// --- Helpers ---

func assertNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func assertErr(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func assertCanceled(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}
}

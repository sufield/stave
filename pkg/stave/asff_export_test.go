package stave

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const (
	asffAssessmentEC2 = `{"run":{"eval_time":"2026-01-15T12:00:00Z"},"findings":[
		{"control_id":"CTL.TEST.001","asset_id":"arn:aws:ec2:eu-west-1:987654321098:instance/i-test"}]}`
	asffAssessmentS3 = `{"run":{"eval_time":"2026-01-15T12:00:00Z"},"findings":[
		{"control_id":"CTL.TEST.001","asset_id":"arn:aws:s3:::lab-bucket"}]}`
)

func asffProductARNs(t *testing.T, out []byte) []string {
	t.Helper()
	var got []struct {
		ProductArn string `json:"ProductArn"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("unmarshal ASFF: %v\n%s", err, out)
	}
	arns := make([]string, len(got))
	for i := range got {
		arns[i] = got[i].ProductArn
	}
	return arns
}

func TestExportASFF_DerivesIdentityFromFindingARNs(t *testing.T) {
	out, err := ExportASFF([]byte(asffAssessmentEC2), ASFFIdentity{})
	if err != nil {
		t.Fatalf("ExportASFF: %v", err)
	}
	arns := asffProductARNs(t, out)
	want := "arn:aws:securityhub:eu-west-1:987654321098:product/987654321098/default"
	if len(arns) != 1 || arns[0] != want {
		t.Errorf("ProductArns = %v, want [%s]", arns, want)
	}
}

func TestExportASFF_ExplicitIdentityWins(t *testing.T) {
	out, err := ExportASFF([]byte(asffAssessmentEC2), ASFFIdentity{AccountID: "111122223333", Region: "us-east-1"})
	if err != nil {
		t.Fatalf("ExportASFF: %v", err)
	}
	want := "arn:aws:securityhub:us-east-1:111122223333:product/111122223333/default"
	if arns := asffProductARNs(t, out); len(arns) != 1 || arns[0] != want {
		t.Errorf("ProductArns = %v, want [%s]", arns, want)
	}
}

func TestExportASFF_MissingIdentityIsInvalidInput(t *testing.T) {
	// S3 bucket ARNs carry neither account nor region.
	_, err := ExportASFF([]byte(asffAssessmentS3), ASFFIdentity{})
	if err == nil {
		t.Fatal("expected missing-identity error")
	}
	if !errors.Is(err, ErrMissingASFFIdentity) || !errors.Is(err, ErrInvalidInput) {
		t.Errorf("err = %v, want ErrMissingASFFIdentity and ErrInvalidInput", err)
	}
	if !strings.Contains(err.Error(), "account ID or region") {
		t.Errorf("err = %q, want it to name what is missing", err)
	}
}

func TestExportASFF_PartialIdentityFromFlags(t *testing.T) {
	// Region from the caller, account still missing: must fail, naming only the account.
	_, err := ExportASFF([]byte(asffAssessmentS3), ASFFIdentity{Region: "us-east-1"})
	if !errors.Is(err, ErrMissingASFFIdentity) {
		t.Fatalf("err = %v, want ErrMissingASFFIdentity", err)
	}
	if !strings.Contains(err.Error(), "no account ID supplied") {
		t.Errorf("err = %q, should name only the account ID as missing", err)
	}
}

func TestExportASFF_NoFindings(t *testing.T) {
	out, err := ExportASFF([]byte(`{"findings":[]}`), ASFFIdentity{})
	if err != nil {
		t.Fatalf("ExportASFF: %v", err)
	}
	if string(out) != "[]" {
		t.Errorf("out = %q, want []", out)
	}
}

func TestExportASFF_ParseErrorIsInvalidInput(t *testing.T) {
	_, err := ExportASFF([]byte("not json"), ASFFIdentity{})
	if !errors.Is(err, ErrInvalidInput) {
		t.Errorf("err = %v, want ErrInvalidInput", err)
	}
	if errors.Is(err, ErrMissingASFFIdentity) {
		t.Errorf("parse error must not look like a missing identity: %v", err)
	}
}

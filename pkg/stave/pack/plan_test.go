package pack

import (
	"slices"
	"testing"
)

func TestControlsByService(t *testing.T) {
	catalog := []ControlMeta{
		{ID: "CTL.IAM.B.001", Severity: "HIGH"},
		{ID: "CTL.IAM.A.001", Severity: "critical"},
		{ID: "CTL.S3.A.001", Severity: "medium"},
		{ID: "CTL.EC2.A.001", Severity: "low"},
	}
	ids := []string{"CTL.IAM.B.001", "CTL.S3.A.001", "CTL.IAM.A.001", "CTL.EC2.A.001"}

	all := ControlsByService(ids, catalog, nil)
	want := []ServiceControl{
		{ControlID: "CTL.EC2.A.001", Service: "ec2", Severity: "low"},
		{ControlID: "CTL.IAM.A.001", Service: "iam", Severity: "critical"},
		{ControlID: "CTL.IAM.B.001", Service: "iam", Severity: "high"},
		{ControlID: "CTL.S3.A.001", Service: "s3", Severity: "medium"},
	}
	if !slices.Equal(all, want) {
		t.Errorf("rows = %+v\nwant %+v", all, want)
	}

	// Service filter leaves out ec2.
	filtered := ControlsByService(ids, catalog, []string{"iam", "s3"})
	if !slices.Equal(filtered, want[1:]) {
		t.Errorf("filtered = %+v", filtered)
	}
}

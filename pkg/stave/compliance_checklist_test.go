package stave_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func TestParseComplianceChecklist(t *testing.T) {
	fw, err := stave.ParseComplianceChecklist("../../data/frameworks/aws-irp.yaml")
	if err != nil {
		t.Fatalf("ParseComplianceChecklist: %v", err)
	}
	if len(fw.Checks) == 0 {
		t.Fatal("checklist has no checks")
	}
	var c stave.ComplianceCheck = fw.Checks[0]
	if c.ID == "" {
		t.Fatal("first check has no ID")
	}
}

func TestParseComplianceChecklist_Invalid(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(p, []byte("name: x\nchecks: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stave.ParseComplianceChecklist(p); err == nil {
		t.Fatal("want an error for a checklist with no checks")
	}
}

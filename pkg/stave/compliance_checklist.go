package stave

import (
	"fmt"

	"github.com/sufield/stave/internal/adapters/compliance"
)

// ComplianceChecklist is a compliance framework checklist from
// data/frameworks/: the framework's name and its checks.
// Used by: stave-utils.
type ComplianceChecklist = compliance.Framework

// ComplianceCheck is one requirement in a compliance checklist.
// Used by: stave-utils.
type ComplianceCheck = compliance.Check

// ParseComplianceChecklist reads and validates a checklist YAML file.
//
// Callers: outside this repository, in compliance-diff.
// Used by: stave-utils.
func ParseComplianceChecklist(path string) (*ComplianceChecklist, error) {
	fw, err := compliance.ParseFramework(path)
	if err != nil {
		return nil, fmt.Errorf("parse compliance checklist %s: %w", path, err)
	}
	return fw, nil
}

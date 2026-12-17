package stave_test

import (
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func TestNewTaxonomyClassifier(t *testing.T) {
	c := stave.NewTaxonomyClassifier()
	if got := c.Classify("CTL.IAM.POLICY.WILDCARD.001 IAM Policy Must Not Use Wildcard Actions"); len(got) == 0 {
		t.Fatal("a wildcard IAM policy control got no category")
	}
	var cats []stave.CategoryID = c.ClassifyFields("CTL.IAM.POLICY.WILDCARD.001", "IAM Policy Must Not Use Wildcard Actions", "", nil)
	if len(cats) == 0 {
		t.Fatal("ClassifyFields gave no category for the same control")
	}
}

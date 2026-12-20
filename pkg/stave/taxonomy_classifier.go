package stave

import (
	"github.com/sufield/stave/internal/core/kernel"
	"github.com/sufield/stave/internal/core/taxonomy"
)

// CategoryID is a security taxonomy category, such as "encryption".
type CategoryID = kernel.CategoryID

// TaxonomyClassifier assigns taxonomy categories to field paths and to
// controls, using the keyword vocabulary the catalog is tagged with.
// Used by: stave-utils.
type TaxonomyClassifier = taxonomy.Classifier

// NewTaxonomyClassifier returns a classifier over the built-in
// vocabulary.
//
// Callers: outside this repository, in quarterly, triage.
// Used by: stave-utils.
func NewTaxonomyClassifier() *TaxonomyClassifier {
	return taxonomy.NewClassifier()
}

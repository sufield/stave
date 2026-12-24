package stave

import (
	appcontracts "github.com/sufield/stave/internal/core/contracts"
)

// ErrFailingTests signals that RunControlTests completed but one
// or more test cases produced a verdict that didn't match its
// expected verdict. The CLI exit-code shim maps this (and similar
// sentinels) to ExitViolations (3) so CI can fail the build
// without parsing the JSON output.
var ErrFailingTests = appcontracts.ErrFailingTests

package contracts

import (
	"errors"
	"fmt"
)

// NotAcceptance is the error for a file of the user that is no acceptance file.
func NotAcceptance(path string, err error) error {
	return NewFixableError(fmt.Errorf("%s is not an acceptance file: %w", path, err),
		"Correct the file, or give it the file that `stave exempt` writes.", "")
}

// CheckAcceptanceKeys refuses a YAML document of another kind, such as a
// control: it would read as an acceptance file without entries.
func CheckAcceptanceKeys(path string, document map[string]any) error {
	for key := range document {
		switch key {
		case "schema_version", "last_modified", "last_modified_by", "acknowledgments", "exceptions", "exemptions":
			return nil
		}
	}
	if len(document) == 0 {
		return nil
	}
	return NotAcceptance(path, errors.New("it has no acknowledgments, exceptions or exemptions"))
}

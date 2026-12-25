package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sufield/stave/internal/core/diag"
	"github.com/sufield/stave/internal/core/kernel"
)

// WriteLint writes lint findings as a SARIF 2.1.0 log: one result per
// finding with the Stave rule ID, level, message, fix, file and line.
// File paths are made relative to the working directory; a finding with
// no known line has no region.
func WriteLint(w io.Writer, findings []diag.Finding, version string) error {
	cwd, _ := os.Getwd()
	var rules []sarifRule
	ruleIndex := map[diag.RuleID]int{}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		idx, ok := ruleIndex[f.RuleID]
		if !ok {
			idx = len(rules)
			ruleIndex[f.RuleID] = idx
			rules = append(rules, sarifRule{
				ID:               kernel.ControlID(f.RuleID),
				Name:             string(f.RuleID),
				ShortDescription: sarifMessage{Text: string(f.RuleID)},
			})
		}
		level := "warning"
		if f.IsError() {
			level = "error"
		}
		res := sarifResult{
			RuleID:    kernel.ControlID(f.RuleID),
			RuleIndex: idx,
			Level:     level,
			Message:   sarifMessage{Text: f.Message},
			Locations: []sarifLocation{},
		}
		props := map[string]any{}
		if f.Remediation != "" {
			props["fix"] = f.Remediation
		}
		if id, ok := f.Resource.Get("control_id"); ok {
			props["control_id"] = id
		}
		if len(props) > 0 {
			res.Properties = props
		}
		if file, ok := f.Resource.Get("file"); ok && file != "" {
			loc := &sarifPhysicalLocation{ArtifactLocation: sarifArtifactLocation{URI: relativeURI(cwd, file)}}
			if line, err := strconv.Atoi(lineOf(f)); err == nil && line > 0 {
				loc.Region = &sarifRegion{StartLine: line}
			}
			res.Locations = []sarifLocation{{PhysicalLocation: loc}}
		}
		results = append(results, res)
	}
	if rules == nil {
		rules = []sarifRule{}
	}
	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "stave", Version: version, Rules: rules}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("write SARIF: %w", err)
	}
	return nil
}

func lineOf(f diag.Finding) string {
	line, _ := f.Resource.Get("line")
	return line
}

// relativeURI returns file relative to cwd with forward slashes, or file
// unchanged when it is outside cwd.
func relativeURI(cwd, file string) string {
	abs, err := filepath.Abs(file)
	if err != nil || cwd == "" {
		return filepath.ToSlash(file)
	}
	rel, err := filepath.Rel(cwd, abs)
	if err != nil || strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(rel)
}

// Package forgegen generates a new control with its E2E fixtures. It is
// the engine behind stave.ForgeGenerate and the gencontrol dev tool.
package forgegen

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	ctlyaml "github.com/sufield/stave/internal/adapters/controls/yaml"
	"github.com/sufield/stave/internal/platform/fsutil"
	"github.com/sufield/stave/internal/yamlutil"
)

// Config describes the control to generate. Empty fields take the
// defaults listed in applyDefaults.
type Config struct {
	ID          string
	Name        string
	Domain      string
	Severity    string
	ScopeTags   string
	AssetType   string
	Kind        string
	KindField   string
	Field       string
	Op          string
	Value       string
	SafeValue   string
	Description string
	Remediation string
	OutDir      string
	Compliance  string
	Stdout      io.Writer // progress output; nil discards it
}

// Generate scaffolds a ctrl.v1 control plus a failing and a passing E2E
// fixture under cfg.OutDir (default testdata/e2e), after validating the
// control through the real loader.
func Generate(cfg Config) error {
	applyDefaults(&cfg)
	if err := cfg.validate(); err != nil {
		return err
	}
	return run(cfg)
}

func applyDefaults(c *Config) {
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&c.Domain, "exposure")
	def(&c.Severity, "high")
	def(&c.ScopeTags, "aws,s3")
	def(&c.AssetType, "aws_s3_bucket")
	def(&c.Op, "eq")
	def(&c.Value, "true")
	if c.Stdout == nil {
		c.Stdout = io.Discard
	}
}

var (
	validDomains    = map[string]struct{}{"exposure": {}, "identity": {}, "governance": {}}
	validSeverities = map[string]struct{}{"critical": {}, "high": {}, "medium": {}, "low": {}, "info": {}}
	validOps        = map[string]struct{}{"eq": {}, "ne": {}, "lt": {}, "gt": {}, "missing": {}, "present": {}}
)

func (c *Config) validate() error {
	if c.ID == "" {
		return errors.New("--id is required")
	}
	if err := fsutil.SafeFilename(c.ID); err != nil {
		return fmt.Errorf("--id: %w", err)
	}
	if c.Name == "" {
		return errors.New("--name is required")
	}
	if c.Field == "" {
		return errors.New("--field is required")
	}
	if c.Remediation == "" {
		return errors.New("--remediation is required (every control must have a remediation path)")
	}
	if _, ok := validDomains[c.Domain]; !ok {
		return errors.New("--domain: must be one of exposure, identity, governance")
	}
	if _, ok := validSeverities[c.Severity]; !ok {
		return errors.New("--severity: must be one of critical, high, medium, low, info")
	}
	if _, ok := validOps[c.Op]; !ok {
		return errors.New("--op: must be one of eq, ne, lt, gt, missing, present")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("cannot determine working directory: %w", err)
	}
	if _, err := fsutil.SafeDir(c.OutDir, cwd); err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	return nil
}

func run(cfg Config) error {
	if cfg.SafeValue == "" {
		cfg.SafeValue = invertValue(cfg.Value)
	}
	if cfg.Description == "" {
		cfg.Description = fmt.Sprintf("Detects assets where %s is %s %s.", shortField(cfg.Field), cfg.Op, cfg.Value)
	}
	if cfg.Kind != "" && cfg.KindField == "" {
		cfg.KindField = defaultKindField(cfg.Domain)
	}

	data := templateData{
		ID:          cfg.ID,
		Name:        cfg.Name,
		Domain:      cfg.Domain,
		Severity:    cfg.Severity,
		ScopeTags:   strings.Split(cfg.ScopeTags, ","),
		Kind:        cfg.Kind,
		KindField:   cfg.KindField,
		Field:       cfg.Field,
		Op:          cfg.Op,
		Value:       typedValue(cfg.Value),
		Description: sanitizeScalar(cfg.Description),
		Remediation: sanitizeScalar(cfg.Remediation),
		Compliance:  parseCompliance(cfg.Compliance),
	}

	baseDir := cfg.OutDir
	if baseDir == "" {
		baseDir = "testdata/e2e"
	}
	failDir := filepath.Join(baseDir, defaultFixtureName(cfg.ID, "fail"))
	passDir := filepath.Join(baseDir, defaultFixtureName(cfg.ID, "pass"))

	// ── Control YAML ─────────────────────────────────────────
	controlYAML := renderControl(data)

	// Validate: load the generated YAML through the real control loader.
	if err := validateControlYAML([]byte(controlYAML)); err != nil {
		return fmt.Errorf("generated control is invalid: %w", err)
	}

	// Write control to both fixtures (each fixture is self-contained).
	for _, dir := range []string{failDir, passDir} {
		ctlDir := filepath.Join(dir, "controls")
		if err := fsutil.SafeMkdirAll(ctlDir, dirOpts); err != nil {
			return fmt.Errorf("create dir: %w", err)
		}
		if err := fsutil.SafeWriteFile(filepath.Join(ctlDir, cfg.ID+".yaml"), []byte(controlYAML), fileOpts); err != nil {
			return fmt.Errorf("write control: %w", err)
		}
	}
	fmt.Fprintf(cfg.Stdout, "  control:  %s\n", filepath.Join(failDir, "controls", cfg.ID+".yaml"))

	// ── Fail fixture (unsafe at both T1 and T2) ──────────────
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC)

	if err := writeFixture(failDir, cfg, t1, t2, cfg.Value, cfg.Value, "3", "1"); err != nil {
		return err
	}
	fmt.Fprintf(cfg.Stdout, "  fail:     %s (exit=3, findings=1)\n", failDir)

	// ── Pass fixture (safe at both T1 and T2) ────────────────
	if err := writeFixture(passDir, cfg, t1, t2, cfg.SafeValue, cfg.SafeValue, "0", "0"); err != nil {
		return err
	}
	fmt.Fprintf(cfg.Stdout, "  pass:     %s (exit=0, findings=0)\n", passDir)

	fmt.Fprintln(cfg.Stdout)
	fmt.Fprintln(cfg.Stdout, "Next steps:")
	fmt.Fprintf(cfg.Stdout, "  1. Review: %s\n", filepath.Join(failDir, "controls", cfg.ID+".yaml"))
	fmt.Fprintln(cfg.Stdout, "  2. Generate golden files: make regenerate-goldens")
	fmt.Fprintln(cfg.Stdout, "  3. Run E2E tests: make e2e")

	return nil
}

func writeFixture(dir string, cfg Config, t1, t2 time.Time, valueT1, valueT2, exitCode, findingsCount string) error {
	obsDir := filepath.Join(dir, "observations")
	if err := fsutil.SafeMkdirAll(obsDir, dirOpts); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}

	obs1 := buildObservation(t1, cfg.AssetType, cfg.Kind, cfg.KindField, cfg.Field, valueT1)
	obs2 := buildObservation(t2, cfg.AssetType, cfg.Kind, cfg.KindField, cfg.Field, valueT2)

	if err := writeJSON(filepath.Join(obsDir, "2026-01-01T000000Z.json"), obs1); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(obsDir, "2026-01-11T000000Z.json"), obs2); err != nil {
		return err
	}
	for name, body := range map[string]string{
		"args.txt":                "",
		"expected.exit":           exitCode + "\n",
		"expected.findings.count": findingsCount + "\n",
	} {
		if err := fsutil.SafeWriteFile(filepath.Join(dir, name), []byte(body), fileOpts); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// ── Template ─────────────────────────────────────────────────

type templateData struct {
	ID          string
	Name        string
	Domain      string
	Severity    string
	ScopeTags   []string
	Kind        string
	KindField   string
	Field       string
	Op          string
	Value       string
	Description string
	Remediation string
	Compliance  map[string]string
}

// renderControl writes the ctrl.v1 YAML for data. Compliance keys are sorted
// so the output is deterministic.
func renderControl(d templateData) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	q := yamlutil.Quote
	line("dsl_version: ctrl.v1")
	line("id: %s", d.ID)
	line("name: %s", q(d.Name))
	line("description: >")
	line("  %s", d.Description)
	line("domain: %s", d.Domain)
	line("severity: %s", d.Severity)
	if len(d.Compliance) > 0 {
		line("compliance:")
		keys := make([]string, 0, len(d.Compliance))
		for k := range d.Compliance {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			line("  %s: %s", k, q(d.Compliance[k]))
		}
	}
	line("scope_tags:")
	for _, t := range d.ScopeTags {
		line("  - %s", q(t))
	}
	line("type: unsafe_state")
	line("params: {}")
	line("remediation:")
	line("  description: >")
	line("    %s", d.Description)
	line("  action: >")
	line("    %s", d.Remediation)
	line("unsafe_predicate:")
	line("  all:")
	if d.Kind != "" {
		line("    - field: %s", q(d.KindField))
		line("      op: eq")
		line("      value: %s", q(d.Kind))
	}
	line("    - field: %s", q(d.Field))
	line("      op: %s", d.Op)
	line("      value: %s", d.Value)
	return b.String()
}

// File and directory permissions for generated sources: readable by the
// team, overwritten on regeneration, never written through a symlink.
var (
	fileOpts = fsutil.ConfigWriteOpts()
	dirOpts  = fsutil.WriteOptions{Perm: 0o755, Overwrite: true}
)

// ── Validation ───────────────────────────────────────────────

func validateControlYAML(yamlBytes []byte) error {
	ctl, err := ctlyaml.UnmarshalControlDefinition(yamlBytes)
	if err != nil {
		return fmt.Errorf("YAML parse: %w", err)
	}
	if err := ctl.Prepare(); err != nil {
		return fmt.Errorf("predicate compile: %w", err)
	}
	return nil
}

// ── Observation generation ───────────────────────────────────

func buildObservation(capturedAt time.Time, assetType, kind, kindField, field, value string) map[string]any {
	props := buildNestedProps(field, parseValue(value))

	// Merge kind properties if specified.
	if kind != "" && kindField != "" {
		kindProps := buildNestedProps(kindField, kind)
		props = mergeMaps(props, kindProps)
	}

	return map[string]any{
		"schema_version": "obs.v0.1",
		"captured_at":    capturedAt.Format(time.RFC3339),
		"assets": []any{
			map[string]any{
				"id":         assetIDFromType(assetType),
				"type":       assetType,
				"vendor":     "aws",
				"properties": props,
			},
		},
	}
}

func buildNestedProps(fieldPath string, value any) map[string]any {
	path := strings.TrimPrefix(fieldPath, "properties.")
	parts := strings.Split(path, ".")

	result := value
	for _, part := range slices.Backward(parts) {
		result = map[string]any{part: result}
	}
	if m, ok := result.(map[string]any); ok {
		return m
	}
	return map[string]any{parts[0]: result}
}

// mergeMaps recursively merges src into dst.
func mergeMaps(dst, src map[string]any) map[string]any {
	for k, sv := range src {
		dv, exists := dst[k]
		if !exists {
			dst[k] = sv
			continue
		}
		dMap, dOK := dv.(map[string]any)
		sMap, sOK := sv.(map[string]any)
		if dOK && sOK {
			dst[k] = mergeMaps(dMap, sMap)
		} else {
			dst[k] = sv
		}
	}
	return dst
}

// ── Helpers ──────────────────────────────────────────────────

func assetIDFromType(assetType string) string {
	_, rest, ok := strings.Cut(assetType, "_")
	if ok && rest != "" {
		return "test-" + strings.ReplaceAll(rest, "_", "-")
	}
	return "test-asset"
}

func defaultFixtureName(controlID, suffix string) string {
	parts := strings.Split(strings.ToLower(controlID), ".")
	meaningful := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "ctl" {
			continue
		}
		if p != "" && p[0] >= '0' && p[0] <= '9' {
			continue
		}
		meaningful = append(meaningful, p)
	}
	return "e2e-forge-" + strings.Join(meaningful, "-") + "-" + suffix
}

func defaultKindField(domain string) string {
	switch domain {
	case "identity":
		return "properties.identity.kind"
	default:
		return "properties.storage.kind"
	}
}

// sanitizeScalar collapses newlines and carriage returns to spaces.
// Used for values placed inside YAML folded block scalars (>) where
// an unindented newline would break out of the scalar and inject
// arbitrary YAML structure.
func sanitizeScalar(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func shortField(field string) string {
	return field[strings.LastIndexByte(field, '.')+1:]
}

func invertValue(v string) string {
	switch v {
	case "true":
		return "false"
	case "false":
		return "true"
	default:
		return v
	}
}

func typedValue(v string) string {
	switch v {
	case "true", "false":
		return v
	default:
		for _, c := range v {
			if c < '0' || c > '9' {
				return yamlutil.Quote(v)
			}
		}
		return v
	}
}

func parseValue(v string) any {
	switch v {
	case "true":
		return true
	case "false":
		return false
	default:
		return v
	}
}

func parseCompliance(s string) map[string]string {
	if s == "" {
		return nil
	}
	result := make(map[string]string)
	for pair := range strings.SplitSeq(s, ",") {
		if k, v, ok := strings.Cut(pair, "="); ok {
			result[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return result
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}
	data = append(data, '\n')
	if err := fsutil.SafeWriteFile(path, data, fileOpts); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

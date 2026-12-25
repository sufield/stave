// Command transformconformance checks a transform against the published
// conformance pairs in testdata/transform-conformance/<case>/: raw/ holds
// aws-snapshot.sh output, expected/ the obs.v0.1 snapshots the provided
// transform (iam-lean) writes.
//
// Usage:
//
//	go run ./internal/tools/transformconformance -- <transform command...>
//	go run ./internal/tools/transformconformance -cases DIR -- <transform command...>
//
// The transform is any program: for each case it is run as
//
//	<transform command...> <case>/raw <out-dir> --account-id 000000000000 --now 2026-01-01T12:00:00Z
//
// and must write exactly the files in expected/, no more and no fewer. Each
// file must be valid JSON equal to the expected one, with object key order
// and the order of .assets (sorted by type, then id) ignored; every value counts.
//
// Exit codes: 0 every case passes; 1 a case fails; 2 usage error or no cases.
package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

func main() {
	cases := flag.String("cases", "testdata/transform-conformance", "folder of conformance cases")
	flag.Parse()
	command := flag.Args()
	if len(command) == 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./internal/tools/transformconformance [-cases DIR] -- <transform command...>")
		os.Exit(2)
	}
	code, err := run(*cases, command, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
	}
	os.Exit(code)
}

// run checks every case under casesDir and returns the exit code.
func run(casesDir string, command []string, w io.Writer) (int, error) {
	entries, err := os.ReadDir(casesDir)
	if err != nil {
		return 2, fmt.Errorf("read cases: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return 2, fmt.Errorf("no cases found in %s", casesDir)
	}
	out, err := os.MkdirTemp("", "transform-conformance-")
	if err != nil {
		return 2, fmt.Errorf("temp dir: %w", err)
	}
	defer os.RemoveAll(out)

	code := 0
	for _, name := range names {
		problems := checkCase(filepath.Join(casesDir, name), filepath.Join(out, name), command)
		if len(problems) == 0 {
			fmt.Fprintf(w, "ok   %s\n", name)
			continue
		}
		code = 1
		for _, p := range problems {
			fmt.Fprintf(w, "FAIL %s: %s\n", name, strings.ReplaceAll(strings.TrimRight(p, "\n"), "\n", "\n  "))
		}
	}
	return code, nil
}

func checkCase(caseDir, outDir string, command []string) []string {
	want, err := files(filepath.Join(caseDir, "expected"))
	if err != nil || len(want) == 0 {
		return []string{"no expected files in " + filepath.Join(caseDir, "expected")}
	}
	args := append(slices.Clone(command[1:]), filepath.Join(caseDir, "raw"), outDir,
		"--account-id", "000000000000", "--now", "2026-01-01T12:00:00Z")
	if log, err := exec.Command(command[0], args...).CombinedOutput(); err != nil {
		return []string{fmt.Sprintf("transform failed: %v\n%s", err, log)}
	}
	got, err := files(outDir)
	if err != nil {
		return []string{"transform wrote no output folder: " + err.Error()}
	}

	var problems []string
	for _, f := range want {
		if !slices.Contains(got, f) {
			problems = append(problems, "missing "+f)
			continue
		}
		if p := compareFile(filepath.Join(caseDir, "expected", f), filepath.Join(outDir, f)); p != "" {
			problems = append(problems, f+" "+p)
		}
	}
	for _, f := range got {
		if !slices.Contains(want, f) {
			problems = append(problems, "unexpected file "+f)
		}
	}
	return problems
}

// files lists the regular files in dir, sorted.
func files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// compareFile returns "" when both files hold the same snapshot, else why not.
func compareFile(wantPath, gotPath string) string {
	want, err := normalized(wantPath)
	if err != nil {
		return "expected file: " + err.Error()
	}
	got, err := normalized(gotPath)
	if err != nil {
		return "is not valid JSON: " + err.Error()
	}
	if bytes.Equal(want, got) {
		return ""
	}
	return "differs:\n" + firstDifference(want, got)
}

// normalized parses a snapshot strictly and renders it with sorted keys and
// .assets sorted by type, then id.
func normalized(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after the JSON value")
	}
	if m, ok := doc.(map[string]any); ok {
		if assets, ok := m["assets"].([]any); ok {
			slices.SortStableFunc(assets, func(a, b any) int {
				return cmp.Or(cmp.Compare(field(a, "type"), field(b, "type")), cmp.Compare(field(a, "id"), field(b, "id")))
			})
		}
	}
	return json.MarshalIndent(doc, "", "  ") // map keys are sorted
}

func field(v any, key string) string {
	m, _ := v.(map[string]any)
	s, _ := m[key].(string)
	return s
}

// firstDifference shows the lines around the first line that differs.
func firstDifference(want, got []byte) string {
	w, g := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	lo := max(0, i-3)
	var b strings.Builder
	fmt.Fprintf(&b, "first difference at line %d\n", i+1)
	for _, side := range []struct {
		label string
		lines []string
	}{{"-", w}, {"+", g}} {
		for j := lo; j < min(len(side.lines), i+4); j++ {
			fmt.Fprintf(&b, "%s %s\n", side.label, side.lines[j])
		}
	}
	return b.String()
}

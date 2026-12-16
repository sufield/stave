//go:build ignore

// Command discovery — Datalog reachability + condition verification chain discovery.
//
// Discovers attack chains in a Stave snapshot that aren't covered
// by the existing manually authored chain YAMLs. The pipeline:
//
//	stave export sir --format jsonl  →  JSONL facts
//	extract.go                       →  per-predicate .facts TSVs
//	souffle discovery.dl             →  path-tracking reachability (you run it)
//	verify (--verify)                →  per-chain condition satisfiability
//	dedup against chains/*.yaml      →  novel vs confirmed
//	report
//
// This program never starts Soufflé. It runs in two passes. Pass 1
// writes the facts and prints the souffle command to run:
//
//	go run ./internal/reasoning/souffle/discovery/*.go \
//	    -snapshot observations/ -controls controls/ -out /tmp/disc
//
// Run the printed souffle command, then pass 2 reads its output:
//
//	go run ./internal/reasoning/souffle/discovery/*.go \
//	    -souffle-out /tmp/disc/souffle -novel-only -verify
//
// Run from the stave/ directory so relative paths resolve.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

type options struct {
	jsonl      string
	snapshot   string
	controls   string
	chains     string
	stave      string
	souffleOut string
	out        string
	now        string
	query      string
	novelOnly  bool
	jsonOutput bool
	verify     bool
	maxHops    int
}

func parseFlags() *options {
	opts := &options{}
	flag.StringVar(&opts.jsonl, "jsonl", "", "Pre-existing JSONL fact stream (mutually exclusive with -snapshot).")
	flag.StringVar(&opts.snapshot, "snapshot", "", "Snapshot observations directory.")
	flag.StringVar(&opts.controls, "controls", "controls", "Controls directory.")
	flag.StringVar(&opts.chains, "chains", "internal/chains", "Chain YAML directory for dedup.")
	flag.StringVar(&opts.stave, "stave", "./stave", "Path to stave binary.")
	flag.StringVar(&opts.souffleOut, "souffle-out", "", "Directory Soufflé wrote its output to (pass 2). Without it, the program writes the facts and prints the souffle command (pass 1).")
	flag.StringVar(&opts.out, "out", "chain-discovery", "Directory for the facts and Soufflé's output (pass 1).")
	flag.StringVar(&opts.now, "now", "2026-01-15T00:00:00Z", "--eval-time for deterministic output.")
	flag.StringVar(&opts.query, "query", "all", "Security queries: all|escalation|exfil|external|confused-deputy.")
	flag.BoolVar(&opts.novelOnly, "novel-only", false, "Only show paths not covered by existing chains.")
	flag.BoolVar(&opts.jsonOutput, "json", false, "Output as JSON.")
	flag.BoolVar(&opts.verify, "verify", false, "Verify path conditions are satisfiable.")
	flag.IntVar(&opts.maxHops, "max-hops", 5, "Maximum path depth (1-5).")
	flag.Parse()

	if opts.souffleOut != "" {
		if opts.jsonl != "" || opts.snapshot != "" {
			fmt.Fprintln(os.Stderr, "discovery: -souffle-out reads results; drop -snapshot and -jsonl, which are for pass 1")
			os.Exit(2)
		}
		return opts
	}
	if opts.jsonl == "" && opts.snapshot == "" {
		fmt.Fprintln(os.Stderr, "discovery: supply -snapshot <dir> or -jsonl <file> to write facts, or -souffle-out <dir> to read Soufflé's results")
		os.Exit(2)
	}
	if opts.jsonl != "" && opts.snapshot != "" {
		fmt.Fprintln(os.Stderr, "discovery: -jsonl and -snapshot are mutually exclusive")
		os.Exit(2)
	}
	if opts.maxHops < 1 || opts.maxHops > 5 {
		fmt.Fprintln(os.Stderr, "discovery: -max-hops must be 1-5")
		os.Exit(2)
	}
	return opts
}

func main() {
	opts := parseFlags()
	if opts.souffleOut != "" {
		analyze(opts, opts.souffleOut)
		return
	}
	writeFacts(opts)
}

// writeFacts is pass 1: export and split the facts, then print the
// souffle command. Stave never starts Soufflé; the user runs it.
func writeFacts(opts *options) {
	workDir := opts.out
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		fail("mkdir %s: %v", workDir, err)
	}

	_, thisFile, _, _ := runtime.Caller(0)
	discoveryDir := filepath.Dir(thisFile)
	iamDir := filepath.Join(discoveryDir, "..", "iam")

	// 1. Get JSONL facts.
	fmt.Fprintln(os.Stderr, "── Step 1: export SIR facts ──")
	jsonlPath := filepath.Join(workDir, "facts.jsonl")
	if opts.jsonl != "" {
		data, err := os.ReadFile(opts.jsonl)
		if err != nil {
			fail("read jsonl: %v", err)
		}
		os.WriteFile(jsonlPath, data, 0o644)
	} else {
		data, err := exportSIR(opts)
		if err != nil {
			fail("export sir: %v", err)
		}
		os.WriteFile(jsonlPath, data, 0o644)
	}
	lineCount := countLines(jsonlPath)
	fmt.Fprintf(os.Stderr, "  %d facts exported\n", lineCount)

	// 2. Split JSONL into per-predicate .facts files.
	fmt.Fprintln(os.Stderr, "── Step 2: split facts ──")
	factsDir := filepath.Join(workDir, "facts")
	if err := runExtract(opts, iamDir, jsonlPath, factsDir); err != nil {
		fail("extract: %v", err)
	}
	factFiles, _ := filepath.Glob(filepath.Join(factsDir, "*.facts"))
	fmt.Fprintf(os.Stderr, "  %d predicate files\n", len(factFiles))

	// 3. Print the Soufflé command for the user to run.
	souffleOut := filepath.Join(workDir, "souffle")
	if err := os.MkdirAll(souffleOut, 0o755); err != nil {
		fail("mkdir %s: %v", souffleOut, err)
	}
	fmt.Fprintln(os.Stderr, "── Step 3: run Soufflé, then pass 2 ──")
	fmt.Printf("souffle %s -F %s -D %s -I %s\n",
		filepath.Join(discoveryDir, "discovery.dl"), factsDir, souffleOut, iamDir)
	fmt.Printf("go run ./internal/reasoning/souffle/discovery/*.go -souffle-out %s\n", souffleOut)
}

// analyze is pass 2: read the output directory Soufflé wrote.
func analyze(opts *options, souffleOut string) {
	// 4. Parse Soufflé output.
	fmt.Fprintln(os.Stderr, "── Step 4: parse results ──")
	results, err := parseResults(souffleOut, opts)
	if err != nil {
		fail("parse results: %v", err)
	}

	// 5. Verify path conditions (optional).
	var verification map[int]verifyStatus
	if opts.verify {
		fmt.Fprintln(os.Stderr, "── Step 5: verify path conditions ──")
		verification = verifyAll(results, souffleOut)
	}

	// 6. Load known chains for dedup.
	fmt.Fprintln(os.Stderr, "── Step 6: dedup against known chains ──")
	knownChains, err := loadChains(opts.chains)
	if err != nil {
		fail("load chains: %v", err)
	}

	novel, confirmed := dedup(results, knownChains)
	fmt.Fprintf(os.Stderr, "  %d novel, %d confirmed\n", len(novel), len(confirmed))

	// 7. Report.
	if opts.novelOnly {
		confirmed = nil
	}

	counts := parseCounts(souffleOut)
	if opts.jsonOutput {
		reportJSONVerified(results, novel, confirmed, counts, verification)
	} else {
		reportTextVerified(results, novel, confirmed, counts, opts, verification)
	}
}

func exportSIR(opts *options) ([]byte, error) {
	args := []string{
		"export", "sir",
		"--controls", opts.controls,
		"--observations", opts.snapshot,
		"--eval-time", opts.now,
		"--format", "jsonl",
	}
	cmd := exec.Command(opts.stave, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w\nstderr: %s", err, stderr.String())
	}
	return stdout.Bytes(), nil
}

func runExtract(opts *options, iamDir, jsonlPath, factsDir string) error {
	extractGo := filepath.Join(iamDir, "extract.go")
	args := []string{
		"run", extractGo,
		"-jsonl", jsonlPath,
		"-out", factsDir,
	}
	cmd := exec.Command("go", args...)
	cmd.Stdout = io.Discard
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w\nstderr: %s", err, stderr.String())
	}
	return nil
}

// ── Soufflé CSV parsing ──

type discoveredPath struct {
	Category string   `json:"category"`
	Source   string   `json:"source"`
	Target   string   `json:"target"`
	Action   string   `json:"action,omitempty"`
	ViaRole  string   `json:"via_role,omitempty"`
	Service  string   `json:"service,omitempty"`
	Hops     int      `json:"hops"`
	Path     []string `json:"path"`
}

func parseResults(souffleOut string, opts *options) ([]discoveredPath, error) {
	var all []discoveredPath

	q := opts.query

	if q == "all" || q == "escalation" {
		paths, err := parseEscalation(souffleOut)
		if err != nil {
			return nil, err
		}
		all = append(all, paths...)
	}
	if q == "all" || q == "exfil" {
		paths, err := parseExfil(souffleOut)
		if err != nil {
			return nil, err
		}
		all = append(all, paths...)
	}
	if q == "all" || q == "external" {
		paths, err := parseExternal(souffleOut)
		if err != nil {
			return nil, err
		}
		all = append(all, paths...)
	}
	if q == "all" || q == "confused-deputy" {
		paths, err := parseConfusedDeputy(souffleOut)
		if err != nil {
			return nil, err
		}
		all = append(all, paths...)
	}

	// Filter by max-hops.
	var filtered []discoveredPath
	for _, p := range all {
		if p.Hops <= opts.maxHops {
			filtered = append(filtered, p)
		}
	}

	slices.SortFunc(filtered, func(a, b discoveredPath) int {
		if a.Category != b.Category {
			return strings.Compare(a.Category, b.Category)
		}
		if a.Hops != b.Hops {
			return a.Hops - b.Hops
		}
		return strings.Compare(a.Source, b.Source)
	})
	return filtered, nil
}

func parseEscalation(dir string) ([]discoveredPath, error) {
	lines, err := readCSV(filepath.Join(dir, "escalation_path.csv"))
	if err != nil {
		return nil, err
	}
	var out []discoveredPath
	for _, cols := range lines {
		if len(cols) < 6 {
			continue
		}
		hops, _ := strconv.Atoi(cols[2])
		path := filterHops(cols[3:6])
		path = append(path, cols[1])
		out = append(out, discoveredPath{
			Category: "escalation",
			Source:   cols[0],
			Target:   cols[1],
			Hops:     hops,
			Path:     path,
		})
	}
	return out, nil
}

func parseExfil(dir string) ([]discoveredPath, error) {
	lines, err := readCSV(filepath.Join(dir, "exfil_path.csv"))
	if err != nil {
		return nil, err
	}
	var out []discoveredPath
	for _, cols := range lines {
		if len(cols) < 4 {
			continue
		}
		hops, _ := strconv.Atoi(cols[3])
		out = append(out, discoveredPath{
			Category: "exfiltration",
			Source:   cols[0],
			Target:   cols[1],
			ViaRole:  cols[2],
			Hops:     hops,
			Path:     []string{cols[0], cols[2], cols[1]},
		})
	}
	return out, nil
}

func parseExternal(dir string) ([]discoveredPath, error) {
	lines, err := readCSV(filepath.Join(dir, "external_reach.csv"))
	if err != nil {
		return nil, err
	}
	var out []discoveredPath
	for _, cols := range lines {
		if len(cols) < 5 {
			continue
		}
		hops, _ := strconv.Atoi(cols[4])
		out = append(out, discoveredPath{
			Category: "external-reach",
			Source:   cols[0],
			Target:   cols[1],
			Action:   cols[2],
			ViaRole:  cols[3],
			Hops:     hops,
			Path:     []string{cols[0], cols[3], cols[1]},
		})
	}
	return out, nil
}

func parseConfusedDeputy(dir string) ([]discoveredPath, error) {
	lines, err := readCSV(filepath.Join(dir, "confused_deputy_path.csv"))
	if err != nil {
		return nil, err
	}
	var out []discoveredPath
	for _, cols := range lines {
		if len(cols) < 4 {
			continue
		}
		out = append(out, discoveredPath{
			Category: "confused-deputy",
			Source:   cols[0],
			Target:   cols[2],
			Action:   cols[3],
			Service:  cols[1],
			Hops:     1,
			Path:     []string{cols[1], cols[0], cols[2]},
		})
	}
	return out, nil
}

func parseCounts(dir string) map[string]int {
	counts := map[string]int{}
	lines, err := readCSV(filepath.Join(dir, "_discovery_count.csv"))
	if err != nil {
		return counts
	}
	for _, cols := range lines {
		if len(cols) >= 2 {
			n, _ := strconv.Atoi(cols[1])
			counts[cols[0]] = n
		}
	}
	return counts
}

// ── Utilities ──

func readCSV(path string) ([][]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var rows [][]string
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		rows = append(rows, strings.Split(line, "\t"))
	}
	return rows, nil
}

func filterHops(hops []string) []string {
	var out []string
	for _, h := range hops {
		if h != "" && h != "—" {
			out = append(out, h)
		}
	}
	return out
}

func countLines(path string) int {
	data, _ := os.ReadFile(path)
	n := 0
	for _, b := range data {
		if b == '\n' {
			n++
		}
	}
	return n
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "discovery: "+format+"\n", args...)
	os.Exit(1)
}

// ── JSON output ──

type jsonReport struct {
	Counts       map[string]int          `json:"counts"`
	Novel        []discoveredPath        `json:"novel"`
	Confirmed    []discoveredPath        `json:"confirmed,omitempty"`
	Verification map[string]verifyStatus `json:"verification,omitempty"`
	Total        int                     `json:"total"`
}

func reportJSON(all []discoveredPath, novel, confirmed []discoveredPath, counts map[string]int) {
	reportJSONVerified(all, novel, confirmed, counts, nil)
}

func reportJSONVerified(all []discoveredPath, novel, confirmed []discoveredPath, counts map[string]int, verification map[int]verifyStatus) {
	r := jsonReport{
		Counts:    counts,
		Novel:     novel,
		Confirmed: confirmed,
		Total:     len(all),
	}
	if r.Novel == nil {
		r.Novel = []discoveredPath{}
	}
	if verification != nil {
		r.Verification = make(map[string]verifyStatus, len(verification))
		for i, v := range verification {
			r.Verification[fmt.Sprintf("%d", i)] = v
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(r)
}

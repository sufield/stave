package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed encoding/rules.dl
var rules []byte

// Not a time limit for a verdict: an engine that hits it ends the program.
const engineLimit = 5 * time.Minute

type solver struct {
	name string
	args []string
}

var solvers = []solver{
	{"z3", []string{"rlimit=10000000", "-smt2"}},
	{"cvc5", []string{"--incremental", "--strings-exp", "--produce-models", "--rlimit-per=10000000"}},
}

// The versions the encoding was tested with, as --version prints them.
var engineVersions = []struct {
	name, want string
	version    *regexp.Regexp
}{
	{"z3", "5.5.0", regexp.MustCompile(`(?m)^Z3 version (\S+)`)},
	{"cvc5", "1.5.0", regexp.MustCompile(`(?m)^cvc5 (\S+)`)},
	{"souffle", "2.5", regexp.MustCompile(`(?m)^Version: (\S+)`)},
}

func checkEngines() error {
	for _, e := range engineVersions {
		out, err := runEngine(e.name, "--version")
		if err != nil {
			return err
		}
		found := e.version.FindStringSubmatch(out)
		if found == nil {
			return fmt.Errorf("%s --version does not name a version, want %s:\n%s", e.name, e.want, out)
		}
		if found[1] != e.want {
			return fmt.Errorf("%s is version %s, want %s", e.name, found[1], e.want)
		}
	}
	return nil
}

func runEngine(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), engineLimit)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s: stopped after %s", name, engineLimit)
	}
	if errors.Is(err, exec.ErrNotFound) {
		return "", fmt.Errorf("%s is not installed; README.md says how to install it", name)
	}
	if err != nil {
		return stdout.String(), fmt.Errorf("%s: %w\n%s%s", name, err, stdout.String(), stderr.String())
	}
	return stdout.String(), nil
}

// solve runs one script and returns the lines the solver printed.
func solve(s solver, dir, script string, wantLines int) ([]string, error) {
	file := filepath.Join(dir, "q.smt2")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		return nil, err
	}
	out, err := runEngine(s.name, append(append([]string{}, s.args...), file)...)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// After "unknown", get-value can print an error in place of its line and
	// make the exit code 1. The caller reads the lines.
	if err != nil && (len(lines) != wantLines || !slices.Contains(lines, "unknown")) {
		return nil, err
	}
	if len(lines) != wantLines {
		return nil, fmt.Errorf("%s: printed %d lines, want %d:\n%s", s.name, len(lines), wantLines, out)
	}
	return lines, nil
}

// souffle runs the rules on the facts and returns the rows of each output.
func souffle(dir string, snap *Snapshot, certain bool) (map[string][][]string, error) {
	facts, out, program := filepath.Join(dir, "facts"), filepath.Join(dir, "out"), filepath.Join(dir, "rules.dl")
	for _, d := range []string{facts, out} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(program, rules, 0o600); err != nil {
		return nil, err
	}
	if err := writeFacts(facts, snap, certain); err != nil {
		return nil, err
	}
	if _, err := runEngine("souffle", "--no-preprocessor", "-F", facts, "-D", out, program); err != nil {
		return nil, err
	}
	tables := map[string][][]string{}
	for _, name := range []string{"finding", "can", "edge", "toadmin"} {
		data, err := os.ReadFile(filepath.Join(out, name+".csv"))
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(string(data)) {
			tables[name] = append(tables[name], strings.Split(strings.TrimSuffix(line, "\n"), "\t"))
		}
	}
	return tables, nil
}

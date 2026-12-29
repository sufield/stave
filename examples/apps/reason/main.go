// Command reason asks Z3, cvc5 and Soufflé which IAM users and roles in a saved
// snapshot can become more powerful, and accepts only an answer all three give.
package main

import (
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

const (
	exitDone      = 0
	exitDiffers   = 1 // compare found a disagreement with Stave
	exitInput     = 2 // bad input or a missing engine
	exitNotFrozen = 3 // the encoding is not the one that was frozen
	exitDisagree  = 4 // the engines disagree
)

// encoding holds what decides an answer, and FROZEN once it exists.
//
//go:embed encoding policy.go targets.go smt.go facts.go snapshot.go verdict.go engines.go
var encoding embed.FS

// hashed is every file that can change an answer. A test fails if a new Go file
// is not here.
var hashed = []string{
	"encoding/rules.dl", "encoding/questions.json",
	"policy.go", "targets.go", "smt.go", "facts.go", "snapshot.go", "verdict.go", "engines.go",
}

const frozenFile = "encoding/FROZEN"

func encodingHash(files fs.FS) (string, error) {
	h := sha256.New()
	for _, name := range hashed {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s %d\n%s", name, len(data), data)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

var errNotFrozen = errors.New("the encoding does not match " + frozenFile)

func checkFrozen(files fs.FS, stderr io.Writer) error {
	frozen, err := fs.ReadFile(files, frozenFile)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintln(stderr, "NOT FROZEN")
		return nil
	}
	if err != nil {
		return err
	}
	hash, err := encodingHash(files)
	if err != nil {
		return err
	}
	if want := strings.TrimSpace(string(frozen)); hash != want {
		return fmt.Errorf("%w: it is %s, frozen was %s", errNotFrozen, hash, want)
	}
	return nil
}

// freeze records the encoding in dir, the folder of this program's source.
func freeze(dir string, stdout io.Writer) error {
	hash, err := encodingHash(os.DirFS(dir))
	if err != nil {
		return fmt.Errorf("run freeze in examples/apps/reason: %w", err)
	}
	if err := os.WriteFile(dir+"/"+frozenFile, []byte(hash+"\n"), 0o644); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, hash)
	return err
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	var err error
	switch {
	case len(args) == 2 && (args[0] == "run" || args[0] == "compare"):
		err = ask(args[0], args[1], stdout, stderr)
	case len(args) == 1 && args[0] == "freeze":
		err = freeze(".", stdout)
	default:
		fmt.Fprintln(stderr, "usage: reason run <snapshot.db>\n       reason compare <snapshot.db>\n       reason freeze")
		return exitInput
	}
	if err != nil {
		fmt.Fprintln(stderr, "reason:", err)
	}
	switch {
	case err == nil:
		return exitDone
	case errors.Is(err, errDiffers):
		return exitDiffers
	case errors.Is(err, errNotFrozen):
		return exitNotFrozen
	case errors.Is(err, errDisagree):
		return exitDisagree
	}
	return exitInput
}

func ask(command, path string, stdout, stderr io.Writer) error {
	if err := checkFrozen(encoding, stderr); err != nil {
		return err
	}
	if err := checkEngines(); err != nil {
		return err
	}
	var stave []key
	if command == "compare" { // before the engines run, which takes longer
		var err error
		if stave, err = readFindings(path); err != nil {
			return err
		}
	}
	snap, err := readSnapshot(path)
	if err != nil {
		return err
	}
	d, err := decide(snap)
	if err != nil {
		return err
	}
	if command == "compare" {
		return compare(snap, d, stave, stdout)
	}
	verdicts, err := d.verdicts(snap)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	for _, v := range verdicts {
		if err := enc.Encode(v); err != nil {
			return err
		}
	}
	return nil
}

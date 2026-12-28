package cmd

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/sufield/stave/cmd/cmdutil/cliflags"
	"github.com/sufield/stave/internal/env"
)

// sanitizeRequested reports whether args or STAVE_SANITIZE ask to mask names.
// It is for errors that come before Cobra has read the flags. What it can't
// read counts as yes.
func sanitizeRequested(args []string) bool {
	on, set := false, false
	for _, arg := range args {
		name, value, hasValue := strings.Cut(arg, "=")
		if name != "--"+cliflags.FlagSanitize {
			continue
		}
		v, err := strconv.ParseBool(value)
		on, set = !hasValue || v || err != nil, true
	}
	if raw := env.Sanitize.Raw(); !set && raw != "" {
		v, err := env.ParseBool(raw)
		on = v || err != nil
	}
	return on
}

// typedWords returns the words on the command line that aren't a command, a flag or a
// control ID, for the sanitizer: an error can repeat them. A path adds its
// parts, and the working folder is added because an error can hold that too.
func (a *App) typedWords() []string {
	if !a.Flags.Sanitize {
		return nil
	}
	known := map[string]bool{"true": true, "false": true}
	var visit func(*cobra.Command)
	visit = func(c *cobra.Command) {
		known[c.Name()] = true
		flag := func(f *pflag.Flag) { known["--"+f.Name] = true }
		c.Flags().VisitAll(flag)
		c.PersistentFlags().VisitAll(flag)
		for _, sub := range c.Commands() {
			visit(sub)
		}
	}
	visit(a.Root)

	var words []string
	add := func(word string) {
		if known[word] || strings.HasPrefix(word, "CTL.") || !strings.ContainsFunc(word, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			return
		}
		words = append(words, word)
		if quoted := strings.Trim(strconv.Quote(word), `"`); quoted != word {
			words = append(words, quoted) // as an error made with %q prints it
		}
	}
	addValue := func(value string) {
		add(value)
		for part := range strings.SplitSeq(value, ",") {
			add(part)
			if strings.ContainsAny(part, `/\`) {
				add(filepath.Clean(part))
				for _, name := range strings.FieldsFunc(part, func(r rune) bool { return r == '/' || r == '\\' }) {
					add(name)
				}
			}
		}
	}
	for _, arg := range os.Args[1:] {
		if !strings.HasPrefix(arg, "-") {
			addValue(arg)
			continue
		}
		name, value, _ := strings.Cut(arg, "=")
		addValue(value)
		if len(name) > 2 {
			add(name)
			if name[1] != '-' {
				addValue(arg[2:]) // -fjson
			}
		}
	}
	if dir, err := os.Getwd(); err == nil {
		add(dir)
	}
	return words
}

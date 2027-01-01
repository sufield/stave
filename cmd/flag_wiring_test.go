package cmd

import (
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// shadowsGlobal lists the command flags that have the name of a global one,
// with the reason, such as "stave lint --strict".
var shadowsGlobal = map[string]string{}

func walk(c *cobra.Command, visit func(*cobra.Command)) {
	visit(c)
	for _, sub := range c.Commands() {
		walk(sub, visit)
	}
}

// Every command says which words it takes, and no flag hides a global one.
func TestCommandWiring(t *testing.T) {
	app, err := NewApp()
	if err != nil {
		t.Fatal(err)
	}
	global := app.Root.PersistentFlags()
	walk(app.Root, func(c *cobra.Command) {
		if c.Name() == "help" {
			return // Cobra's own
		}
		if c.Runnable() && c.Args == nil {
			t.Errorf("%s: set Args, or it ignores extra words", c.CommandPath())
		}
		if c == app.Root {
			return
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			name := c.CommandPath() + " --" + f.Name
			hides := global.Lookup(f.Name) != nil || f.Shorthand != "" && global.ShorthandLookup(f.Shorthand) != nil
			if hides && shadowsGlobal[name] == "" {
				t.Errorf("%s has the name of a global flag", name)
			}
		})
	})
}

// statedDefault finds a flag and the default that the text gives for it.
var statedDefault = regexp.MustCompile(`--([a-z][a-z0-9-]*)[^\n]*(?:\n\s{8,}[^\n-][^\n]*)*?\(default:? ([^);,]+)`)

// realDefault is for a default that the flag itself can't hold.
var realDefault = map[string]string{
	"controls":          "builtin", // a list that is empty until the run
	"stave diff format": "text",    // with --drift; json for two evaluation files
}

// Every flag that a help text names exists, and every default it states is the
// real one.
func TestHelpNamesRealFlags(t *testing.T) {
	app, err := NewApp()
	if err != nil {
		t.Fatal(err)
	}
	anywhere := map[string]bool{"help": true}
	walk(app.Root, func(c *cobra.Command) {
		note := func(f *pflag.Flag) { anywhere[f.Name] = true }
		c.LocalFlags().VisitAll(note)
		c.PersistentFlags().VisitAll(note)
	})
	defaults := 0
	walk(app.Root, func(c *cobra.Command) {
		if c.Name() == "help" || c.Name() == "completion" {
			return
		}
		flag := func(name string) *pflag.Flag {
			if f := c.Flags().Lookup(name); f != nil {
				return f
			}
			return c.InheritedFlags().Lookup(name)
		}
		same := func(name, stated string) {
			f := flag(name)
			if f == nil {
				return // reported below
			}
			defaults++
			stated = strings.Trim(strings.TrimSpace(stated), "`\"")
			if stated != f.DefValue && stated != realDefault[name] && stated != realDefault[c.CommandPath()+" "+name] {
				t.Errorf("%s: the help says that the default of --%s is %q; it is %q", c.CommandPath(), name, stated, f.DefValue)
			}
		}

		text := c.Short + "\n" + c.Long + "\n" + c.Example
		if _, bad := unknownFlags(app.Root, text); len(bad) > 0 {
			t.Errorf("%s: its help names flags that don't exist: %q", c.CommandPath(), bad)
		}
		for line := range strings.Lines(text) {
			if staveCall.MatchString(line) {
				continue // checked above, with the flags of the command it calls
			}
			for _, m := range longFlag.FindAllStringSubmatch(line, -1) {
				if c == app.Root && !anywhere[m[1]] {
					t.Errorf("the help of stave names --%s, which no command has: %s", m[1], strings.TrimSpace(line))
				}
				if flag(m[1]) == nil && c != app.Root && m[1] != "help" {
					t.Errorf("%s: its help names --%s, which it doesn't have: %s", c.CommandPath(), m[1], strings.TrimSpace(line))
				}
			}
		}
		for _, m := range statedDefault.FindAllStringSubmatch(text, -1) {
			same(m[1], m[2])
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) {
			for _, m := range longFlag.FindAllStringSubmatch(f.Usage, -1) {
				if flag(m[1]) == nil {
					t.Errorf("%s: the help of --%s names --%s, which it doesn't have", c.CommandPath(), f.Name, m[1])
				}
			}
			if m := regexp.MustCompile(`\(default:? ([^);,]+)`).FindStringSubmatch(f.Usage); m != nil {
				same(f.Name, m[1])
			}
		})
	})
	if defaults < 15 {
		t.Errorf("found only %d defaults in the help: is statedDefault still right?", defaults)
	}
}

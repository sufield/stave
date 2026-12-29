package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// writeFacts writes the tables that encoding/rules.dl reads, for one pass.
// A statement whose condition cannot hold was dropped when it was read.
func writeFacts(dir string, snap *Snapshot, certain bool) error {
	f := facts{}
	for _, name := range []string{"principal", "stmt", "act", "res", "bounded", "cand", "need", "path", "trust", "admin"} {
		f[name] = nil // an empty table needs its file too
	}
	for i, q := range questions {
		if q.Target == "assume_role" {
			continue // the rules derive it from trust
		}
		way := fmt.Sprintf("%s#%d", q.Control, i)
		f.add("path", way, q.Control)
		for _, a := range q.Actions {
			on := "target"
			if !onTarget(a) {
				on = snap.probe(a)
			}
			f.add("need", way, a, on)
		}
		for _, p := range snap.Principals {
			for _, t := range snap.targets(p, q, certain) {
				f.add("cand", p.ARN, way, t)
			}
		}
	}
	for _, p := range snap.Principals {
		f.add("principal", p.ARN, p.Kind)
		if p.isAdmin() {
			f.add("admin", p.ARN)
		}
		f.addStatements(p.ARN, "id", p.Identity, certain)
		if p.Bounded {
			f.add("bounded", p.ARN)
			f.addStatements(p.ARN, "bnd", p.Boundary, certain)
		}
		for _, r := range snap.Principals {
			if r.ARN == p.ARN {
				continue
			}
			for _, how := range r.trustedAs(p, snap.Account, certain) {
				f.add("trust", r.ARN, p.ARN, how)
			}
		}
	}
	return f.write(dir)
}

type facts map[string][][]string

func (f facts) add(table string, row ...string) { f[table] = append(f[table], row) }

func (f facts) addStatements(principal, layer string, statements []Statement, certain bool) {
	for _, s := range statements {
		// possible: an undecided Deny does not count. certain: an undecided Allow does not.
		if len(s.Undecided) > 0 && s.Allow == certain {
			continue
		}
		effect := "Deny"
		if s.Allow {
			effect = "Allow"
		}
		// The same statement can differ between principals: ${aws:username}.
		id := principal + " " + layer + " " + s.ID
		f.add("stmt", principal, layer, id, effect, flag(s.NotAction), flag(s.NotResource))
		for _, a := range s.Actions {
			f.add("act", id, factRegex(a))
		}
		for _, r := range s.Resources {
			f.add("res", id, factRegex(r))
		}
	}
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// factRegex: * is any text, ? is one character, the rest is literal. Soufflé's
// match compares the whole text, so the expression needs no anchors.
func factRegex(pattern string) string {
	return strings.NewReplacer(`\*`, `.*`, `\?`, `.`).Replace(regexp.QuoteMeta(pattern))
}

func (f facts) write(dir string) error {
	for table, rows := range f {
		var b strings.Builder
		for _, row := range rows {
			for _, cell := range row {
				if strings.ContainsAny(cell, "\t\r\n") {
					return fmt.Errorf("a tab or line break in %q", cell)
				}
			}
			b.WriteString(strings.Join(row, "\t") + "\n")
		}
		if err := os.WriteFile(filepath.Join(dir, table+".facts"), []byte(b.String()), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Package smtlib holds the SMT-LIB v2 quoting rules shared by every
// writer that emits solver input (SIR facts, SMT queries). Snapshot
// text reaches these writers, so a name that has no valid SMT-LIB form
// must be rejected, never emitted.
package smtlib

import "strings"

// Quote renders a Go string as an SMT-LIB v2 string
// literal: surrounded by ", embedded " escaped as "".
func Quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// Symbol renders a predicate name as an SMT-LIB v2 symbol.
//
// Curated has_* / can_* predicates and the dot-joined observation
// paths are valid SMT-LIB *simple symbols* and pass through bare —
// so existing output is byte-identical. Names carrying characters
// outside the simple-symbol charset (IAM condition keys such as
// "iam:PassedToService" reach the projector as raw property keys)
// are wrapped in |…| *quoted symbols*, which admit any character
// except '|' and '\'. Property keys never contain those, so the
// quoted form is always well-formed.
//
// Simple-symbol rule (SMT-LIB v2.6 §3.1): a non-empty sequence of
// letters, digits, and the characters ~ ! @ $ % ^ & * _ - + = < >
// . ? / that does not start with a digit.
func Symbol(name string) string {
	if isSimpleSymbol(name) {
		return name
	}
	return "|" + name + "|"
}

// SymbolRepresentable reports whether name can be rendered as a valid
// SMT-LIB v2 symbol. Simple symbols pass through bare; everything else is
// emitted as a |...| quoted symbol, which SMT-LIB v2.6 §3.1 forbids from
// containing '|' or '\' — there is no escape sequence inside a quoted symbol.
// A name carrying either character therefore has NO valid SMT-LIB
// representation: wrapping it in |...| produces malformed text that breaks
// S-expression structure and can inject solver input. Writers call
// this to fail loud instead of emitting a lie to the reasoning engine.
func SymbolRepresentable(name string) bool {
	if isSimpleSymbol(name) {
		return true
	}
	return !strings.ContainsAny(name, "|\\")
}

func isSimpleSymbol(name string) bool {
	if name == "" {
		return false
	}
	const extra = "~!@$%^&*_-+=<>.?/"
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
			if i == 0 {
				return false // simple symbols cannot start with a digit
			}
		case strings.ContainsRune(extra, r):
		default:
			return false
		}
	}
	return true
}

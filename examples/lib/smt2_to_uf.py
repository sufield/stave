#!/usr/bin/env python3
"""Rewrite an SMT-LIB script that uses String only as names into an
uninterpreted-sort script Yices can read.

Yices has no String theory. Stave's SMT2 export and the example
queries use strings only as identifiers compared with `=`/`distinct`,
so replacing the String sort with an uninterpreted sort `Str` and each
string literal with a constant, all pairwise distinct, preserves
satisfiability exactly.

Scripts that call string functions (str.*, re.*) cannot be translated;
the tool exits 3 and names the function, so callers report the query as
unsupported instead of passing or failing it silently.

Usage: smt2_to_uf.py < in.smt2 > out.smt2
"""
from __future__ import annotations

import re
import sys

UNSUPPORTED = re.compile(r"^(str|re)\.|^(int\.to\.str|str\.to\.int)$")


def tokenize(src: str):
    """Yield (kind, text) tokens; kind in {str, sym, punct, ws}. Comments dropped."""
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == ";":
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif c == '"':
            j = i + 1
            buf = []
            while j < n:
                if src[j] == '"':
                    if j + 1 < n and src[j + 1] == '"':
                        buf.append('"')
                        j += 2
                        continue
                    break
                buf.append(src[j])
                j += 1
            yield "str", "".join(buf)
            i = j + 1
        elif c == "|":
            j = src.index("|", i + 1)
            yield "sym", src[i:j + 1]
            i = j + 1
        elif c in "()":
            yield "punct", c
            i += 1
        elif c.isspace():
            j = i
            while j < n and src[j].isspace():
                j += 1
            yield "ws", src[i:j]
            i = j
        else:
            j = i
            while j < n and not src[j].isspace() and src[j] not in '()";|':
                j += 1
            yield "sym", src[i:j]
            i = j


def const_name(s: str) -> str:
    return "|str:" + s.replace("|", "_").replace("\\", "_") + "|"


def main() -> int:
    src = sys.stdin.read()
    out, literals = [], {}
    prev_open = False
    for kind, text in tokenize(src):
        if kind == "str":
            name = literals.setdefault(text, const_name(text))
            out.append(name)
        elif kind == "sym":
            if prev_open and UNSUPPORTED.search(text):
                print(f"smt2_to_uf: unsupported string function {text}", file=sys.stderr)
                return 3
            out.append("Str" if text == "String" else text)
        else:
            out.append(text)
        if kind != "ws":
            prev_open = kind == "punct" and text == "("
    body = "".join(out)
    # Drop the source logic; the result is quantifier-free UF + LIA.
    body = re.sub(r"\(set-logic\s+[^)]*\)", "", body)
    head = ["(set-logic QF_UFLIA)", "(declare-sort Str 0)"]
    head += [f"(declare-const {v} Str)" for v in literals.values()]
    if len(literals) >= 2:
        head.append("(assert (distinct " + " ".join(literals.values()) + "))")
    sys.stdout.write("\n".join(head) + "\n" + body)
    return 0


if __name__ == "__main__":
    sys.exit(main())

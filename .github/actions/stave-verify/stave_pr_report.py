#!/usr/bin/env python3
"""Format Stave apply --format json output into a Pull Request comment.

Writes a markdown comment to --out and prints two numbers to stdout for the
action's outputs: findings and undecided controls. Deterministic: same findings ->
same comment.
"""
import argparse
import json
import re
import sys

_SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX = 60000  # GitHub refuses a comment of more than 65,536 characters
_MARK = "<!-- stave-verify -->"  # lets the action find/replace its own comment


def _short_arn(arn: str) -> str:
    # arn:aws:iam::123:role/x -> role/x ; keep non-ARNs as-is
    return arn.split(":")[-1] if arn.startswith("arn:") else arn


def _clean(value, limit: int) -> str:
    """One line of printable text, without direction marks and the like."""
    text = " ".join("".join(c if c.isprintable() else " " for c in str(value or "")).split())
    return text if len(text) <= limit else text[:limit] + "…"


def _code(value, limit: int = 200) -> str:
    # GitHub shows a code span as it is: no links, no mentions. Only these two
    # characters would end the span or the table cell.
    return "`" + (_clean(value, limit).replace("`", "'").replace("|", "¦") or "?") + "`"


def _text(value, limit: int = 300) -> str:
    # Entities stop the markup. GitHub looks for links and mentions after it has
    # decoded them, so an invisible space breaks those.
    text = re.sub(r"([@#]|:/|www)", "\\1\u200b", _clean(value, limit), flags=re.I)
    return re.sub(r"[!-~]", lambda m: m[0] if m[0].isalnum() or m[0] in ".,:;'()/?%+=-" else f"&#{ord(m[0])};", text)


def _what(chain: dict) -> str:
    # The first sentence of the description says what the chain is.
    return re.split(r"(?<=[.!?]) ", " ".join((chain.get("description") or "").split()))[0]


def _table(kind: str, items: list, severity: str, ident: str, issue, room: int) -> tuple[str, int]:
    """Return the table, the most severe first, and how many items don't fit in room."""
    rows = [f"| Severity | {kind} | Resource | Issue |", "|---|---|---|---|"]
    for shown, f in enumerate(sorted(items, key=lambda x: _SEV_ORDER.get((x.get(severity) or "").lower(), 9))):
        sev = (f.get(severity) or "").lower()
        row = (f"| {_SEV_ICON.get(sev, '⚪')} {_text(sev.title(), 20) or '?'} | {_code(f.get(ident))} | "
               f"{_code(_short_arn(str(f.get('asset_id') or '')))} | {_text(issue(f))} |")
        room -= len(row) + 1
        if room < 0:
            return "\n".join(rows), len(items) - shown
        rows.append(row)
    return "\n".join(rows), 0


def render(doc: dict) -> tuple[str, int, int]:
    """Return the comment, the number of findings and of undecided controls."""
    findings = doc.get("findings", []) or []
    chains = doc.get("chain_findings", []) or []
    n = len(findings)
    undecided = len({f.get("control_id") for f in doc.get("indeterminate") or []})
    unevaluated = len(doc.get("unevaluated_assets") or [])
    gaps = ""
    if undecided:
        gaps += (f"\n\n**{undecided} control{' is' if undecided == 1 else 's are'} undecided**: "
                 "the snapshot lacks data they need. Undecided is not a pass.")
    if unevaluated:
        gaps += (f"\n\n**{unevaluated} asset{' was' if unevaluated == 1 else 's were'} not evaluated**: "
                 f"no control covers {'its type' if unevaluated == 1 else 'their types'}.")
    not_run = (doc.get("scope") or {}).get("controls_not_run", 0)
    own = ((doc.get("extensions") or {}).get("resolved_paths") or {}).get("controls", "")
    scope = ""
    if not_run:
        scope += (f"\n\n**{not_run} control{'' if not_run == 1 else 's'} didn't run**, because the action or the workflow "
                  "narrowed the check. This result says nothing about them.")
    if own and "builtin" not in own.split(","):
        scope += f"\n\nOnly the controls in {_code(own)} ran, not the built-in ones."
    waiting = len(doc.get("risk_signals") or [])
    if waiting:
        scope += (f"\n\n**{waiting} check{'' if waiting == 1 else 's'} found an unsafe resource** that is still inside "
                  "the control's time limit.")
    gaps += scope
    run = doc.get("run", {}) or {}
    engines = "CEL"  # apply output is CEL state-assertions; compound engines noted when present
    foot = (f"\n\n_Tool: `stave` {_text(run.get('tool_version'), 100)} · "
            f"snapshots: {_text(run.get('snapshots', '?'), 20)} · engines: {engines} · "
            f"deterministic — re-run to reproduce._\n{_MARK}")

    if n == 0 and not chains and (undecided or unevaluated):
        return (f"## 🛡️ Stave Security Verification — ❔ undecided\n\n"
                f"No findings, but Stave can't say that the snapshot is safe.{gaps}{foot}", 0, undecided)
    if n == 0 and not chains:
        return (f"## 🛡️ Stave Security Verification — ✅ no findings\n\n"
                f"{'No evaluated control reports a violation' if waiting else 'All evaluated controls passed'}.{gaps}{foot}", 0, 0)

    counts, tables = [], []
    room = _MAX - 2000 - len(gaps) - len(foot)  # 2000 for the sentences around the tables
    for kind, name, items, severity, ident, issue in (
            ("Attack chain", "attack chain", chains, "severity", "chain", _what),
            ("Control", "finding", findings, "control_severity", "control_id", lambda f: f.get("control_name"))):
        if not items:
            continue
        total = f"{len(items)} {name}{'s' if len(items) != 1 else ''}"
        counts.append(total)
        # Chains leave at least half of the room to the findings.
        table, hidden = _table(kind, items, severity, ident, issue, room // 2 if items is chains and findings else room)
        room -= len(table)
        if hidden:
            table += (f"\n\n**{hidden} of {total} {'is' if hidden == 1 else 'are'}n't shown**, because GitHub limits the size of a comment. "
                      "The most severe come first. `stave apply --include-atomic` on the same snapshot lists them all.")
        tables.append(table)

    body = (f"## 🛡️ Stave Security Verification — {', '.join(counts)}\n\n" + "\n\n".join(tables) +
            f"\n\n**These are deterministic violations, not suggestions** — each is a proven "
            f"control failure with evidence in the Security tab.{gaps}{foot}")
    return body, n, undecided


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    doc = json.load(open(a.findings))
    body, n, undecided = render(doc)
    open(a.out, "w").write(body)
    print(n, undecided)
    return 0


if __name__ == "__main__":
    sys.exit(main())

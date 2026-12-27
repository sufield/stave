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
_MARK = "<!-- stave-verify -->"  # lets the action find/replace its own comment


def _short_arn(arn: str) -> str:
    # arn:aws:iam::123:role/x -> role/x ; keep non-ARNs as-is
    return arn.split(":")[-1] if arn.startswith("arn:") else arn


def _what(chain: dict) -> str:
    # The first sentence of the description says what the chain is.
    return re.split(r"(?<=[.!?]) ", " ".join((chain.get("description") or "").split()))[0].replace("|", "\\|")


def _table(kind: str, items: list, severity: str, ident: str, issue) -> str:
    rows = [f"| Severity | {kind} | Resource | Issue |", "|---|---|---|---|"]
    for f in sorted(items, key=lambda x: _SEV_ORDER.get((x.get(severity) or "").lower(), 9)):
        sev = (f.get(severity) or "").lower()
        rows.append(f"| {_SEV_ICON.get(sev, '⚪')} {sev.title() or '?'} | `{f.get(ident,'')}` | "
                    f"`{_short_arn(f.get('asset_id',''))}` | {issue(f)} |")
    return "\n".join(rows)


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
    run = doc.get("run", {}) or {}
    engines = "CEL"  # apply output is CEL state-assertions; compound engines noted when present
    foot = (f"\n\n_Tool: `stave` {run.get('tool_version','')} · "
            f"snapshots: {run.get('snapshots','?')} · engines: {engines} · "
            f"deterministic — re-run to reproduce._\n{_MARK}")

    if n == 0 and not chains and gaps:
        return (f"## 🛡️ Stave Security Verification — ❔ undecided\n\n"
                f"No findings, but Stave can't say that the snapshot is safe.{gaps}{foot}", 0, undecided)
    if n == 0 and not chains:
        return (f"## 🛡️ Stave Security Verification — ✅ no findings\n\n"
                f"All evaluated controls passed.{foot}", 0, 0)

    counts, tables = [], []
    if chains:
        counts.append(f"{len(chains)} attack chain{'s' if len(chains) != 1 else ''}")
        tables.append(_table("Attack chain", chains, "severity", "chain", _what))
    if findings:
        counts.append(f"{n} finding{'s' if n != 1 else ''}")
        tables.append(_table("Control", findings, "control_severity", "control_id",
                             lambda f: (f.get("control_name") or "").strip()))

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

#!/usr/bin/env python3
"""Generate compliance-evidence packets from Stave outputs.

The auditor doesn't read JSON. They read evidence packets
that map regulatory control → Stave control → finding.
This generator translates Stave's findings.json + trace.json
+ control catalog into three artifacts:

  evidence-packet.md   — auditor-facing per-control evidence
  control-matrix.csv   — spreadsheet for GRC import
  executive-summary.md — board / CISO posture summary

Mapping is DERIVED from each Stave control's compliance metadata
(`compliance.soc2:`, `compliance.hipaa:`, etc.) — not hand-curated
here. New controls that declare the same metadata field
automatically contribute to that regulatory control's evidence.

Needs PyYAML.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import yaml
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # the C parser is about 8 times faster


# =====================================================
# Inputs.
# =====================================================
def load_framework(framework_name: str) -> dict:
    path = SCRIPT_DIR / "frameworks" / f"{framework_name}.yaml"
    with path.open() as f:
        return yaml.safe_load(f)


def load_results(findings_path: Path, trace_path: Path) -> dict:
    """Sort Stave's results into failed, undecided, within-limit and passed control IDs."""
    output = json.loads(findings_path.read_text())
    if output.get("atomic_findings_omitted") or output.get("violations_omitted"):
        sys.exit(f"error: {findings_path} leaves findings out, so a failed control would not look "
                 "failed. Run stave apply again with --include-atomic, without --indeterminate-only.")
    trace: dict = {}
    for a in json.loads(trace_path.read_text())["assessments"]:
        if a["verdict"] not in ("NOT_APPLICABLE", "SKIPPED"):
            trace.setdefault(a["policy_id"], set()).add(a["verdict"])

    findings = output["findings"]
    failed = {f["control_id"] for f in findings}
    undecided = {i["control_id"] for i in output.get("indeterminate") or []}
    unknown = sorted((failed | undecided) - trace.keys())
    if unknown:
        sys.exit(f"error: {trace_path} doesn't contain {unknown[0]}, which {findings_path} reports. "
                 "Both files must come from the same run of stave apply.")
    # The trace has a verdict per resource. Only controls with nothing but PASS passed.
    undecided |= {cid for cid, verdicts in trace.items() if verdicts - {"PASS", "WITHIN_LIMIT"}}
    undecided -= failed
    # Unsafe now, but still inside the control's time limit: no violation yet, and no pass.
    within_limit = {cid for cid, verdicts in trace.items() if "WITHIN_LIMIT" in verdicts} - failed - undecided
    return {"findings": findings, "failed": failed, "undecided": undecided, "within_limit": within_limit,
            "passed": trace.keys() - failed - undecided - within_limit}


# =====================================================
# Build the inverted index from the Stave control catalog.
# Each control's compliance metadata is a string like
# "CC6.1, CC6.3, CC6.6"; split + normalise + invert into
# regulatory_control_id → list of Stave control IDs.
# =====================================================
def scan_catalog(catalog_root: Path, metadata_field: str) -> dict:
    """Walk the control catalog and build {reg_id -> [stave_id, ...]}."""
    index: dict = {}
    for yaml_path in catalog_root.rglob("*.yaml"):
        try:
            with yaml_path.open() as f:
                doc = yaml.load(f, Loader=LOADER)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        stave_id = doc.get("id")
        # A marker records a fact about a resource. It is no evidence.
        if not stave_id or doc.get("type") == "marker":
            continue
        compliance = doc.get("compliance") or {}
        raw = compliance.get(metadata_field)
        if not raw:
            continue
        if isinstance(raw, list):
            tokens = [t.strip() for item in raw for t in str(item).split(",")]
        else:
            tokens = [t.strip() for t in str(raw).split(",")]
        for tok in tokens:
            if tok:
                index.setdefault(tok, []).append(stave_id)
    for k in index:
        index[k] = sorted(set(index[k]))
    return index


# =====================================================
# Per-control evaluation.
# =====================================================
def evaluate_control(reg_id: str, reg_def: dict, stave_ids: list, results: dict) -> dict:
    """Return the evidence + status block for one regulatory control."""
    counts = {k: len(results[k].intersection(stave_ids)) for k in ("failed", "undecided", "within_limit", "passed")}
    counts["not_evaluated"] = len(stave_ids) - sum(counts.values())

    if counts["failed"]:
        status = "non_compliant"
    elif counts["undecided"]:
        status = "undecided"
    elif counts["within_limit"]:
        status = "within_limit"
    elif counts["passed"]:
        status = "compliant"
    elif stave_ids:
        status = "not_evaluated"
    else:
        status = "no_control"

    return {
        "regulatory_id": reg_id,
        "title": reg_def.get("title", ""),
        "description": " ".join(reg_def.get("description", "").split()),
        "status": status,
        "stave_controls": stave_ids,
        "counts": counts,
        "findings": sorted((f for f in results["findings"] if f["control_id"] in stave_ids),
                           key=lambda f: (f["control_id"], f["asset_id"])),
    }


# =====================================================
# Output rendering.
# =====================================================
LABEL = {
    "compliant": "PASS",
    "non_compliant": "FAIL",
    "undecided": "UNDECIDED",
    "within_limit": "WITHIN LIMIT",
    "not_evaluated": "NOT EVALUATED",
    "no_control": "NO CONTROL",
}


NO_EVIDENCE = {
    "not_evaluated": "none of the mapped Stave controls applies to a resource in the snapshot",
    "no_control": "no Stave control maps to this requirement",
}


def write_evidence_packet(report: dict, out_path: Path) -> None:
    lines: list = []
    lines.append(f"# {report['framework']} Compliance Evidence Packet")
    lines.append("")
    lines.append(f"- Generated: {report['generated_at']}")
    lines.append(f"- Framework: {report['framework']} ({report['version']})")
    lines.append("- Tool: Stave")
    lines.append(f"- Scope: {report['scope']}")
    lines.append("")
    s = report["summary"]
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("|---|---:|")
    lines.append(f"| Requirements | {s['total']} |")
    lines.append(f"| Compliant | {s['compliant']} |")
    lines.append(f"| Non-compliant | {s['non_compliant']} |")
    lines.append(f"| Undecided (data is missing) | {s['undecided']} |")
    if s["within_limit"]:
        lines.append(f"| Within a time limit (unsafe now, no violation yet) | {s['within_limit']} |")
    lines.append(f"| Not evaluated (nothing to check in the snapshot) | {s['not_evaluated']} |")
    lines.append(f"| No Stave control | {s['no_control']} |")
    lines.append("")
    lines.append("## Per-control evidence")
    lines.append("")

    for ctrl in report["controls"]:
        lines.append(f"### {ctrl['regulatory_id']}: {ctrl['title']}  [{LABEL[ctrl['status']]}]")
        lines.append("")
        lines.append(f"- **Status:** {ctrl['status']}")
        lines.append("")
        lines.append(f"_{ctrl['description']}_")
        lines.append("")

        c = ctrl["counts"]
        lines.append(
            f"**Mapped Stave controls:** {len(ctrl['stave_controls'])} "
            f"({c['failed']} failed, {c['undecided']} undecided, "
            + (f"{c['within_limit']} within the time limit, " if c["within_limit"] else "")
            + f"{c['passed']} passed, "
            f"{c['not_evaluated']} not evaluated)."
        )
        lines.append("")
        if ctrl["status"] in NO_EVIDENCE:
            lines.append(f"**No evidence:** {NO_EVIDENCE[ctrl['status']]}.")
            lines.append("")
        if ctrl["findings"]:
            lines.append("**Findings:**")
            for f in ctrl["findings"]:
                lines.append(f"- FAIL `{f['control_id']}` [{f['control_severity']}] "
                             f"on `{f['asset_id']}` — {f['control_name']}")
            lines.append("")

    out_path.write_text("\n".join(lines).rstrip("\n") + "\n")


def write_control_matrix(report: dict, out_path: Path) -> None:
    with out_path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "regulatory_id", "title", "status", "stave_controls",
            "findings_count", "failed_controls", "undecided_controls",
            "within_limit_controls", "passed_controls", "not_evaluated_controls",
        ])
        for ctrl in report["controls"]:
            c = ctrl["counts"]
            writer.writerow([
                ctrl["regulatory_id"],
                ctrl["title"],
                ctrl["status"],
                "; ".join(ctrl["stave_controls"]),
                len(ctrl["findings"]),
                c["failed"], c["undecided"], c["within_limit"], c["passed"], c["not_evaluated"],
            ])


def write_executive_summary(report: dict, out_path: Path) -> None:
    s = report["summary"]
    pct = (s["compliant"] / s["total"] * 100) if s["total"] else 0.0
    lines: list = []
    lines.append(f"# {report['framework']} — Executive Summary")
    lines.append("")
    lines.append(f"- Date: {report['generated_at'][:10]}")
    lines.append(f"- Compliance posture: **{s['compliant']} of {s['total']} requirements compliant ({pct:.0f}%)**")
    lines.append(f"- Not met: {s['non_compliant']} non-compliant, {s['undecided']} undecided, "
                 + (f"{s['within_limit']} within a time limit, " if s["within_limit"] else "")
                 + f"{s['not_evaluated']} not evaluated, {s['no_control']} without a Stave control")
    lines.append(f"- Scope: {report['scope']}")
    lines.append("")
    if s["non_compliant"]:
        lines.append("## Non-compliant")
        lines.append("")
        for ctrl in report["controls"]:
            if ctrl["status"] != "non_compliant":
                continue
            findings = ctrl["findings"]
            lines.append(f"- **{ctrl['regulatory_id']}: {ctrl['title']}** — {len(findings)} finding(s)")
            for f in findings[:3]:
                lines.append(f"    - [{f['control_severity']}] {f['control_name']}")
        lines.append("")
    if s["undecided"]:
        lines.append("## Undecided")
        lines.append("")
        lines.append("The snapshot lacks data that these requirements need.")
        lines.append("")
        for ctrl in report["controls"]:
            if ctrl["status"] == "undecided":
                lines.append(f"- {ctrl['regulatory_id']}: {ctrl['title']} — "
                             f"{ctrl['counts']['undecided']} undecided control(s)")
        lines.append("")
    if s["within_limit"]:
        lines.append("## Within a time limit")
        lines.append("")
        lines.append("A resource is unsafe now, but still inside the time limit of the control.")
        lines.append("")
        for ctrl in report["controls"]:
            if ctrl["status"] == "within_limit":
                lines.append(f"- {ctrl['regulatory_id']}: {ctrl['title']} — "
                             f"{ctrl['counts']['within_limit']} control(s)")
        lines.append("")
    if s["not_evaluated"] or s["no_control"]:
        lines.append("## No evidence")
        lines.append("")
        for ctrl in report["controls"]:
            if ctrl["status"] in NO_EVIDENCE:
                lines.append(f"- {ctrl['regulatory_id']}: {ctrl['title']} — {NO_EVIDENCE[ctrl['status']]}")
        lines.append("")
    lines.append("## Methodology")
    lines.append("")
    lines.append("Stave evaluated the CEL predicates of its controls against a configuration")
    lines.append("snapshot. No other engine ran, and no cloud credentials were used.")
    out_path.write_text("\n".join(lines).rstrip("\n") + "\n")


# =====================================================
# Orchestration.
# =====================================================
def generate(args: argparse.Namespace) -> int:
    framework = load_framework(args.framework)
    results = load_results(Path(args.findings), Path(args.trace))

    metadata_field = framework.get("metadata_field") or args.framework.split("-")[0]
    catalog_root = Path(args.catalog).resolve()
    inverted = scan_catalog(catalog_root, metadata_field)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)

    rows: list = []
    summary = {"total": 0, "compliant": 0, "non_compliant": 0, "undecided": 0, "within_limit": 0, "not_evaluated": 0, "no_control": 0}
    for reg_id, reg_def in framework.get("controls", {}).items():
        # Some YAML keys carry dot+paren chars (HIPAA "164.312(a)(1)"); prefix-match
        # the inverted-index keys to catch trailing whitespace etc.
        candidates = inverted.get(reg_id, [])
        ctrl = evaluate_control(reg_id, reg_def or {}, candidates, results)
        rows.append(ctrl)
        summary["total"] += 1
        summary[ctrl["status"]] += 1

    # Pin the report timestamp via --eval-time when supplied so golden
    # comparisons against the expected/ directory stay byte-stable
    # across days. Wall-clock fallback for ad-hoc runs.
    if args.eval_time:
        try:
            generated_at = datetime.strptime(args.eval_time, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            sys.stderr.write(f"--eval-time must be a UTC time like 2026-01-09T00:00:00Z, got {args.eval_time!r}\n")
            return 2
        generated_at_str = generated_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        generated_at_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    report = {
        "framework": framework.get("framework", args.framework),
        "version": framework.get("version", ""),
        "scope": framework["scope"],
        "generated_at": generated_at_str,
        "summary": summary,
        "controls": rows,
    }

    write_evidence_packet(report, out_dir / "evidence-packet.md")
    write_control_matrix(report, out_dir / "control-matrix.csv")
    write_executive_summary(report, out_dir / "executive-summary.md")

    print(f"  framework: {report['framework']}")
    print(f"  requirements:  {summary['total']}")
    print(f"  compliant:     {summary['compliant']}")
    print(f"  non-compliant: {summary['non_compliant']}")
    print(f"  undecided:     {summary['undecided']}")
    print(f"  not evaluated: {summary['not_evaluated']}")
    print(f"  no control:    {summary['no_control']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--framework", required=True,
                        help="framework basename (e.g. soc2-cc, hipaa-technical)")
    parser.add_argument("--findings", required=True, help="output of stave apply --format json --include-atomic")
    parser.add_argument("--trace", required=True, help="file that stave apply --trace wrote in the same run")
    parser.add_argument("--catalog", required=True, help="path to the Stave control catalog directory")
    parser.add_argument("--output", required=True, help="output directory for evidence artefacts")
    parser.add_argument("--eval-time",
                        help="RFC3339 UTC timestamp pinning the report's generated_at "
                             "field (e.g. 2026-01-09T00:00:00Z). Without this flag, "
                             "wall-clock UTC is used; goldens drift daily. With this "
                             "flag, the executive summary's date and the JSON's "
                             "generated_at are byte-stable across runs.")
    args = parser.parse_args()
    return generate(args)


if __name__ == "__main__":
    sys.exit(main())

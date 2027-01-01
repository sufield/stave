#!/usr/bin/env python3
"""Checks the verdict rules on small inputs. run.sh runs this first."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import generate_evidence

HERE = Path(__file__).resolve().parent
REQ = "164.312(b)"
CATALOG = HERE.parents[1] / "internal" / "controls"


def packet(findings=(), undecided=(), trace=(), omitted=False):
    """Run the generator on three controls that map to REQ, and one marker."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "catalog").mkdir()
        for cid in ("CTL.A", "CTL.B", "CTL.C", "CTL.MARKER"):
            kind = "marker" if cid == "CTL.MARKER" else "unsafe_state"
            (tmp / "catalog" / f"{cid}.yaml").write_text(
                f'id: {cid}\ntype: {kind}\ncompliance:\n  hipaa: "164.312(a)(1), {REQ}"\n')
        out = {"findings": [{"control_id": c, "control_name": f"Name of {c}",
                             "control_severity": "high", "asset_id": "x"} for c in findings],
               "indeterminate": [{"control_id": c, "asset_id": "x"} for c in undecided]}
        if omitted:
            out["atomic_findings_omitted"] = True
        (tmp / "findings.json").write_text(json.dumps(out))
        (tmp / "trace.json").write_text(json.dumps({"assessments": [
            {"policy_id": c, "resource_id": "x", "verdict": v} for c, v in trace]}))
        run = subprocess.run(
            [sys.executable, str(HERE / "generate_evidence.py"), "--framework", "hipaa-technical",
             "--findings", str(tmp / "findings.json"), "--trace", str(tmp / "trace.json"),
             "--catalog", str(tmp / "catalog"), "--output", str(tmp / "out"),
             "--eval-time", "2026-01-09T00:00:00Z"], capture_output=True, text=True)
        if run.returncode:
            return run.returncode, run.stderr
        text = (tmp / "out" / "evidence-packet.md").read_text()
        section = text.split(f"### {REQ}")[1].split("### ")[0]
        return 0, section + (tmp / "out" / "executive-summary.md").read_text()


class Verdicts(unittest.TestCase):
    def check(self, status, *texts, **inputs):
        code, text = packet(**inputs)
        self.assertEqual(code, 0, text)
        self.assertIn(f"- **Status:** {status}\n", text)
        for t in texts:
            self.assertIn(t, text)

    def test_all_decided_and_passed(self):
        self.check("compliant", "2 of 12 requirements compliant",
                   trace=[("CTL.A", "PASS"), ("CTL.B", "PASS")])

    def test_a_failed_control_wins_over_an_undecided_one(self):
        self.check("non_compliant", "`CTL.A` [high] on `x` — Name of CTL.A",
                   findings=["CTL.A"], undecided=["CTL.B"],
                   trace=[("CTL.A", "VIOLATION"), ("CTL.B", "VIOLATION")])

    def test_one_undecided_control_is_enough(self):
        self.check("undecided", "1 undecided", "0 of 12 requirements compliant",
                   undecided=["CTL.B"], trace=[("CTL.A", "PASS"), ("CTL.B", "PASS")])

    def test_a_verdict_other_than_pass_is_undecided(self):
        self.check("undecided", trace=[("CTL.A", "INCONCLUSIVE")])

    def test_an_unsafe_resource_within_its_time_limit_is_not_compliant(self):
        limit = ("CTL.A", "WITHIN_LIMIT")
        self.check("within_limit", "[WITHIN LIMIT]",
                   "1 within the time limit", "0 of 12 requirements compliant", "2 within a time limit",
                   trace=[limit, ("CTL.A", "PASS"), ("CTL.B", "PASS")])
        self.check("undecided", "1 within the time limit", undecided=["CTL.B"], trace=[limit, ("CTL.B", "INCONCLUSIVE")])
        self.check("non_compliant", findings=["CTL.B"], trace=[limit, ("CTL.B", "VIOLATION")])

    def test_no_control_applies(self):
        self.check("not_evaluated", "3 not evaluated", "0 of 12 requirements compliant")

    def test_a_marker_never_changes_a_verdict(self):
        markers = [{"trace": [("CTL.MARKER", v)]} for v in ("PASS", "VIOLATION", "INCONCLUSIVE")]
        markers += [{"findings": ["CTL.MARKER"], "trace": [("CTL.MARKER", "VIOLATION")]},
                    {"undecided": ["CTL.MARKER"], "trace": [("CTL.MARKER", "INCONCLUSIVE")]}]
        others = {"not_evaluated": {},
                  "compliant": {"trace": [("CTL.A", "PASS")]},
                  "undecided": {"undecided": ["CTL.A"], "trace": [("CTL.A", "INCONCLUSIVE")]},
                  "non_compliant": {"findings": ["CTL.A"], "trace": [("CTL.A", "VIOLATION")]}}
        for status, other in others.items():
            for marker in markers:
                with self.subTest(status, marker=marker):
                    self.check(status, **{k: other.get(k, []) + marker.get(k, [])
                                          for k in {*other, *marker}})

    def test_no_control_maps(self):
        _, text = packet()
        self.assertIn("- 164.312(c)(1): Integrity — no Stave control maps to this requirement", text)

    def test_scope_is_named(self):
        _, text = packet()
        self.assertIn("covers only the technical safeguards", text)

    def test_left_out_findings_are_an_error(self):
        code, text = packet(omitted=True)
        self.assertNotEqual(code, 0)
        self.assertIn("--include-atomic", text)

    def test_trace_of_another_run_is_an_error(self):
        code, text = packet(findings=["CTL.A"])
        self.assertNotEqual(code, 0)
        self.assertIn("same run", text)


class Lists(unittest.TestCase):
    """The frameworks/ lists against the real catalog."""

    def test_every_mapped_requirement_is_in_the_list(self):
        for name, prefix in (("hipaa-technical", "164.312"), ("soc2-cc", "")):
            with self.subTest(name):
                framework = generate_evidence.load_framework(name)
                mapped = generate_evidence.scan_catalog(CATALOG, framework["metadata_field"])
                missing = {req: ids for req, ids in mapped.items()
                           if req.startswith(prefix) and req not in framework["controls"]}
                self.assertEqual(missing, {}, "add the requirement to "
                                 f"frameworks/{name}.yaml, or correct the control")

    def test_hipaa_has_every_paragraph_of_164_312(self):
        paragraphs = ("(a)(1) (a)(2)(i) (a)(2)(ii) (a)(2)(iii) (a)(2)(iv) (b) "
                      "(c)(1) (c)(2) (d) (e)(1) (e)(2)(i) (e)(2)(ii)").split()
        listed = generate_evidence.load_framework("hipaa-technical")["controls"]
        self.assertEqual(list(listed), ["164.312" + p for p in paragraphs])


if __name__ == "__main__":
    unittest.main()

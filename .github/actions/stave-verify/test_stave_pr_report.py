"""Tests for the PR comment formatter."""
import stave_pr_report as r


def test_zero_findings_is_pass():
    body, n, undecided = r.render({"findings": [], "run": {"tool_version": "x", "snapshots": 2}})
    assert (n, undecided) == (0, 0)
    assert "no findings" in body and "✅" in body
    assert r._MARK in body  # marker for comment de-dup


def test_findings_table_and_severity_order():
    doc = {"run": {"tool_version": "x", "snapshots": 1}, "findings": [
        {"control_id": "CTL.A", "control_severity": "low", "asset_id": "arn:aws:s3:::b", "control_name": "Low one"},
        {"control_id": "CTL.B", "control_severity": "critical", "asset_id": "arn:aws:iam::1:role/r", "control_name": "Crit one"},
    ]}
    body, n, undecided = r.render(doc)
    assert (n, undecided) == (2, 0)
    # critical sorts before low
    assert body.index("CTL.B") < body.index("CTL.A")
    # ARNs are shortened to the last segment
    assert "`role/r`" in body and "`b`" in body
    assert "deterministic violations, not suggestions" in body


def test_undecided_is_not_a_pass():
    gap = {"control_id": "CTL.A", "asset_id": "b"}
    body, n, undecided = r.render({"findings": [], "indeterminate": [gap, dict(gap, asset_id="c")]})
    assert (n, undecided) == (0, 1)  # one control on two assets
    assert "undecided" in body and "✅" not in body


def test_unevaluated_asset_is_not_a_pass():
    body, _, _ = r.render({"findings": [], "unevaluated_assets": [{"asset_id": "b"}]})
    assert "1 asset was not evaluated" in body and "✅" not in body


def test_short_arn():
    assert r._short_arn("arn:aws:iam::123:role/admin") == "role/admin"
    assert r._short_arn("plain-id") == "plain-id"


def test_scope_and_time_limits_are_said():
    body, n, _ = r.render({"findings": [], "scope": {"controls_not_run": 3}, "risk_signals": [{}]})
    assert n == 0 and "3 controls didn't run" in body and "1 check found an unsafe resource" in body
    assert "passed" not in body, body


EVIL = ("x` | @octocat [link](https://evil.example) ![i](http://evil.example/i.png) <img src=x> "
        "<!-- stave-verify --> **b** #12 www.evil.example me@evil.example\n\n# heading\n| a | b |\u202e\\")


def _evil_doc(n=1, chains=1):
    f = {"control_id": EVIL, "control_severity": "high", "asset_id": EVIL, "control_name": EVIL}
    c = {"chain": EVIL, "severity": "high", "asset_id": EVIL, "description": EVIL}
    return {"findings": [f] * n, "chain_findings": [c] * chains, "run": {"tool_version": EVIL, "snapshots": EVIL},
            "extensions": {"resolved_paths": {"controls": EVIL}}}


def test_nothing_from_the_report_becomes_markup():
    import html
    import re
    body, _, _ = r.render(_evil_doc())
    assert "\n# heading" not in body and "\u202e" not in body, body
    rows = [line for line in body.splitlines() if line.startswith("| 🟠")]
    assert len(rows) == 2 and all(row.count("|") == 5 for row in rows), rows
    prose = re.sub(r"`[^`\n]*`", "", body)  # code spans show their text as it is
    assert prose.count("<!--") == 1, prose  # the action's own mark
    for bad in ("](", "<img", "**b", "`"):
        assert bad not in prose, (bad, prose)
    for bad in ("@octocat", "#12", "://", "www.", "@evil"):  # GitHub looks for these in the decoded text
        assert bad not in html.unescape(prose), (bad, prose)


def test_comment_always_fits():
    many = {"control_id": "CTL.A.001", "control_severity": "low", "asset_id": "arn:aws:s3:::" + "b" * 63, "control_name": "A name"}
    worst = {"control_id": "CTL.WORST.001", "control_severity": "critical", "asset_id": "w", "control_name": "W"}
    for doc in ({"findings": [many] * 5000 + [worst]}, _evil_doc(3000, 3000), _evil_doc(0, 3000), _evil_doc(3000, 0)):
        body, n, _ = r.render(doc)
        assert len(body) <= 65536, len(body)
        assert n == len(doc["findings"])  # the outputs count them all
        assert body.endswith(r._MARK)
    body, _, _ = r.render({"findings": [many] * 5000 + [worst]})
    shown = body.count("| `CTL.")
    assert "CTL.WORST.001" in body and 300 < shown < 5001
    assert f"**{5001 - shown} of 5001 findings aren't shown**" in body, body[-900:]


def test_small_comment_shows_all():
    assert "shown" not in r.render(_evil_doc())[0]


if __name__ == "__main__":
    import sys
    fails = 0
    for n, fn in sorted(globals().items()):
        if n.startswith("test_") and callable(fn):
            try:
                fn(); print(f"PASS {n}")
            except AssertionError as e:
                fails += 1; print(f"FAIL {n}: {e}")
    sys.exit(1 if fails else 0)

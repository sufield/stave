"""Tests for the framework-agnostic Stave verify core."""
import os
import shutil
import sys
import tempfile

import stave_verify_core as c

HERE = os.path.dirname(os.path.abspath(__file__))
STAVE_BIN = os.path.abspath(os.path.join(HERE, "..", "..", "..", "stave"))
# One IAM user who may rewrite a policy that it has, and so become an admin.
SNAP = os.path.join(HERE, "testdata", "snapshot")
NOW = "2026-06-03T12:00:00Z"
# The user isn't an admin yet, so this control finds nothing.
SAFE_CONTROL = os.path.join(HERE, "..", "..", "controls", "iam", "policy", "CTL.IAM.POLICY.ADMIN.001.yaml")


def _verify(**kw):
    return c.verify(SNAP, stave_bin=STAVE_BIN, now=NOW, **kw)


def test_full_catalog_finds_violations():
    # The finding belongs to a chain: without --include-atomic stave leaves it out.
    r = _verify()
    assert r["status"] == "fail", r
    assert [f["control_id"] for f in r["findings"]] == ["CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001"], r
    assert r["error"] is None


def test_finding_shape_is_agent_friendly():
    f = _verify()["findings"][0]
    for k in ("control_id", "resource", "severity", "description", "evidence", "engine", "remediation_hint"):
        assert k in f, k
    assert f["control_id"].startswith("CTL.")
    assert f["engine"] in ("cel", "souffle")
    assert f["remediation_hint"]  # populated from the control's remediation


def test_undecided_is_not_a_pass():
    # 'quick' leaves out the IAM escalation controls, and the snapshot lacks what it does read.
    r = _verify(pack="quick")
    assert r["status"] == "error" and "could not decide" in r["error"], r


def test_pass():
    with tempfile.TemporaryDirectory() as controls:
        shutil.copy(SAFE_CONTROL, controls)
        r = _verify(controls=controls)
        text = c.verify_text(SNAP, stave_bin=STAVE_BIN, now=NOW, controls=controls)
    assert r["status"] == "pass" and r["finding_count"] == 0, r
    assert text.startswith("PASS"), text


def test_verify_text_surfaces():
    assert c.verify_text(SNAP, stave_bin=STAVE_BIN, now=NOW).startswith("FAIL")


def test_error_path_is_explicit():
    r = c.verify("/nonexistent/snapshot/dir", stave_bin=STAVE_BIN)
    assert r["status"] == "error" and r["error"]


def test_framework_shims_import_without_frameworks():
    import crewai_tool
    import langchain_tool
    # modules import even without langchain/crewai; tools raise a clear error if used
    for fn in (langchain_tool.StaveVerifyTool, crewai_tool.stave_verify_tool):
        try:
            fn(); assert False, "expected ImportError"
        except ImportError:
            pass


if __name__ == "__main__":
    if not os.path.exists(STAVE_BIN):
        sys.exit(f"no stave binary at {STAVE_BIN}: run `make build` first")
    fails = 0
    for n, fn in sorted(globals().items()):
        if n.startswith("test_") and callable(fn):
            try:
                fn(); print(f"PASS {n}")
            except AssertionError as e:
                fails += 1; print(f"FAIL {n}: {e}")
    sys.exit(1 if fails else 0)

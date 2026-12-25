#!/usr/bin/env python3
"""test_codeql_gate.py — the Security workflow's gate (.github/scripts/codeql_gate.py)
and its list of reviewed findings (.github/codeql-reviewed.json).

    python3 shared/test_codeql_gate.py

What matters: a review covers the findings that were looked at and no more. One
more of the same line, a check the review relied on being gone, or a finding
switched off in the code all fail the gate (audit run 4, F83).
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    ok = got == want
    PASS, FAIL = PASS + ok, FAIL + (not ok)
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + ("" if ok else f" — got {got!r}, want {want!r}"))


spec = importlib.util.spec_from_file_location("codeql_gate", REPO / ".github/scripts/codeql_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

tmp = Path(tempfile.mkdtemp(prefix="agenti-gate-"))
RISKY, GUARD = "send(where)", "where = known(where)"


def run(source, entry, *lines, suppressed=False):
    """The gate's exit code and output for findings at `lines` of a one-file project."""
    (tmp / "a.py").write_text("\n".join(source) + "\n", encoding="utf-8")
    results = [{"ruleId": "py/x", "message": {"text": "m"}, **({"suppressions": [{"kind": "inSource"}]} if suppressed else {}),
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": n}}}]}
               for n in lines]
    (tmp / "python.sarif").write_text(json.dumps({"runs": [{"results": results}]}), encoding="utf-8")
    entries = [] if entry is None else [{"rule": "py/x", "path": "a.py", "line": RISKY, "reason": "r", **entry}]
    (tmp / "reviewed.json").write_text(json.dumps({"reviewed": entries}), encoding="utf-8")
    out, cwd = io.StringIO(), os.getcwd()
    os.chdir(tmp)
    try:
        with contextlib.redirect_stdout(out):
            rc = gate.main(str(tmp), "reviewed.json")
    finally:
        os.chdir(cwd)
    return rc, out.getvalue()


print("\n=== the gate ===")
check("a finding nobody reviewed fails", run([RISKY], None, 1)[0], 1)
check("a reviewed one passes", run([RISKY], {}, 1)[0], 0)
check("...wherever the line moved to", run(["", "", "  " + RISKY], {}, 3)[0], 0)
check("the same line once more fails", run([RISKY, RISKY], {}, 1, 2)[0], 1)
check("...unless two were reviewed", run([RISKY, RISKY], {"count": 2}, 1, 2)[0], 0)
rc, text = run([RISKY], {"count": 2}, 1)
check("fewer than reviewed passes, and says to lower the count", (rc, "lower its count" in text), (0, True))
check("the check a review relies on is there: passes", run([GUARD, RISKY], {"relies_on": GUARD}, 2)[0], 0)
rc, text = run(["pass", RISKY], {"relies_on": GUARD}, 2)
check("...and gone: fails, naming it", (rc, GUARD in text), (1, True))
check("a finding switched off in the code fails, reviewed or not",
      (run([RISKY], None, 1, suppressed=True)[0], run([RISKY], {}, 1, suppressed=True)[0]), (1, 1))
check("a count that is not a whole number is refused",
      [run([RISKY], {"count": c}, 1)[0] for c in (0, "2", True)], [2, 2, 2])

print("\n=== the reviewed list ===")
listed = json.loads((REPO / ".github/codeql-reviewed.json").read_text(encoding="utf-8"))["reviewed"]
texts = {}
for e in listed:
    texts.setdefault(e["path"], [ln.strip() for ln in (REPO / e["path"]).read_text(encoding="utf-8").splitlines()])
check("every reviewed line is still in its file, as often as its count",
      [(e["path"], e["line"][:60]) for e in listed if texts[e["path"]].count(e["line"]) < e.get("count", 1)], [])
check("every line a review relies on is still there",
      [e["path"] for e in listed if "relies_on" in e and e["relies_on"] not in texts[e["path"]]], [])
check("no finding is listed twice",
      len({(e["rule"], e["path"], e["line"]) for e in listed}), len(listed))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

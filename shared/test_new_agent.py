#!/usr/bin/env python3
"""test_new_agent.py — the `agenti new` scaffold hands out a working, current agent file.

The template used to carry its own ~250-line copy of the run loop, which drifted
from session_runner.py (whole SDK messages printed to the journal, no
`allow_abbrev=False`, a stale resume text). It now calls session_runner.run_session
like research and trafficmon, so there is one loop to keep right.

    python3 shared/test_new_agent.py
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import new_agent  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    ok = got == want
    PASS += ok
    FAIL += not ok
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + ("" if ok else f"\n         got  {got!r}\n         want {want!r}"))


for scope in ("cidr", "domain"):
    print(f"the {scope} scaffold")
    src = new_agent._agent_py_template("demo", scope, "A demo agent.")
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "demo-agent.py"
        f.write_text(src)
        c = subprocess.run([sys.executable, "-m", "py_compile", str(f)], capture_output=True, text=True)
        check("it compiles", c.returncode, 0)
        env = {**os.environ, "AGENTI_ROOT": str(Path(d) / "none"), "PYTHONSAFEPATH": "1"}
        i = subprocess.run([sys.executable, "-c",
                            "import sys, importlib.util; sys.path.insert(0, sys.argv[1]);"
                            "s = importlib.util.spec_from_file_location('demo_agent', sys.argv[2]);"
                            "m = importlib.util.module_from_spec(s); s.loader.exec_module(m);"
                            "print(m.CONTRACT.name, callable(m.TOOL_ALLOWLIST_HOOK), m.MCP_SERVER)",
                            str(HERE), str(f)], capture_output=True, text=True, env=env)
        check("it imports and builds its contract", (i.returncode, i.stdout.strip()), (0, "demo True None"))
    check("the run loop is session_runner's, not a private copy",
          ("session_runner.run_session(" in src, "open_session" in src, "except* " in src), (True, False, False))
    check("its argument parser takes allow_abbrev=False", "ArgumentParser(allow_abbrev=False" in src, True)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

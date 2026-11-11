#!/usr/bin/env python3
"""test_scope_kinds.py — shared/scope_kinds.py, the one class-name -> kind table.

The table decides which fence, run-coverage and preflight branch an agent gets,
so it is pinned against the scope classes themselves: add a boundary class
without a row here and this fails.

    python3 shared/test_scope_kinds.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scope_cidr  # noqa: E402
import scope_domain  # noqa: E402
import scope_files  # noqa: E402
import scope_kinds as sk  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    ok = got == want
    PASS += ok
    FAIL += not ok
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + ("" if ok else f"\n         got  {got!r}\n         want {want!r}"))


classes = (scope_cidr.CIDRScope, scope_domain.DomainScope, scope_files.FilesScope)
check("every boundary class has its row, with the kind it declares",
      {c.__name__: c.kind for c in classes}, sk.LABELS)
check("the reverse map is the same table", {k: v for v, k in sk.LABELS.items()}, sk.CLASS_OF_KIND)
check("a label gives its kind", [sk.kind_of_label(x) for x in ("CIDRScope", " DomainScope ", "FilesScope")],
      ["cidr", "domain", "files"])
check("an empty, missing or unknown label gives no kind", [sk.kind_of_label(x) for x in ("", None, "Nope", 7)], ["", "", "", ""])
with tempfile.TemporaryDirectory() as d:
    good, bad, junk = Path(d) / "a.json", Path(d) / "b.json", Path(d) / "c.json"
    good.write_text(json.dumps({"scope_kind": "DomainScope"}))
    bad.write_text("{not json")
    junk.write_text("[1]")
    run = lambda *a: subprocess.run([sys.executable, str(HERE / "scope_kinds.py"), *a], capture_output=True, text=True).stdout.strip()
    check("the command prints the kind a capabilities.json names", run(str(good)), "domain")
    check("...and nothing for a file it cannot read, a non-object, a missing file or no argument",
          [run(str(bad)), run(str(junk)), run(str(Path(d) / "missing.json")), run()], ["", "", "", ""])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

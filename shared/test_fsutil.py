#!/usr/bin/env python3
"""test_fsutil.py — shared/fsutil.py: the group lookup and the root-owned atomic write.

    python3 shared/test_fsutil.py
"""
import os
import stat
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fsutil  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    ok = got == want
    PASS += ok
    FAIL += not ok
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + ("" if ok else f"\n         got  {got!r}\n         want {want!r}"))


class MyError(Exception):
    pass


print("the group lookup")
check("no group is no id", (fsutil.gid_of(None), fsutil.gid_of("")), (None, None))
check("a known group gives its id", fsutil.gid_of("root"), 0)
try:
    fsutil.gid_of("no-such-group-here", MyError)
    msg = "no error"
except MyError as e:
    msg = str(e)
check("an unknown group raises the caller's error, naming the group", "no-such-group-here" in msg and "provisioned" in msg, True)

print("the root-owned atomic write")
with tempfile.TemporaryDirectory() as d:
    f = Path(d) / "record.json"
    fsutil.write_root_owned(f, "one\n", None)
    check("the text is written", f.read_text(), "one\n")
    check("mode 0640", stat.S_IMODE(f.stat().st_mode), 0o640)
    fsutil.write_root_owned(f, "two\n", None)
    check("a second write replaces it, leaving no temporary file", (f.read_text(), sorted(p.name for p in Path(d).iterdir())),
          ("two\n", ["record.json"]))
    f.chmod(0o666)
    fsutil.write_root_owned(f, "three\n", None)
    check("the new file's mode is 0640 whatever the old one's was", stat.S_IMODE(f.stat().st_mode), 0o640)
    try:
        fsutil.write_root_owned(Path(d) / "missing-dir" / "x", "x", None, MyError)
        msg = "no error"
    except MyError as e:
        msg = str(e)
    check("a failure raises the caller's error and says which file", "missing-dir" in msg and msg.startswith("cannot write"), True)
    check("...and leaves nothing behind", sorted(p.name for p in Path(d).iterdir()), ["record.json"])
    if os.geteuid() != 0:
        os.chmod(d, 0o500)
        try:
            fsutil.write_root_owned(f, "four\n", None, MyError)
            msg = "no error"
        except MyError as e:
            msg = str(e)
        finally:
            os.chmod(d, 0o700)
        check("a read-only folder is the same clean error, the old file untouched", ("cannot write" in msg, f.read_text()), (True, "three\n"))

print("the .jsonl reader")
text = '{"a": 1}\n{torn\n1\n\n["x"]\n{"b": 2}\n'
check("object lines only, in order; torn, bare-number, list and blank lines skipped", fsutil.parse_jsonl(text), [{"a": 1}, {"b": 2}])
check("tail keeps the last N lines of the file, bad ones counted", fsutil.parse_jsonl(text, tail=2), [{"b": 2}])
check("empty text is no rows", (fsutil.parse_jsonl(""), fsutil.parse_jsonl("\n\n")), ([], []))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

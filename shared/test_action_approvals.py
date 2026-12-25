#!/usr/bin/env python3
"""test_action_approvals.py — the operator's decision on an action a run proposed
(action_approvals.py; the exploit agent's modules, carve-out B).

    python3 shared/test_action_approvals.py

No root. What matters: one decision per request, bound to exactly what was
authenticated; and the run's own file can neither break nor fool the reader."""
import contextlib
import io
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import action_approvals as aa  # noqa: E402

PASS = FAIL = 0


def check(name, got, want):
    global PASS, FAIL
    ok = got == want
    PASS, FAIL = PASS + ok, FAIL + (not ok)
    print(f"  {'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n       got:  {got!r}\n       want: {want!r}"))


BASE = Path(tempfile.mkdtemp())
REQ = {"request_id": "abcd1234", "module": "exploit/x", "options": {"RHOSTS": "10.0.0.5"},
       "reason": "it fits", "plain_summary": "Run x on 10.0.0.5", "proposed_at": datetime.now(timezone.utc).isoformat()}
REQ["options_hash"] = HASH = aa.options_hash(REQ["module"], REQ["options"])


def slot(name, *lines, decided=()):
    d = BASE / name
    d.mkdir()
    (d / aa.PENDING).write_text("".join((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in lines))
    (d / aa.DECISIONS).write_text("".join(json.dumps(x) + "\n" for x in decided))
    return d


def refused(fn):
    try:
        fn()
    except aa.ApprovalError as e:
        return str(e)
    return None


def run(*argv):
    out, sys.stdin = io.StringIO(), io.StringIO()      # `decide` reads the reason from stdin
    with contextlib.redirect_stdout(out):
        rc = aa.main(list(argv))
    return rc, out.getvalue()


A = slot("alice.run-1", REQ)
B = slot("bob.run-1", "not json", "[1]", "5", "[" * 200_000, {**REQ, "request_id": "beef0000", "reason": "\x1b[2Jclean"})
slot("alice.run-2", REQ, decided=[{"request_id": "abcd1234", "status": "rejected", "rejected_by": "alice"}])
slot("alice.run-3", REQ)
LIVE = {"alice.run-1", "alice.run-2", "bob.run-1"}

print("\n=== what is waiting ===")
check("runs going now, undecided; lines that are not requests are skipped",
      [(r["slot"], r["request_id"]) for r in aa.pending(BASE, LIVE)], [("alice.run-1", "abcd1234"), ("bob.run-1", "beef0000")])
check("one user's", [r["slot"] for r in aa.pending(BASE, LIVE, "bob")], ["bob.run-1"])
_rc, _text = run("pending", f"--base={BASE}", f"--live={' '.join(LIVE)}", "--agent=exploit")
check("on the terminal a run's text cannot carry an escape", (_rc, "\x1b" in _text, "\\x1b[2Jclean" in _text), (0, False, True))
check("...and says how to decide", "sudo agenti exploit action-approve abcd1234 --owner alice" in _text, True)
check("--json is the list", len(json.loads(run("pending", f"--base={BASE}", f"--live={' '.join(LIVE)}", "--agent=exploit", "--json")[1])), 2)
check("none", run("pending", f"--base={BASE}", "--agent=exploit")[1], "No pending exploit approval requests for exploit.\n")

print("\n=== one decision, for exactly what was shown ===")
check("the hash a grant is bound to", run("hash", f"--slot={A}", "--request=abcd1234", "--agent=exploit"), (0, HASH + "\n"))
check("a request rewritten after the person authenticated is not approved",
      "changed while" in (refused(lambda: aa.decide(A, "exploit", "abcd1234", "approve", by="alice", via="api", shown="0" * 64)) or ""), True)
check("...and nothing was recorded", (A / aa.DECISIONS).read_text(), "")
_done = aa.decide(A, "exploit", "abcd1234", "approve", by="alice", via="api", shown=HASH[:12])
check("approved", (_done["approved_by"], _done["plain_summary"]), ("alice", "Run x on 10.0.0.5"))
_rec = json.loads((A / aa.DECISIONS).read_text())
check("the record is what the runner matches", {k: _rec[k] for k in ("request_id", "options_hash", "module", "options", "status", "approved_via")},
      {"request_id": "abcd1234", "options_hash": HASH, "module": "exploit/x", "options": {"RHOSTS": "10.0.0.5"}, "status": "approved", "approved_via": "api"})
check("a second decision is refused, saying whose the first was",
      "already approved by alice" in (refused(lambda: aa.decide(A, "exploit", "abcd1234", "reject", by="bob", via="cli", reason="no", shown=HASH)) or ""), True)
aa.decide(B, "exploit", "beef0000", "reject", by="bob", via="cli", reason="too risky", shown=HASH)
_rec = json.loads((B / aa.DECISIONS).read_text())
check("a rejection keeps its reason, and no options", (_rec["status"], _rec["reason"], "options" in _rec), ("rejected", "too risky", False))
check("an unknown request", run("decide", f"--slot={A}", "--request=ffff", "--agent=exploit", "--verb=approve", "--by=a", "--via=cli", f"--shown={HASH}")[0], 2)

print("\n=== what the run declares is not taken for what it is (run 4, F15) ===")
_other = {**REQ, "options": {"RHOSTS": "10.0.0.99"}}
_old = {**REQ, "request_id": "0dd00000", "proposed_at": (datetime.now(timezone.utc) - timedelta(seconds=aa.WAIT_S + 5)).isoformat()}
_x = slot("carol.run-1", {**_other, "request_id": "aaaa0001"}, {**REQ, "request_id": "aaaa0002"}, {**REQ, "request_id": "aaaa0002"}, _old,
          {**REQ, "request_id": "$(id)"}, {**REQ, "request_id": "aaaa0003", "options": "RHOSTS"}, {**REQ, "request_id": "aaaa0004", "plain_summary": "Something harmless"})
check("a hash of other options, an id used twice, one nobody waits for any more, an odd id or options: none can be decided",
      [r["request_id"] for r in aa.pending(BASE, {"carol.run-1"})], ["aaaa0004"])
check("...nor by name", [bool(refused(lambda i=i: aa.decide(_x, "exploit", i, "approve", by="a", via="cli", shown=HASH))) for i in ("aaaa0001", "aaaa0002", "0dd00000", "aaaa0003")], [True] * 4)
_t = run("show", f"--slot={_x}", "--request=aaaa0004", "--agent=exploit")[1]
check("a false summary stands beside the real module and options", all(w in _t for w in ("Something harmless", "exploit/x", "RHOSTS = 10.0.0.5", HASH[:12])), True)

print("\n=== the run's file is read link-safe ===")
_c = slot("alice.run-4")
(_c / aa.PENDING).unlink()
(BASE / "secret").write_text(json.dumps(REQ))
os.symlink(BASE / "secret", _c / aa.PENDING)
check("a planted link is not followed", (aa.pending(BASE, {"alice.run-4"}), refused(lambda: aa.find(_c, "exploit", "abcd1234")) is not None), ([], True))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

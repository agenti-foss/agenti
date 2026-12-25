#!/usr/bin/env python3
"""test_retention.py — the 30-day working-data sweep (shared/retention.py,
CLAUDE.md decision 7 of the generic-launcher arc).

    python3 shared/test_retention.py

No dependencies, no root. Builds a real fake agent directory (scans/,
pages/, evidence/, reports/, state/history.jsonl) in a temp dir, backdates
some files' mtimes for real with os.utime, and proves the sweep only
removes what it should by checking the actual filesystem afterward — not by
reading the sweep's own report of what it did.
"""
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import retention  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


def age(path: Path, days: float, now: float) -> None:
    t = now - days * 86400
    os.utime(path, (t, t))


tmp = Path(tempfile.mkdtemp(prefix="agenti-test-retention-"))
try:
    now = time.time()
    agent_dir = tmp / "enum"
    for d in ("scans", "evidence", "reports", "state"):
        (agent_dir / d).mkdir(parents=True)

    old_scan = agent_dir / "scans" / "old-scan.txt"; old_scan.write_text("old")
    age(old_scan, 40, now)
    new_scan = agent_dir / "scans" / "new-scan.txt"; new_scan.write_text("new")
    age(new_scan, 5, now)
    old_evidence = agent_dir / "evidence" / "old.pcap"; old_evidence.write_bytes(b"x" * 500)
    age(old_evidence, 31, now)
    boundary_scan = agent_dir / "scans" / "exactly-30.txt"; boundary_scan.write_text("boundary")
    age(boundary_scan, 30, now)

    old_report = agent_dir / "reports" / "old-report.md"; old_report.write_text("# Old Report")
    age(old_report, 90, now)

    section("sweep_working_data — real file removal by mtime, reports untouched")
    r = retention.sweep_working_data(agent_dir, now=now, retention_days=30)
    check("the genuinely old scan file is actually gone from disk",
          old_scan.exists(), False)
    check("the recent scan file survives", new_scan.exists(), True)
    check("an old evidence file is swept too",
          old_evidence.exists(), False)
    check("a file exactly AT the cutoff (mtime == cutoff) is KEPT, not removed "
          "(the comparison is `>= cutoff` survives, strictly older is removed)",
          boundary_scan.exists(), True)
    check("reports/ is never touched, no matter how old",
          old_report.exists(), True)
    check("the summary reports the right bytes freed",
          r["bytes_freed"], len(b"old") + 500)
    check("the summary lists the removed files by agent-relative path",
          sorted(r["removed_files"]),
          sorted(["scans/old-scan.txt", "evidence/old.pcap"]))

    section("sweep_working_data — dry_run changes nothing on disk")
    agent_dir2 = tmp / "research"
    (agent_dir2 / "pages").mkdir(parents=True)
    stale = agent_dir2 / "pages" / "stale.html"; stale.write_text("<html></html>")
    age(stale, 60, now)
    r2 = retention.sweep_working_data(agent_dir2, now=now, retention_days=30, dry_run=True)
    check("dry_run reports the file it WOULD remove", r2["removed_files"], ["pages/stale.html"])
    check("...but the file is still actually there", stale.exists(), True)
    check("a real (non-dry-run) sweep afterward actually removes it",
          retention.sweep_working_data(agent_dir2, now=now, retention_days=30)["removed_files"],
          ["pages/stale.html"])
    check("...and now it's really gone", stale.exists(), False)

    section("sweep_history — pruned by the exact `ended` timestamp, atomically")
    state_dir = agent_dir / "state"
    lines = [
        {"run_id": "old1", "ended": now - 40 * 86400, "status": "completed"},
        {"run_id": "recent1", "ended": now - 5 * 86400, "status": "completed"},
        {"run_id": "old2", "ended": now - 31 * 86400, "status": "failed"},
        {"run_id": "boundary", "ended": now - 30 * 86400, "status": "completed"},
    ]
    (state_dir / "history.jsonl").write_text("\n".join(json.dumps(e) for e in lines) + "\n")
    r3 = retention.sweep_history(state_dir, now=now, retention_days=30)
    check("two old entries pruned", r3["pruned"], 2)
    check("two entries kept (recent + boundary)", r3["kept"], 2)
    remaining_ids = [json.loads(l)["run_id"]
                    for l in (state_dir / "history.jsonl").read_text().splitlines() if l.strip()]
    check("the SPECIFIC entries kept are the right ones",
          sorted(remaining_ids), sorted(["recent1", "boundary"]))
    check("...and the pruned ones are really gone",
          set(remaining_ids).isdisjoint({"old1", "old2"}), True)

    section("sweep_history — dry_run, missing file, malformed lines, empty result")
    state_dir2 = tmp / "state2"; state_dir2.mkdir()
    check("no history.jsonl at all: a clean no-op, not an error",
          retention.sweep_history(state_dir2, now=now, retention_days=30),
          {"kept": 0, "pruned": 0, "dry_run": False})

    state_dir3 = tmp / "state3"; state_dir3.mkdir()
    (state_dir3 / "history.jsonl").write_text(
        json.dumps({"run_id": "x", "ended": now - 40 * 86400}) + "\n"
        "{not valid json at all\n"
        + json.dumps({"run_id": "y", "ended": now - 1 * 86400}) + "\n")
    r4 = retention.sweep_history(state_dir3, now=now, retention_days=30, dry_run=True)
    check("dry_run reports what would be pruned", r4["pruned"], 1)
    check("a malformed line is KEPT (never silently discarded by this sweep)",
          "not valid json" in (state_dir3 / "history.jsonl").read_text(), True)
    check("dry_run really changed nothing on disk",
          len((state_dir3 / "history.jsonl").read_text().splitlines()), 3)
    r5 = retention.sweep_history(state_dir3, now=now, retention_days=30)
    check("the real sweep prunes the old entry but keeps the malformed line and the recent one",
          r5["pruned"], 1)
    remaining = (state_dir3 / "history.jsonl").read_text().splitlines()
    check("malformed line survived the real sweep too", any("not valid json" in l for l in remaining), True)
    check("the recent entry survived", any('"y"' in l for l in remaining), True)
    check("the old entry did not", all('"x"' not in l for l in remaining), True)

    state_dir4 = tmp / "state4"; state_dir4.mkdir()
    (state_dir4 / "history.jsonl").write_text(
        json.dumps({"run_id": "allold", "ended": now - 99 * 86400}) + "\n")
    retention.sweep_history(state_dir4, now=now, retention_days=30)
    check("pruning EVERY line leaves an empty (not missing, not malformed) file",
          (state_dir4 / "history.jsonl").read_text(), "")

    section("sweep_agent — both sweeps together, real end to end")
    agent_dir3 = tmp / "trafficmon"
    (agent_dir3 / "evidence").mkdir(parents=True)
    (agent_dir3 / "state").mkdir(parents=True)
    old_ev = agent_dir3 / "evidence" / "old.pcap"; old_ev.write_bytes(b"y" * 10)
    age(old_ev, 45, now)
    (agent_dir3 / "state" / "history.jsonl").write_text(
        json.dumps({"run_id": "c1", "ended": now - 50 * 86400}) + "\n")
    result = retention.sweep_agent(agent_dir3, now=now, retention_days=30)
    check("working data swept", old_ev.exists(), False)
    check("history swept", result["history"]["run"]["pruned"], 1)

    section("F21: a folder swapped for a link mid-sweep cannot redirect a delete outside the slot")
    import os as _os
    import tempfile as _tf
    _base = Path(_tf.mkdtemp())
    _slot = _base / "slot"; (_slot / "scans" / "sub").mkdir(parents=True)
    _outside = _base / "outside"; _outside.mkdir()
    (_outside / "victim.conf").write_text("must survive")
    _decoy = _slot / "scans" / "sub" / "victim.conf"; _decoy.write_text("old")
    _os.utime(_decoy, (time.time() - 40 * 86400,) * 2)
    _real_stat = _os.stat
    _swapped = {"done": False}


    def _swap_after_check(*a, **k):
        r = _real_stat(*a, **k)
        if a and a[0] == "victim.conf" and not _swapped["done"]:
            _swapped["done"] = True
            _os.rename(_slot / "scans" / "sub", _slot / "scans" / "sub.moved")
            _os.symlink(_outside, _slot / "scans" / "sub")
        return r


    retention.os.stat = _swap_after_check
    try:
        retention.sweep_working_data(_slot)
    finally:
        retention.os.stat = _real_stat
    check("the swap happened during the sweep", _swapped["done"], True)
    check("the file outside the slot survives", (_outside / "victim.conf").exists(), True)
    check("only the run's own old file was deleted", (_slot / "scans" / "sub.moved" / "victim.conf").exists(), False)
    _link = _slot / "scans" / "link-out"; _os.symlink(_outside, _link)
    retention.sweep_working_data(_slot, now=time.time() + 400 * 86400)
    check("a link already in place is never walked", (_outside / "victim.conf").exists(), True)


    section("F37/F63: odd history rows never stop the sweep and none lives forever; links are never followed")
    _t = Path(tempfile.mkdtemp(prefix="ret-f37-"))
    (_t / "state").mkdir()
    _now = time.time()
    (_t / "state" / "history.jsonl").write_text("\n".join([
        json.dumps({"ended": _now - 90 * 86400}),       # old: pruned
        json.dumps(["a", "list"]),                       # not an object: kept
        json.dumps({"ended": "yesterday"}),              # not a number: removable like no "ended" (run 3, F63)
        json.dumps({"ended": _now}),                     # recent: kept
        json.dumps({"run_id": ["x"], "ended": 1e18}),    # made up (far future, list id): removed
        "[" * 200000,                                    # too deep to parse: removed, the sweep goes on
        '{"ended": 1',                                   # torn line: kept
    ]) + "\n")
    _r = retention.sweep_history(_t / "state", now=_now)
    check("old and made-up rows pruned; the torn, non-object and recent rows kept",
          (_r["pruned"], _r["kept"]), (4, 3))
    _victim = _t / "victim.txt"; _victim.write_text("untouched\n")
    (_t / "state" / "history.jsonl.tmp").symlink_to(_victim)
    (_t / "state" / "history.jsonl").write_text(json.dumps({"ended": _now - 90 * 86400}) + "\n" + json.dumps({"ended": _now}) + "\n")
    retention.sweep_history(_t / "state", now=_now)
    check("a link planted at the temporary name is replaced, not written through", _victim.read_text(), "untouched\n")
    _hf = _t / "state" / "history.jsonl"
    _hf.write_text(json.dumps({"ended": _now - 90 * 86400}) + "\n" + json.dumps({"ended": _now}) + "\n")
    _hf.chmod(0o664)
    retention.sweep_history(_t / "state", now=_now)
    check("the rewritten history keeps its mode (the run still appends to it)", oct(_hf.stat().st_mode & 0o777), "0o664")
    (_t / "state" / "history.jsonl").unlink()
    (_t / "state" / "history.jsonl").symlink_to(_victim)
    check("a history file that is a link is not read or rewritten",
          (retention.sweep_history(_t / "state", now=_now)["kept"], _victim.read_text()), (0, "untouched\n"))
    (_t / "state" / "history.jsonl").unlink()
    _victim.write_text(json.dumps({"ended": _now - 90 * 86400}) + "\n")
    os.link(_victim, _t / "state" / "history.jsonl")
    _r = retention.sweep_history(_t / "state", now=_now)
    check("a history file hard-linked to another file is not read or rewritten",
          (_r["kept"], _r["pruned"], _victim.read_text().count("ended")), (0, 0, 1))

    print("\n== emptied runs: archived, then removed; finished runs' drop-ins removed")
    import fcntl
    import tarfile
    _org = tmp / "prune" / "enum" / "instances"
    _sd = tmp / "prune-systemd"
    _old = _now - 40 * 86400

    def _run_slot(name, report=False, recent=False):
        s = _org / name
        for d in ("reports", "state", ".claude", "scans"):
            (s / d).mkdir(parents=True, exist_ok=True)
        (s / "audit.log").write_text("REFUSING: 8.8.8.8 is out of scope\n")
        (s / "state" / "findings.jsonl").write_text('{"tool": "run_scan"}\n')
        (s / "state" / "history.jsonl").write_text("")
        (s / "run-target").write_text("10.0.0.5\n")
        (s / ".claude" / "transcript.jsonl").write_text("{}\n")
        if report:
            (s / "reports" / "r.md").write_text("# report\n")
        (_sd / f"agenti-enum-instance@{name}.service.d").mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(s):
            for n in dirs + files + [""]:
                os.utime(os.path.join(root, n), (_now if recent else _old,) * 2)
        return s

    def _prune(slot, state="inactive", **kw):
        return retention.prune_slot("enum", slot, now=_now, state_of=lambda u: state, systemd_dir=_sd, **kw)

    _s = _run_slot("alice.run-0123abcd")
    _r = _prune(_s, dry_run=True)
    check("a dry run reports the prune and changes nothing",
          (_r["pruned"], _s.is_dir(), (_sd / "agenti-enum-instance@alice.run-0123abcd.service.d").is_dir()),
          (True, True, True))
    _r = _prune(_s)
    _arc = Path(_r["archive"] or "/nonexistent")
    check("an emptied run is archived, then its folder and drop-ins removed",
          (_r["pruned"], _arc.is_file(), _s.exists(), (_sd / "agenti-enum-instance@alice.run-0123abcd.service.d").exists()),
          (True, True, False, False))
    with tarfile.open(_arc) as _tar:
        _names = sorted(_tar.getnames())
        _audit = _tar.extractfile("alice.run-0123abcd/audit.log").read().decode()
    check("the archive keeps the audit record (audit.log, ledger, start record), not the SDK transcripts",
          (_names, "REFUSING" in _audit),
          (["alice.run-0123abcd/audit.log", "alice.run-0123abcd/run-target",
            "alice.run-0123abcd/state/findings.jsonl", "alice.run-0123abcd/state/history.jsonl"], True))
    check("...readable by root alone", oct(_arc.stat().st_mode & 0o777), "0o600")
    _k = _prune(_run_slot("alice.run-11111111", report=True))
    check("a run with a report keeps its folder, but loses its finished-run drop-ins",
          (_k["pruned"], _k.get("kept"), _k["dropins_removed"]), (False, "has a report", True))
    _k = _prune(_run_slot("alice.run-22222222", recent=True))
    check("a run used within the retention period is kept", _k.get("kept"), "used recently")
    _k = _prune(_run_slot("alice.team-proj"))
    check("a team's slot is never pruned (it is reused)", _k.get("kept"), "not a solo run")
    _busy = _run_slot("alice.run-33333333")
    _k = _prune(_busy, state="active")
    check("a running run keeps its folder and its drop-ins",
          (_k.get("kept"), _k["dropins_removed"]), ("running", False))
    _fd = os.open(_busy / ".start.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(_fd, fcntl.LOCK_EX)
    _k = _prune(_busy)
    os.close(_fd)
    check("a run being started right now (its start lock held) is left alone, drop-ins too",
          (_k.get("kept"), _k["dropins_removed"], (_sd / "agenti-enum-instance@alice.run-33333333.service.d").is_dir()),
          ("starting now", False, True))

    print("\n== audit run 3, F49/F50: the archive is complete, transcripts out, or the folder stays")
    _s = _run_slot("alice.run-44444444")
    _big = _s / "state" / "big.jsonl"
    with open(_big, "wb") as _f:
        _f.write(b"x" * (70 * 1024 * 1024))                       # past the old 64 MiB cut
    (_s / "state" / "conversation.json").write_text('{"items": ["every tool result"]}')
    for _n in (_big, _s / "state" / "conversation.json", _s / "state", _s):
        os.utime(_n, (_old, _old))
    _r = _prune(_s)
    with tarfile.open(_r["archive"]) as _tar:
        _info = {m.name: m.size for m in _tar.getmembers()}
    check("a file over 64 MiB is archived in full",
          _info.get("alice.run-44444444/state/big.jsonl"), 70 * 1024 * 1024)
    check("...and neither engine's transcript is kept forever",
          [n for n in _info if "conversation.json" in n or ".claude" in n], [])
    for _what, _make in (("a FIFO", lambda s: os.mkfifo(s / "scans" / "trap")),
                         ("a link", lambda s: (s / "scans" / "ln").symlink_to("/etc")),
                         ("a hard link the run made", lambda s: os.link(s / "audit.log", s / "scans" / "copy"))):
        _s = _run_slot(f"alice.run-5555555{len(_what) % 10}")
        _make(_s)
        for _e in (_s / "scans").iterdir():
            os.utime(_e, (_old, _old), follow_symlinks=False)
        os.utime(_s / "scans", (_old, _old)); os.utime(_s, (_old, _old))
        _k = _prune(_s)
        check(f"{_what} in the folder: nothing archived, the folder kept, and it says why",
              (_k["pruned"], (_k.get("kept") or "").startswith("archive incomplete"), _s.is_dir(),
               any(_s.parent.parent.joinpath("archive").glob(f"{_s.name}*"))), (False, True, True, False))

    print("\n== audit run 4: a client's data goes when its engagement said, whatever was saved since")
    import engagement_context as ec
    _o2 = tmp / "org4"
    _o2.mkdir()

    def _record(eid, until, days=0):
        (_o2 / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps({
            "engagement_id": eid, "client": "C", "authorizing_party": "J", "authorizing_title": "T", "authorization_ref": "R",
            "valid_from": "2020-01-01", "valid_until": until, "emergency_contact": "x@example.com", "notes": "", "retention_days": days,
            "scope": {"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []}, "domain": {"in_scope": [], "out_of_scope": []}}}))

    def _days(started):
        return retention.engagement_working_days(_o2, 30, today="2026-06-01", started=started)[0]
    _a = {"engagement_id": "A", "client": "A", "valid_until": "2026-05-31", "retention_days": 0}
    _record("B", "2027-01-01")
    check("client A's run, after client B's engagement was saved: A's terms still end it", (_days(_a), _days(None)), (0, 30))
    check("...A's 'keep 7 days' too", _days({**_a, "retention_days": 7, "valid_until": "2027-01-01"}), 7)
    _record("A", "2026-12-31")
    check("the same engagement, extended: its data stays", _days(_a), 30)
    _s = _run_slot("alice.run-66666666")
    (_s / retention.TERMS_FILE).write_text(json.dumps(_a))
    check("root's note in the run folder is what is read", (retention.run_terms(_s) or {}).get("engagement_id"), "A")
    check("...a run from before it has none", retention.run_terms(_run_slot("alice.run-77777777")), None)

    print("\n== audit run 4: the conversation and the loot go with the scans; removal keeps the audit record")
    (_s / "state" / "conversation.json").write_text("scan output again")
    for _d in ("loot", "msf-logs"):
        (_s / _d).mkdir(); (_s / _d / "x").write_text("client data")
    for _p in _s.rglob("*"):
        os.utime(_p, (_old, _old))
    _r = retention.sweep_agent(_s, now=_now, working_days=0, live=True)
    check("a run still going keeps its conversation", (_s / "state" / "conversation.json").exists(), True)
    _r = retention.sweep_agent(_s, now=_now, working_days=0)
    check("...a finished one loses both engines' copies of it, and what it brought back",
          [n for n in ("state/conversation.json", ".claude/transcript.jsonl", "loot/x", "msf-logs/x") if (_s / n).exists()], [])
    check("...and is not 'used recently' because the sweep was here", _prune(_s)["pruned"], True)

    _old_arc = _org.parent / "archive"
    _old_arc.mkdir(exist_ok=True); (_old_arc / "older.tar.gz").write_text("kept from before")
    _s1, _s2 = _run_slot("bob.run-88888888", report=True, recent=True), _run_slot("bob.run-99999999", recent=True)
    (_s1 / "scans" / "raw.txt").write_text("client data"); (_s1 / "scans" / "ln").symlink_to("/etc")
    (_s1 / "files" / "run-1").mkdir(parents=True); (_s1 / "files" / "run-1" / "hashes.txt").write_text("client data")
    _idle = lambda u: "inactive"  # noqa: E731
    _root = _org.parents[1]
    try:
        retention.remove_runs(_root, "enum", "bob.run-88888888", state_of=lambda u: ""); _why = "removed"
    except retention.RemovalRefused as e:
        _why = str(e)
    check("no answer from systemd: nothing removed", ("gave no answer" in _why, _s1.is_dir()), (True, True))
    _made = retention.remove_runs(_root, "enum", "bob.run-88888888", state_of=_idle)
    with tarfile.open(_made[0]) as _tar:
        _names = {n.split("/", 1)[1] for n in _tar.getnames()}
    check("one run removed: its audit record and report archived, none of the client's data",
          (_s1.exists(), _s2.exists(), {"audit.log", "reports/r.md", "run-target", "state/findings.jsonl"} <= _names,
           [n for n in _names if n.startswith(("scans", "files", ".claude"))]), (False, True, True, []))
    os.mkfifo(_s2 / "state" / "trap")
    _before = sorted(p.name for p in _org.iterdir())
    try:
        retention.remove_runs(_root, "enum", state_of=_idle); _why = "removed"
    except retention.RemovalRefused as e:
        _why = str(e)
    check("one that cannot be archived stops the whole removal, by name", ("could not be archived" in _why, sorted(p.name for p in _org.iterdir())), (True, _before))
    (_s2 / "state" / "trap").unlink()
    for _p in list(_org.iterdir()):
        for _q in _p.rglob("*"):
            if _q.is_symlink() or not (_q.is_file() or _q.is_dir()) or (_q.is_file() and _q.stat().st_nlink > 1 and _q.name == "copy"):
                _q.unlink()
    retention.remove_runs(_root, "enum", state_of=_idle)
    _arcs = _root / "archive" / "enum"
    check("a whole agent: every run archived outside its folder, older archives moved there, all private",
          (list(_org.iterdir()), (_arcs / "older.tar.gz").exists(), any(f.name.startswith("bob.run-99999999") for f in _arcs.iterdir()),
           oct(_arcs.stat().st_mode & 0o777)), ([], True, True, "0o700"))
    _tm = _root / "teams" / "blue.d"
    _tm.mkdir(parents=True); (_tm / "channel.jsonl").write_text('{"id": 1, "body": "hello"}\n')
    _mark = _org / "bob.team-blue" / "state" / "team-inbox-consumed-blue"
    _mark.parent.mkdir(parents=True); _mark.write_text("{}")
    _to = retention.remove_team_channel(_root, "blue")
    with tarfile.open(_to) as _tar:
        check("a deleted team's messages are archived, and how far they were read is forgotten",
              (_tar.getnames(), _tm.exists(), _mark.exists()), (["blue.d/channel.jsonl"], False, False))

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

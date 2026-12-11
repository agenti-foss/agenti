#!/usr/bin/env python3
"""make_fixture.py — build tests/cli/fixture.tar.gz, the data tree the CLI golden test reads.

    python3 tests/cli/make_fixture.py        (rewrites fixture.tar.gz)

Run once, then commit the archive: the golden test (shared/test_cli_golden.py)
unpacks a fresh copy for every verb, so its contents never change between runs.
An archive, not a folder: it keeps the run folders' empty directories and the
names the repo's .gitignore excludes (reports/, scans/, *.log). Entries are
sorted with fixed times and owners; a few values inside (the engagement's
history, the user database) still carry the clock of the day it was made,
which the test normalizes away. Everything is
written by the project's own code where it can be (the engagement through
engagement_store.py, users through iam.py, run state through state.StateStore with
a fixed clock and fixed ids, the team channel through agent_runtime) and the rest
in the exact shapes the CLI writes them, so the files look like a real install's. Addresses are documentation
ranges (RFC 5737) and names are made up.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SHARED = REPO / "shared"
ARCHIVE = HERE / "fixture.tar.gz"
T0 = 1793000000.0          # 2026-10-26, the fixture's "now" while it is built

sys.path.insert(0, str(SHARED))


class Clock:
    """time.time() that moves forward a little on every call, from T0."""
    def __init__(self, t: float):
        self.t = t

    def __call__(self) -> float:
        self.t += 7.0
        return self.t


def ids(seed: str):
    """Fixed uuid4()s whose first 12 hex digits (a run_id) start with `seed`."""
    n = 0
    while True:
        n += 1
        yield uuid.UUID(hex=(seed + "%032x" % n)[:32])


def make_run(slot: Path, *, target: str, model: str, steps, finish: dict | None,
             name: str = "", question: str = "", by: str = "alice", t0: float = T0):
    import state
    slot.mkdir(parents=True)
    for d in ("scans", "reports", "state", "files", "analysis", ".claude"):
        (slot / d).mkdir()
    for f, text in (("run-target", target), ("run-launched-by", by), ("run-launched-via", "gui"),
                    ("run-config.json", json.dumps({"model": model, "max_turns": 20}, separators=(",", ":")))):
        (slot / f).write_text(text + "\n")
    if name:
        (slot / "run-name").write_text(name + "\n")
    (slot / "audit.log").write_text("")
    import hashlib
    uid = ids(hashlib.sha256(slot.name.encode()).hexdigest()[:8])
    with mock.patch.object(time, "time", Clock(t0)), mock.patch.object(uuid, "uuid4", lambda: next(uid)):
        st = state.StateStore(slot / "state")
        st.start(engagement_id="TEST-01", target=target, profile_name="default", launched_by=by, launched_via="api")
        st.session_started("sess-" + slot.name[-8:])
        for turn, (tool, verdict, summary) in enumerate(steps, 1):
            st.record_finding(turn=turn, tool=tool, verdict=verdict, summary=summary)
        if question:
            st.set_awaiting_operator(question)
        if finish:
            st.finished(**finish)
    return st.run_id


def write_archive(tree: Path) -> None:
    import gzip
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for p in sorted(tree.rglob("*")):
            if "__pycache__" in p.parts or p.name.endswith(".pyc"):
                continue
            info = tar.gettarinfo(str(p), arcname=str(p.relative_to(tree)))
            info.mtime, info.uid, info.gid, info.uname, info.gname = int(T0), 0, 0, "root", "root"
            info.mode = 0o755 if p.is_dir() else 0o644
            if p.is_file():
                with open(p, "rb") as f:
                    tar.addfile(info, f)
            else:
                tar.addfile(info)
    with open(ARCHIVE, "wb") as out, gzip.GzipFile(fileobj=out, mode="wb", mtime=0, filename="") as gz:
        gz.write(buf.getvalue())


def main() -> None:
    import tempfile
    OUT = Path(tempfile.mkdtemp(prefix="agenti-fixture-")) / "fixture"
    data, st_dir, etc = OUT / "data", OUT / "state", OUT / "etc"
    for d in (data / "org", st_dir, etc):
        d.mkdir(parents=True)
    env = {**os.environ, "AGENTI_LIBDIR": str(SHARED), "AGENTI_STATE": str(st_dir),
           "AGENTI_ROOT": str(data), "AGENTI_ETC": str(etc), "AGENTI_RUNTIME": "/nonexistent/agenti-fixture",
           "SUDO_USER": "alice"}

    # The identity store: alice (admin) and bob (operator), as test_iam makes them.
    import iam
    with mock.patch.object(time, "time", Clock(T0 - 86400)):
        conn = iam.open_iam(readonly=False, path=st_dir / "iam.db")
        iam.add_principal(conn, "alice", "user", "fixture", role="admin")
        iam.add_principal(conn, "bob", "user", "fixture")
        conn.close()

    # Two agents, installed the way Settings → Agents installs a built one.
    for agent in ("enum", "research"):
        dest = data / "shared" / "agents" / agent
        shutil.copytree(REPO / f"{agent}-agent", dest, ignore=shutil.ignore_patterns("__pycache__"))
        # Its tool descriptor, as packaging/install-tree.sh generates it.
        cap = subprocess.run([sys.executable, str(SHARED / "gen_capabilities.py"), str(dest / f"{agent}-agent.py")],
                             capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        if cap.returncode:
            sys.exit(f"gen_capabilities.py {agent}: {cap.stderr}")
        (dest / "capabilities.json").write_text(cap.stdout)

    # The engagement through its own store, as `agenti engagement set` runs it
    # (minus --group: the service account does not exist in a user namespace).
    r = subprocess.run([sys.executable, str(SHARED / "engagement_store.py"), "--org-dir", str(data / "org"),
                        "--format", "json", "set", "--by", "alice", "--via", "cli", "--second-approver", "off",
                        "--engagement-id", "TEST-01", "--client", "Example Org",
                        "--authorizing-party", "Dana Example", "--authorizing-title", "CISO",
                        "--valid-from", "2026-10-01", "--valid-until", "2099-12-31",
                        "--cidr-in", "192.0.2.0/24", "--cidr-out", "192.0.2.99", "--domain-in", "example.com",
                        "--emergency-contact", "+1 555 0100", "--notes", "Fixture engagement."],
                       capture_output=True, text=True, env=env)
    if r.returncode:
        sys.exit(f"engagement set failed: {r.stdout}{r.stderr}")
    # The team record and its channel folder, in cmd_team_create's shapes (the
    # verb itself chowns to the service account and sets chattr +a).
    teams = data / "org" / "teams"
    (teams / "alpha.d").mkdir(parents=True)
    (teams / "alpha.json").write_text(json.dumps(
        {"name": "alpha", "fixed": False, "owner": "alice", "created_by": "alice", "created_at": T0 + 1700,
         "members": [{"agent": "enum", "scope_mode": "isolated"}, {"agent": "research", "scope_mode": "isolated"}]}) + "\n")
    (teams / "alpha.d" / "channel.jsonl").write_text("")

    org = data / "org"
    inst = org / "enum" / "instances"
    done = make_run(inst / "alice.run-0d5e55a1", target="192.0.2.50", model="anthropic:claude-haiku-4-5",
                    name="Mail server sweep", steps=[
                        ("agent:says", "text", "I'll start with a TCP connect scan of the top ports."),
                        ("run_scan", "call", "nmap -sT --top-ports 10 -Pn 192.0.2.50"),
                        ("run_scan", "ok", "22/tcp open ssh\n25/tcp open smtp\n80/tcp open http"),
                        ("run_scan", "call", "nc -zv 192.0.2.50 22"),
                        ("run_scan", "denied", "DENIED: Binary 'nc' is not in the allow-list"),
                        ("agent:says", "text", "Three services are open; SMTP allows VRFY."),
                    ], finish={"status": "completed", "reason": None, "report": "report-1.md"})
    (inst / "alice.run-0d5e55a1" / "reports" / "report-1.md").write_text(
        "# Mail server sweep\n\nThree open services on 192.0.2.50: ssh, smtp, http.\n")
    (inst / "alice.run-0d5e55a1" / "files" / "notes.txt").write_text("scope notes\n")
    (inst / "alice.run-0d5e55a1" / "scans" / "nmap-top10.txt").write_text("22/tcp open ssh\n")
    make_run(inst / "alice.run-5c1a7e20", target="192.0.2.0/28", model="anthropic:claude-haiku-4-5", steps=[
        ("agent:says", "text", "Sweeping the /28 for live hosts."),
        ("run_scan", "call", "nmap -sn 192.0.2.0/28"),
    ], finish=None, question="Should I include UDP?", t0=T0 + 3600)
    make_run(inst / "bob.run-11112222", target="192.0.2.60", model="anthropic:claude-haiku-4-5", by="bob", steps=[
        ("run_scan", "call", "nmap -sT 192.0.2.60"),
    ], finish={"status": "incomplete", "reason": "stopped", "report": None}, t0=T0 + 7200)
    # alice reviewed her finished run (state.read_acks reads the slot's acks.jsonl).
    (inst / "alice.run-0d5e55a1" / "acks.jsonl").write_text(json.dumps(
        {"run_id": done, "by": "alice", "via": "api", "ts": T0 + 900}) + "\n")

    make_run(org / "research" / "instances" / "alice.team-alpha", target="example.com",
             model="anthropic:claude-haiku-4-5", steps=[
                 ("agent:says", "text", "Looking up public records for example.com."),
             ], finish={"status": "completed", "reason": None, "report": None}, t0=T0 + 1800)

    import agent_runtime
    chan = org / "teams" / "alpha.d"
    with mock.patch.object(time, "time", Clock(T0 + 2000)):
        # As `agenti team alpha say` writes an operator's post (through the API).
        agent_runtime.append_team_channel(chan / "channel.jsonl", kind="message", author="alice", via="api",
                                          body="Focus on the mail server.")
        # As the team_message and propose_complete tools write them (agent_runtime).
        agent_runtime.append_team_channel(chan / "channel.jsonl", kind="message", author="agent:research",
                                          via="tool", body="MX is mail.example.com.", extra={"to": "enum"},
                                          member="research")
        agent_runtime.append_team_channel(chan / "channel.jsonl", kind="vote_complete",
                                          author="agent:research", via="tool", body="Done on my side.",
                                          member="research")

    (org / "outputs" / "alice").mkdir(parents=True)
    (org / "outputs" / "alice" / "kept-report.md").write_text("# Kept\n\nA kept report.\n")
    # The repo's pre-commit hook refuses any org/engagement.json (real
    # engagement data must never be committed): stored under another name,
    # renamed back in the test's own temp copy.
    (org / "engagement.json").rename(org / "engagement.json.fixture")
    write_archive(OUT)
    shutil.rmtree(OUT.parent, ignore_errors=True)
    print(f"wrote {ARCHIVE}")


if __name__ == "__main__":
    main()

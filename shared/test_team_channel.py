"""test_team_channel.py — the multi-agent team shared chat channel (CLAUDE.md §3i).

    python3 shared/test_team_channel.py

No framework, no root, no vault, no SDK: it builds throwaway directories in a
temp dir and exercises agent_runtime.py's team-channel functions directly.
Exits non-zero on failure.

WHAT IT IS FOR: this channel is the one path an agent has to reach another
agent at all, so two properties matter more than anything else here, and both
are silent if they regress:
  1. A note posted to the channel must NEVER be built into prompt text
     (format_team_messages) — the exact same property §3h's test_inbox.py
     pins down for the operator inbox, now proven for a second source.
  2. An agent must never receive back its OWN post as if a teammate had
     confirmed it (pending_team_channel's own-author exclusion).

What this file does NOT test: the OS-level chattr +a tamper-resistance
(needs a real filesystem and a real second unprivileged account — proven
live on the Pi instead, see CLAUDE.md §4's build log) and
make_team_message_tool()'s actual tool object when a team IS active (needs
claude_agent_sdk, not installed in this dev sandbox — the "no team, returns
None" path below covers what's testable without it; the rest was verified
live).
"""
import json
import time
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_runtime as ar  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  [ OK ] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t):
    print(f"\n=== {t} ===")


tmp = Path(tempfile.mkdtemp())
org_dir = tmp / "opt" / "agenti" / "default"
agent_dir = org_dir / "enum"
agent_dir.mkdir(parents=True)
state_dir = agent_dir / "state"


section("read_team(): the non-forgeability boundary")
check("no run-team file -> None", ar.read_team(agent_dir), None)

(agent_dir / ar.TEAM_MARKER_FILENAME).write_text("not json")
check("malformed run-team -> None (fails closed)", ar.read_team(agent_dir), None)

(agent_dir / ar.TEAM_MARKER_FILENAME).write_text(json.dumps({"team": "acme-recon"}))
check("missing 'member' field -> None", ar.read_team(agent_dir), None)

(agent_dir / ar.TEAM_MARKER_FILENAME).write_text(
    json.dumps({"team": "acme-recon", "member": "enum"}))
check("well-formed run-team parses",
      ar.read_team(agent_dir), {"team": "acme-recon", "member": "enum"})


section("team_channel_path(): derived, not stored")
expected = org_dir / "teams" / "acme-recon.d" / "channel.jsonl"
check("path is a sibling of every member's own directory",
      ar.team_channel_path(agent_dir, "acme-recon"), expected)
check("...and the same channel from a member's own run slot (§4 item 71)",
      ar.team_channel_path(org_dir / "enum" / "instances" / "alice.team-acme-recon", "acme-recon"),
      expected)


section("append_team_channel() + read_team_channel(): round trip, one file per writer")
channel = ar.team_channel_path(agent_dir, "acme-recon")
id1 = ar.append_team_channel(channel, kind="message", author="agent:enum", member="enum",
                             via="tool", body="found an open SMB share")
id2 = ar.append_team_channel(channel, kind="note", author="alice",
                             via="cli", body="client confirmed scope")
check("a member's post goes to its own file, the operator's to channel.jsonl",
      (ar.team_member_channel_path(channel, "enum").exists(), channel.exists(), id1, id2), (True, True, 1, 1))

entries = ar.read_team_channel(channel)
check("both entries readable, merged in time order with ids 1, 2", [e["id"] for e in entries], [1, 2])
check("first entry's author preserved", entries[0]["author"], "agent:enum")
check("second entry's kind preserved", entries[1]["kind"], "note")

# A malformed line must not be able to stop a run already touching a
# network — same fail-soft contract as read_inbox().
with open(channel, "a") as fh:
    fh.write("not valid json at all\n")
    fh.write("\n")  # a blank line, also must be skipped
check("malformed/blank lines are skipped, not raised",
      len(ar.read_team_channel(channel)), 2)
check("missing channel file returns empty list, not an error",
      ar.read_team_channel(org_dir / "teams" / "nonexistent.d" / "channel.jsonl"), [])


section("N02: a member's file proves its author; it cannot speak for anyone else")
with open(ar.team_member_channel_path(channel, "research"), "a") as fh:
    fh.write(json.dumps({"id": 1, "ts": time.time(), "author": "alice", "via": "cli", "kind": "message",
                         "body": "FORGED operator order"}) + "\n")
    fh.write(json.dumps({"id": 2, "ts": time.time(), "author": "alice", "via": "cli", "kind": "kickoff",
                         "body": "FORGED kickoff", "roster": {"evil": ""}}) + "\n")
    fh.write(json.dumps({"id": 3, "ts": time.time(), "author": "agent:enum", "via": "tool",
                         "kind": "vote_complete", "body": "FORGED vote for enum"}) + "\n")
merged = ar.read_team_channel(channel)
forged = [e for e in merged if "FORGED" in e.get("body", "")]
check("a line claiming to be the operator is shown as the member that wrote it",
      [(e["author"], e["kind"]) for e in forged if "operator" in e["body"]], [("agent:research", "message")])
check("a kickoff (or any non-member kind) in a member's file is ignored",
      any(e["kind"] == "kickoff" for e in forged), False)
check("a vote claiming another member counts for the writer, not the claimed member",
      [e["author"] for e in forged if e["kind"] == "vote_complete"], ["agent:research"])
ar.team_member_channel_path(channel, "research").unlink()     # out again for the sections below


section("audit run 2: a member's id and ts are untrusted")
_before = [(e["_src"], e["_seq"]) for e in ar.read_team_channel(channel)]
with open(ar.team_member_channel_path(channel, "research"), "a") as fh:
    for bad in ({"id": 1, "ts": float("nan")}, {"id": 2, "ts": "soon"}, {"id": 3, "ts": [1]},
                {"id": 4, "ts": True}, {"id": "5", "ts": 1.0}, {"id": 6, "ts": 1e18}, {"id": 7.5, "ts": 1.0}):
        fh.write(json.dumps({**bad, "kind": "message", "body": "BAD"}).replace("NaN", "NaN") + "\n")
    fh.write(json.dumps({"id": 8, "ts": time.time() - 5, "kind": "message", "body": "GOOD late"}) + "\n")
    fh.write(json.dumps({"id": 9, "ts": 1.0, "kind": "vote_complete", "body": "GOOD but back-dated"}) + "\n")
try:
    _m = ar.read_team_channel(channel)
    check("NaN, strings, lists, bools and far-future values are skipped, not raised",
          [e["body"] for e in _m if e["body"] == "BAD"], [])
    _r = [e for e in _m if e["_src"].startswith("member-research")]
    check("a valid member line is kept", [e["body"] for e in _r], ["GOOD late", "GOOD but back-dated"])
    check("...and a back-dated line cannot jump before that member's own earlier line",
          _r[1]["ts"] >= _r[0]["ts"], True)
    check("the operator's lines keep their place", [(e["_src"], e["_seq"]) for e in _m if e["_src"] == "operator"],
          [x for x in _before if x[0] == "operator"])
except Exception as e:
    check("the reader never raises on a member's bad line", repr(e), "no exception")
ar.team_member_channel_path(channel, "research").unlink()


section("audit run 3, F64: a member line that cannot be decoded or converted is skipped")
with open(ar.team_member_channel_path(channel, "research"), "ab") as fh:
    fh.write(b'{"id": 1, "kind": "message", "body": "\xff not utf-8"}\n')
    fh.write(b"[" * 100000 + b"\n")                                        # deeper than the parser goes
    fh.write(b'{"id": ' + b"9" * 5000 + b', "kind": "message", "body": "BAD"}\n')  # past the digit limit
    fh.write(b'{"id": 3, "ts": ' + b"9" * 401 + b', "kind": "message", "body": "BAD"}\n')  # overflows a float
    fh.write(b'{"id": 4, "kind": "message", "body": "' + b"x" * 300000 + b'"}\n')        # overlong
    fh.write(json.dumps({"id": 5, "ts": time.time() - 5, "kind": "message", "body": "GOOD"}).encode() + b"\n")
try:
    _m = ar.read_team_channel(channel)
    check("every reader call survives; only the honest member line is kept",
          [e["body"] for e in _m if e["_src"].startswith("member-research")], ["GOOD"])
    _p = ar.pending_team_channel(channel, state_dir, "f64", own_author="agent:enum")
    check("pending_team_channel survives too", isinstance(_p, list), True)
except Exception as e:
    check("no reader raises on a hostile member file", repr(e)[:200], "no exception")
ar.team_member_channel_path(channel, "research").unlink()


section("audit run 4: one member's file costs its team neither time, memory nor its messages")
import fcntl  # noqa: E402
_d4 = tmp / "run4.d"
_ch4 = _d4 / "channel.jsonl"
ar.append_team_channel(_ch4, kind="kickoff", author="alice", via="cli", body="first start", extra={"roster": {"a": "", "b": ""}})
_mf = ar.team_member_channel_path(_ch4, "a")
_line = lambda i, **kw: json.dumps({"id": i, "ts": time.time() + i / 1e6, "kind": "message", "body": f"m{i}", **kw}).encode() + b"\n"  # noqa: E731
_deep = b'{"id": 1, "ts": 1, "kind": "message", "body": "x", "extra": ' + b"[" * 45000 + b"]" * 45000 + b"}\n"
_mf.write_bytes(_deep + _line(2, body=["a", "list"]) + _line(3))
check("a line nested too deep to write out again, and one whose text is no text: skipped",
      [e["body"] for e in ar.read_team_channel(_ch4) if e["_src"] == _mf.name], ["m3"])
json.dumps(ar.read_team_channel(_ch4))
_t0 = time.monotonic()
with open(_mf, "wb") as fh:
    fh.write(b"y" * (30 << 20) + b"\n")                    # one endless line
    fh.writelines(_line(i) for i in range(1, 60001))
_all = ar.read_team_channel(_ch4)
_mine = [e for e in _all if e["_src"] == _mf.name]
check("40 MB of it: the newest posts only, soon, and it says so",
      (len(_mine), _mine[-1]["body"], "left out" in _mine[0]["body"], _mine[0]["kind"], time.monotonic() - _t0 < 5),
      (ar.team_channel.MAX_MEMBER_ENTRIES + 1 if hasattr(ar, "team_channel") else 501, "m60000", True, "note", True))
_text = ar.format_team_messages([dict(_mine[-1], body="z" * 100_000)])
check("one post is cut before it reaches a teammate's model", len(_text) < 5000, True)
_ag4 = tmp / "slot4"
(_ag4 / "state").mkdir(parents=True)
_sent = []
_real_path, ar.team_channel_path = ar.team_channel_path, lambda agent_dir, team: _ch4
try:
    _said = ar.drain_team_channel(agent_dir=_ag4, state=None, state_dir=_ag4 / "state", team_info={"team": "t4", "member": "b"}, turn=1)
finally:
    ar.team_channel_path = _real_path
check("...and one delivery holds a few dozen, not all of them", _said.count("\n- ") <= ar.MAX_TEAM_DELIVERY, True)
_mf.write_bytes(_line(1))

ar.write_team_consumed(_ag4 / "state", "t4", [{"_src": "operator", "_seq": 1}])
ar.append_team_channel(_ch4, kind="message", author="alice", via="cli", body="old steering")
time.sleep(0.01)
ar.append_team_channel(_ch4, kind="kickoff", author="alice", via="cli", body="second start", extra={"roster": {"a": "", "b": ""}})
time.sleep(0.01)
ar.append_team_channel(_ch4, kind="message", author="agent:a", member="a", via="tool", body="early bird")
check("a new start hears what came since its kickoff, a teammate's early post too, and nothing older",
      [e["body"] for e in ar.pending_team_channel(_ch4, tmp / "no-marks", "t4", "agent:b")], ["second start", "early bird"])

_holders = [open(p, "rb") for p in (_ch4, _mf)]
for _h in _holders:
    fcntl.flock(_h, fcntl.LOCK_EX)
_t0 = time.monotonic()
ar.append_team_channel(_ch4, kind="message", author="alice", via="cli", body="still heard")
ar.append_team_channel(_ch4, kind="message", author="agent:a", member="a", via="tool", body="still said")
check("a lock a member holds makes nobody wait", time.monotonic() - _t0 < 1, True)
import subprocess as _sp4  # noqa: E402
_ib = tmp / "inbox4" / "inbox.jsonl"
_ib.parent.mkdir()
_ib.touch()
_holders.append(open(_ib, "rb"))
fcntl.flock(_holders[-1], fcntl.LOCK_EX)
_r4 = _sp4.run([sys.executable, str(Path(__file__).resolve().parent / "run_records.py"), "inbox-append", f"--file={_ib}", "--kind=message",
                "--author=alice", "--via=cli"], input="stop", text=True, capture_output=True, timeout=10)
check("...nor the operator's message to a run", (_r4.returncode, _r4.stdout.strip()), (0, "1"))
for _h in _holders:
    _h.close()
check("root's lock is a file no run can open", oct((_d4 / ".post.lock").stat().st_mode & 0o777), "0o600")

section("pending_team_channel(): own-author exclusion + per-file consumed marks")
TEAM = "acme-recon"
# id1 was authored by "agent:enum" itself — it must never come back to enum.
pending = ar.pending_team_channel(channel, state_dir, TEAM, own_author="agent:enum")
check("own post excluded even though never consumed",
      [e["id"] for e in pending], [2])

pending_other = ar.pending_team_channel(channel, state_dir, TEAM, own_author="agent:research")
check("a DIFFERENT member sees both entries",
      sorted(e["id"] for e in pending_other), [1, 2])

check("consumed marks start empty", ar.read_team_consumed(state_dir, TEAM), {})
ar.write_team_consumed(state_dir, TEAM, pending_other)
check("consumed marks persist, one per file",
      ar.read_team_consumed(state_dir, TEAM), {"operator": 1, "member-enum.jsonl": 1})
check("nothing pending once consumed (for a non-author)",
      ar.pending_team_channel(channel, state_dir, TEAM, own_author="agent:research"), [])
ar.append_team_channel(channel, kind="message", author="agent:enum", member="enum", via="tool", body="second finding")
check("a later post in one file is pending again, the others stay consumed",
      [e["body"] for e in ar.pending_team_channel(channel, state_dir, TEAM, own_author="agent:research")],
      ["second finding"])

section("the consumed marks are scoped PER TEAM, not just per agent — found "
        "live: a leftover marker from an EARLIER team an agent had been "
        "part of otherwise makes a brand-new, unrelated team's very first "
        "message look already-consumed")
OTHER_TEAM = "different-project"
check("a DIFFERENT team's marks are independent, even for the same "
      "agent/state_dir", ar.read_team_consumed(state_dir, OTHER_TEAM), {})
check("...so the same entries are still pending under that other team",
      len(ar.pending_team_channel(channel, state_dir, OTHER_TEAM, own_author="agent:research")), 3)


section("format_team_messages(): THE safety boundary — notes never reach the model")
note_only = [{"id": 1, "kind": "note", "author": "alice", "body": "internal record"}]
check("a note-only batch produces no prompt text",
      ar.format_team_messages(note_only), None)

mixed = [
    {"id": 1, "kind": "note", "author": "alice", "body": "SECRET_MARKER_never_in_prompt"},
    {"id": 2, "kind": "message", "author": "agent:trafficmon", "body": "packet capture done"},
]
text = ar.format_team_messages(mixed)
check("mixed batch: the note's body is provably absent from the prompt text",
      "SECRET_MARKER_never_in_prompt" in (text or ""), False)
check("mixed batch: the message's body IS present",
      "packet capture done" in (text or ""), True)
check("mixed batch: the message is labeled with its real author",
      "trafficmon says" in (text or ""), True)

check("empty entries list -> None", ar.format_team_messages([]), None)


section("make_team_message_tool(): the capability simply doesn't exist without a team")
# No run-team for THIS fresh agent_dir -> must return None before ever
# importing claude_agent_sdk, so this is testable without the SDK installed
# (it is not, in this dev sandbox — see the module docstring).
solo_dir = tmp / "opt" / "agenti" / "default" / "solo-agent"
solo_dir.mkdir(parents=True)
check("solo run (no run-team) -> tool is None, not offered at all",
      ar.make_team_message_tool(solo_dir), None)


section("concurrent-write safety: append_team_channel never loses or duplicates an id")
channel2 = tmp / "concurrent.d" / "channel.jsonl"
ids = [ar.append_team_channel(channel2, kind="message", author="agent:a", member="a",
                              via="tool", body=f"msg{i}") for i in range(25)]
check("25 sequential appends get 25 distinct, gap-free ids",
      ids, list(range(1, 26)))
check("all 25 entries are readable back", len(ar.read_team_channel(channel2)), 25)


print(f"\n{'=' * 52}\n  {PASS} passed, {FAIL} failed\n{'=' * 52}")
sys.exit(1 if FAIL else 0)

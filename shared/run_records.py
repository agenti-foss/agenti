#!/usr/bin/env python3
"""run_records.py — the root-owned records the CLI keeps beside a run, written.

    python3 run_records.py history-hide --slot DIR --agent A --by=WHO --group G [--json] -- RUN_ID...
    python3 run_records.py acknowledge --slot DIR --agent A --by=WHO --via V --group G (--last | --run-id ID) [--json]
    python3 run_records.py inbox-append --file F --kind K --author=A --via V    < BODY
    python3 run_records.py channel-append --channel F --kind K --author=A --via V < BODY
    python3 run_records.py kickoff --channel F --author=A --via V --team T    (stdin: AGENT\tROLE\tTARGET\tCAPS, each ending in NUL)
    python3 run_records.py team-acknowledged-by --team-file F
    python3 run_records.py team-acknowledge --team-file F --team T --by=WHO --group G [--json] -- STOPPED...
    python3 run_records.py promote --src FILE --user U --root DIR [--say-promoted NAME]

The CLI (shared/agenti) used to plan these writes in an inline Python heredoc,
pick the plan apart with two more `python3 -c` calls, append in bash, then print
with a fourth. Each verb is now one process. The files are the slot's own
root-owned ledgers (hidden.jsonl, acks.jsonl, …: the run can read them and
cannot forge an entry), appended one JSON line per event and handed to
root:<service group> 0640, as the CLI's _root_file did.

Output is byte-for-byte what the CLI printed (shared/test_cli_golden.py).

An operator's message or note arrives on standard input, never as an
argument: any local account can read a process's command line (audit run 3,
F24). Its author is a user's name: it decides nothing about where the entry
goes, and it may not pose as an agent (F08).
"""
from __future__ import annotations

import argparse
import grp
import json
import os
import re
import sys
import time
from pathlib import Path

from cli_text import ok



def _root_file(path: Path, group: str) -> None:
    """The CLI's `chown root:<group>; chmod 0640`."""
    os.chown(path, 0, grp.getgrnam(group).gr_gid)
    os.chmod(path, 0o640)


def _append(path: Path, lines: list[str], group: str) -> None:
    with open(path, "a") as fh:
        fh.write("".join(line + "\n" for line in lines))
    _root_file(path, group)


def history_hide(a) -> int:
    """A soft delete for Task History: one hide event per known run id;
    history.jsonl, the ledger, reports and the audit log are never touched
    (state.apply_hidden reads these events)."""
    try:
        import state
    except Exception as e:
        print(json.dumps({"error": f"could not load state.py ({e}) — reinstall: sudo apt install --reinstall agenti"}))
        return 2
    slot = Path(a.slot)
    rows = state.read_history(slot / "state")
    known = {r.get("run_id") for r in rows if r.get("run_id")}
    lines, results = [], []
    ts = time.time()
    for rid in a.run_ids:
        if rid not in known:
            results.append({"run_id": rid, "hidden": False,
                            "error": f"no finished run with id '{rid}' for this agent"})
            continue
        lines.append(json.dumps({"run_id": rid, "by": a.by, "ts": ts}))
        results.append({"run_id": rid, "hidden": True})

    f = slot / "hidden.jsonl"
    if lines:
        try:
            _append(f, lines, a.group)
        except (OSError, KeyError) as e:
            print(json.dumps({"error": f"could not record the hidden runs in {f}: {e}"}))
            return 1
    if a.json:
        print('{"agent":%s,"results":%s}' % (json.dumps(a.agent), json.dumps(results)))
        return 0
    for r in results:
        rid, err = r["run_id"], r.get("error", "unknown error")
        print(f"  ✓ hidden {rid}" if r["hidden"] else f"  ✗ {rid}: {err}")
    return 0


def acknowledge(a) -> int:
    """Mark one finished run reviewed (acks.jsonl), refusing a run already
    reviewed, an unknown id, and a run that is running again (resumed)."""
    def fail(msg: str) -> int:
        print(json.dumps({"error": msg}))
        return 2
    try:
        import state
    except Exception as e:
        return fail(f"could not load state.py ({e}) — reinstall: sudo apt install --reinstall agenti")
    slot = Path(a.slot)
    rows = state.merge_acks(state.read_history(slot / "state"), state.read_acks(slot))
    if a.last:
        if not rows:
            return fail("no finished runs are recorded for this agent yet — there is nothing to acknowledge")
        row = rows[0]
    else:
        match = [r for r in rows if r.get("run_id") == a.run_id]
        if not match:
            return fail(f"no finished run with id '{a.run_id}' for {a.agent}. "
                        f"List them:  sudo agenti {a.agent} history")
        row = match[0]
    if row.get("acknowledged"):
        return fail(f"run {row['run_id']} was already acknowledged by {row.get('acknowledged_by')}")
    # A stop-then-resume puts the same run_id back into "running"; a review of
    # a run that is still going is not a review of anything.
    live = state.read_live_status(slot / "state") or {}
    if live.get("run_id") == row["run_id"] and live.get("phase") != "finished":
        return fail(f"run {row['run_id']} is running again (resumed) — acknowledge it once it finishes")
    entry = json.dumps({"run_id": row["run_id"], "by": a.by, "via": a.via, "ts": time.time()})
    f = slot / "acks.jsonl"
    try:
        _append(f, [entry], a.group)
    except (OSError, KeyError) as e:
        return fail(f"could not record the review in {f}: {e}")
    if a.json:
        print('{"agent":%s,"run_id":%s,"acknowledged":true,"by":%s}'
              % (json.dumps(a.agent), json.dumps(row["run_id"]), json.dumps(a.by)))
    else:
        ok(f"run {row['run_id']} acknowledged by {a.by} — it now shows as reviewed in 'history'")
    return 0


# A user's name (the CLI's valid_name): the only author an operator entry has.
USER_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _operator_author(author: str) -> str:
    if not USER_NAME.fullmatch(author):
        raise SystemExit(f"REFUSING: '{author}' is not a user's name, so it cannot author an operator's entry.")
    return author


def inbox_append(a) -> int:
    """One entry on a run's inbox.jsonl (root-only; never through a link), one
    writer at a time so two quick messages never get one id. Prints the id."""
    import fsutil
    author, body = _operator_author(a.author), sys.stdin.read()
    with fsutil.root_lock(Path(a.file).parent, "inbox"), \
            os.fdopen(os.open(a.file, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640), "a+") as fh:
        fh.seek(0)
        next_id = sum(1 for line in fh if line.strip()) + 1
        fh.write(json.dumps({"id": next_id, "ts": time.time(), "author": author,
                             "via": a.via, "kind": a.kind, "body": body}) + "\n")
        fh.flush()
    print(next_id)
    return 0


def channel_append(a) -> int:
    """The operator's post on a team channel (team_channel.append_team_channel,
    the one implementation the runs use too). Prints the id."""
    import team_channel
    print(team_channel.append_team_channel(Path(a.channel), kind=a.kind, author=_operator_author(a.author),
                                           via=a.via, body=sys.stdin.read()))
    return 0


def kickoff(a) -> int:
    """The project kickoff: who is on the team, each member's job and target,
    as a body for people and a roster/details for the members."""
    import team_channel
    roster, details, bullets = {}, {}, []
    for item in filter(None, sys.stdin.read().split("\0")):
        agent, role, target, capf = (item.split("\t") + ["", "", "", ""])[:4]
        title = summary = ""
        try:
            caps = json.load(open(capf))
            title, summary = str(caps.get("title") or ""), str(caps.get("description") or "")
        except (OSError, ValueError):
            pass
        roster[agent] = role
        details[agent] = {"role": role, "target": target, "title": title, "summary": summary}
        line = f"  • {agent} — {title or agent}" + (f" on {target}" if target else "")
        if role:
            line += f". Focus: {role}"
        bullets.append(line)
    n = len(roster)
    plural = "" if n == 1 else "s"
    body = "\n".join([f"Project kickoff — {n} agent{plural} working together on {a.team}.", ""] + bullets)
    team_channel.append_team_channel(Path(a.channel), kind="kickoff", author=_operator_author(a.author),
                                     via=a.via, body=body,
                                     extra={"roster": roster, "details": details})
    return 0


def team_acknowledged_by(a) -> int:
    d = json.load(open(a.team_file))
    print(d.get("acknowledged_by") or "")
    return 0


def team_acknowledge(a) -> int:
    """Mark the team's project complete in its record (members still running
    were stopped first, by the CLI)."""
    path = Path(a.team_file)
    d = json.load(open(path))
    d["acknowledged"] = True
    d["acknowledged_by"] = a.by
    d["acknowledged_at"] = time.time()
    json.dump(d, open(path, "w"))
    _root_file(path, a.group)
    if a.json:
        print(json.dumps({"team": a.team, "acknowledged": True, "acknowledged_by": a.by, "stopped": a.stopped}))
    else:
        ok(f"team '{a.team}' marked complete by {a.by}")
        if a.stopped:
            print(f"  stopped first: {' '.join(a.stopped)}")
    return 0


def promote(a) -> int:
    """Keep a report in the owner's permanent Outputs store (outputs.py),
    within their quota (iam.outputs_check, judged on the bytes actually
    copied). Prints the result as JSON, or the CLI's text with --say-promoted."""
    def fail(msg: str) -> int:
        print(json.dumps({"error": msg}))
        return 2
    try:
        import outputs
    except Exception as e:
        return fail(f"could not load outputs.py ({e}) — reinstall: sudo apt install --reinstall agenti")
    try:
        import iam
    except Exception as e:
        return fail(f"could not load iam.py ({e}) — reinstall: sudo apt install --reinstall agenti")
    src = Path(a.src)
    conn = iam.open_iam(readonly=True)
    gate: dict = {}

    def approve(size):
        gate.update(iam.outputs_check(conn, a.user, incoming_bytes=size))
        if not gate["allowed"]:
            raise outputs.OutputsError(gate["reason"])
    try:
        dest, size = outputs.promote_output(src.parent, src.name, Path(a.root) / "org" / "outputs" / a.user,
                                            approve=approve)
    except outputs.OutputsError as e:
        return fail(str(e))
    if a.say_promoted is None:
        print(json.dumps({"user": a.user, "promoted": True, "name": dest.name, "bytes": size,
                          "warnings": gate["warnings"]}))
        return 0
    ok(f"promoted '{a.say_promoted}' to the permanent Outputs store as '{dest.name}' "
       f"({size} bytes, owned by {a.user})")
    for w in gate.get("warnings", []):
        print("  ! " + w["message"])
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="run_records.py", allow_abbrev=False, description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="verb", required=True)
    s = sub.add_parser("history-hide", allow_abbrev=False, help="hide finished runs from Task History")
    s.add_argument("--slot", required=True)
    s.add_argument("--agent", required=True)
    s.add_argument("--by", required=True)
    s.add_argument("--group", required=True)
    s.add_argument("--json", action="store_true")
    s.add_argument("run_ids", nargs="+")
    s = sub.add_parser("acknowledge", allow_abbrev=False, help="mark a finished run reviewed")
    for f in ("--slot", "--agent", "--by", "--via", "--group"):
        s.add_argument(f, required=True)
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--last", action="store_true")
    g.add_argument("--run-id")
    s.add_argument("--json", action="store_true")
    for name, about, target in (("inbox-append", "one entry on a run's inbox", "--file"),
                                ("channel-append", "the operator's post on a team channel", "--channel")):
        s = sub.add_parser(name, allow_abbrev=False, help=about)
        for f in (target, "--kind", "--author", "--via"):
            s.add_argument(f, required=True)
    s = sub.add_parser("kickoff", allow_abbrev=False, help="post a team's project kickoff")
    for f in ("--channel", "--author", "--via", "--team"):
        s.add_argument(f, required=True)
    s = sub.add_parser("team-acknowledged-by", allow_abbrev=False, help="who marked a team complete, if anyone")
    s.add_argument("--team-file", required=True)
    s = sub.add_parser("team-acknowledge", allow_abbrev=False, help="mark a team's project complete")
    for f in ("--team-file", "--team", "--by", "--group"):
        s.add_argument(f, required=True)
    s.add_argument("--json", action="store_true")
    s.add_argument("stopped", nargs="*")
    s = sub.add_parser("promote", allow_abbrev=False, help="keep a report in the owner's Outputs store")
    for f in ("--src", "--user", "--root"):
        s.add_argument(f, required=True)
    s.add_argument("--say-promoted", metavar="NAME", default=None)
    a = ap.parse_args(argv)
    return {"history-hide": history_hide, "acknowledge": acknowledge, "inbox-append": inbox_append,
            "channel-append": channel_append, "kickoff": kickoff, "team-acknowledged-by": team_acknowledged_by,
            "team-acknowledge": team_acknowledge, "promote": promote}[a.verb](a)


if __name__ == "__main__":
    sys.exit(main())

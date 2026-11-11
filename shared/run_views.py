#!/usr/bin/env python3
"""run_views.py — read-only views of one run (a slot), for the CLI.

    python3 run_views.py status --slot DIR --agent A --owner=O [--copy=C] --vault V --unit U [--json]

The CLI (shared/agenti) used to build these views from many small inline
`python3 -c` snippets: one process each for the model, the team marker, the
newest report, state.json and every text line (about 15 starts for one
`status --json`, the call the live feed makes every 2 s). Here each view is one
process, and ruff and the tests can see the code.

Everything the run wrote (state/, reports/) is read through run_files.py's
link-safe functions, never with open() on a slot path (CLAUDE.md, recurring
traps: the run's account can plant links there). The root-owned run-* markers
are plain reads, as the CLI did.

Output is byte-for-byte what the CLI printed (shared/test_cli_golden.py pins
it): compact JSON for the CLI's own objects, Python's default separators for
documents it passed through (state.json), and the CLI's text lines with its
colours (only on a terminal, like its `[[ -t 1 ]]` check).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import run_files

# The CLI's colours (shared/agenti: c_g, c_y; reset c_0), on a terminal only.
_TTY = sys.stdout.isatty()
C_G, C_Y, C_0 = ("\x1b[32m", "\x1b[33m", "\x1b[0m") if _TTY else ("", "", "")


def ok(text: str) -> None:
    print(f"  {C_G}✓{C_0} {text}")


def warn(text: str) -> None:
    print(f"  {C_Y}!{C_0} {text}")


def _marker(slot: Path, name: str) -> str:
    """A root-owned run-* marker's text with every newline removed (the CLI's
    `tr -d '\\n' < file`); "" when it is missing or unreadable."""
    try:
        return (slot / name).read_bytes().decode("utf-8", "surrogateescape").replace("\n", "")
    except OSError:
        return ""


def _json_field(path: Path, key: str) -> str:
    """The CLI's `agenti_json_field <key> < file`: one field of a JSON document,
    "" when the file is unreadable, the field missing or null, or the text is
    not a JSON object."""
    try:
        v = json.loads(path.read_bytes()).get(key)
    except Exception:
        v = None
    return "" if v is None else str(v)


def _slot_bytes(slot: Path, rel: str) -> bytes | None:
    """A file the run wrote, through run_files (no links followed, size-capped);
    None when it cannot be read (the CLI's `_slot_cat … || raw=""`)."""
    try:
        fh, size = run_files.open_in_slot(slot, rel)
        with fh:
            if size > run_files.MAX_READ_BYTES:
                return None
            return fh.read()
    except Exception:
        return None


def state_json(slot: Path) -> dict:
    """state.json as a dict ({} when missing, unreadable or not an object)."""
    raw = _slot_bytes(slot, "state/state.json")
    try:
        d = json.loads(raw if raw is not None else b"")
    except Exception:
        d = {}
    return d if isinstance(d, dict) else {}


def newest_report(slot: Path) -> str:
    """The newest plain reports/*.md, or ""."""
    try:
        rows = run_files.list_regular(slot, "reports", ".md")
        return rows[0]["name"] if rows else ""
    except Exception:
        return ""


def _systemd(unit: str) -> tuple[str, str]:
    """ActiveState and FreezerState in one systemctl call; the CLI's defaults
    (unknown, and n/a for the freezer of a run that is not active)."""
    try:
        out = subprocess.run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "FreezerState"],
                             capture_output=True, text=True).stdout
    except OSError:
        out = ""
    state = frozen = ""
    for line in out.splitlines():
        if line.startswith("ActiveState="):
            state = line[len("ActiveState="):]
        elif line.startswith("FreezerState="):
            frozen = line[len("FreezerState="):]
    state = state or "unknown"
    frozen = frozen or "unknown"
    if state != "active":
        frozen = "n/a"
    return state, frozen


def cmd_status(a) -> int:
    slot = Path(a.slot)
    model = _json_field(slot / "run-config.json", "model")
    state, frozen = _systemd(a.unit)
    target = _marker(slot, "run-target")
    run_name = _marker(slot, "run-name")
    team = _json_field(slot / "run-team", "team")
    last_name = newest_report(slot)
    last = f"{slot}/reports/{last_name}" if last_name else ""
    live = state_json(slot)

    if a.json:
        print('{"agent":%s,"owner":%s,"copy":%s,"name":%s,"vault":%s,"state":%s,"freezer":%s,'
              '"target":%s,"team":%s,"model":%s,"last_report":%s,"live":%s}' % (
                  json.dumps(a.agent), json.dumps(a.owner), json.dumps(a.copy) if a.copy else "null",
                  json.dumps(run_name), json.dumps(a.vault), json.dumps(state), json.dumps(frozen),
                  json.dumps(target), json.dumps(team) if team else "null", json.dumps(model),
                  json.dumps(last), json.dumps(live)))
        return 0

    print(f"{a.agent} — {a.owner}{f' (copy {a.copy})' if a.copy else ''}:")
    if a.vault == "unlocked":
        ok("vault    unlocked")
    elif a.vault == "locked":
        warn("vault    LOCKED — agents cannot run")
    # Why the last run ended (state.py's `reason`): a run the operator stopped
    # exits non-zero on purpose, so systemd says 'failed' though nothing broke.
    ended = ""
    if live:
        try:
            ended = (live.get("reason") or "") if live.get("phase") == "finished" else ""
        except Exception:
            ended = ""
    if state == "active":
        ok(f"run      ACTIVE (freezer: {frozen})")
    elif state == "inactive":
        print("  · run      idle")
    elif state == "failed":
        msg = {"stopped": "ended — stopped by the operator",
               "interrupted": "ended — interrupted by the operator"}.get(ended)
        if msg:
            print(f"  · run      {msg}")
        elif ended == "timeout":
            warn("run      ended — time limit reached (the report says which: working time, or no answer "
                 "to the agent's question within 24 hours)")
        elif ended == "max_turns":
            warn("run      ended — turn cap reached")      # the engagement's ceiling doing its job
        elif ended == "max_budget":
            warn("run      ended — budget cap reached")
        else:
            warn(f"run      FAILED — sudo agenti {a.agent} logs -n 50")
    else:
        print(f"  · run      {state}")
    print(f"  · target   {target or '(none set)'}")
    if model:
        print(f"  · model    {model}")
    if team:
        print(f"  · team     {team} (this run was started by: agenti team {team} start)")
    if live:
        _live_lines(live)
    if last:
        print(f"  · report   {last_name}")
        text = (_slot_bytes(slot, f"reports/{last_name}") or b"").decode("utf-8", "surrogateescape")
        for head in ("**Status:**", "**Cost:**"):
            line = next((x for x in text.rstrip("\n").split("\n") if x.startswith(head)), None)
            if line is not None:
                print("             " + line.replace("**", ""))
    else:
        print("  · report   (none yet)")
    return 0


def _live_lines(st: dict) -> None:
    """The live position (and an open question), as the CLI printed them; a
    malformed field ends the block quietly where it is, like its `|| true`."""
    try:
        phase = st.get("phase", "?")
        turn = st.get("turn", 0)
        findings = st.get("findings_count", 0)
        sid = (st.get("session_id") or "")[:8]
        by = st.get("launched_by")
        extra = (f" session={sid}…" if sid else "") + (f" by={by}" if by else "")
        print(f"  · live     phase={phase} turn={turn} findings={findings}" + extra)
        awaiting = st.get("awaiting_operator") or {}
        question = awaiting.get("question", "")
        if question:
            print(f"  · WAITING ON YOU: {question}")
    except Exception:
        pass


def cmd_findings(a) -> int:
    """The per-turn findings ledger: state.read_findings (link-safe, the END of
    an oversized ledger, a torn line skipped), the last -n entries."""
    import state
    rows = state.read_findings(Path(a.slot) / "state", limit=a.n)
    if a.json:
        print(json.dumps(rows))
        return 0
    if not rows:
        print("  (none — no run has recorded findings here yet)")
    for e in rows:
        mark = "OK" if e.get("verdict") == "ok" else "!!"
        print("  [%s] turn %2s  %-24s %s" % (mark, e.get("turn", "?"), e.get("tool", "?"), e.get("summary", "")))
    return 0


def _report_rows(slot: Path) -> list[dict]:
    """reports/*.md newest first, each with its **Status:** line; [] when the
    folder cannot be listed (the CLI's `|| listing='{"files":[]}'`)."""
    try:
        rows = run_files.list_regular(slot, "reports", ".md")
        for r in rows:
            try:
                fh, _ = run_files.open_in_slot(slot, Path("reports") / r["name"])
                with fh:
                    r["status"] = run_files._status_line(fh)
            except run_files.FilesError:
                r["status"] = ""
        return rows
    except (run_files.FilesError, OSError):
        return []


def _size(n: float) -> str:
    for u in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n:.0f}{u}"
        n /= 1024
    return f"{n:.0f}T"


def cmd_reports(a) -> int:
    rows = _report_rows(Path(a.slot))
    if a.json:
        print(json.dumps({"reports": [{"name": r["name"], "bytes": r["bytes"], "status": r.get("status", "")}
                                      for r in rows]}))
        return 0
    for r in rows:
        print("  %-40s %6s  %s" % (r["name"], _size(r["bytes"]), r.get("status", "")))
    if not rows:
        print("  (none)")
    return 0


def cmd_scans(a) -> int:
    """Everything under scans/, recursively (a passive agent writes
    scans/window-<ts>/<analyzer>/*.log), names escaped: the run chose them."""
    try:
        rows = run_files.walk_regular(Path(a.slot), "scans", (".txt", ".log", ".json", ".pcap"))
    except (run_files.FilesError, OSError) as e:
        sys.stderr.write(f"could not list the scans: {e}\n")
        return 1

    def size(n: float) -> str:
        for u in ("B", "K", "M", "G"):
            if n < 1024 or u == "G":
                return f"{n:.0f}{u}" if u == "B" else f"{n:.1f}{u}"
            n /= 1024
        return ""
    for r in rows:
        print("  %-58s %6s" % (ascii(r["name"])[1:-1], size(r["bytes"])))
    if not rows:
        print("  (none)")
    return 0


def cmd_inbox(a) -> int:
    """What was sent to the run (inbox.jsonl, root-only) and whether the run has
    taken it yet (state/inbox-consumed, which the run writes: read link-safe)."""
    import os
    import time
    slot = Path(a.slot)
    path = slot / "inbox.jsonl"
    entries = []
    if os.path.exists(path):
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    consumed = (_slot_bytes(slot, "state/inbox-consumed") or b"").decode("utf-8", "replace").rstrip("\n")
    last = 0
    try:
        last = int(consumed.strip() or 0)
    except Exception:
        pass
    for e in entries:
        e["delivered"] = e["kind"] == "note" or e["id"] <= last
    shown = entries[-a.n:]
    if a.json:
        print(json.dumps(shown))
    elif not shown:
        print("  (nothing sent to this agent yet)")
    else:
        for e in shown:
            mark = "sent" if e["delivered"] else "PENDING"
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"]))
            print("  #%-3s %s  %-7s %-8s %s" % (e["id"], when, e["kind"], mark, e["author"]))
            print("       %s" % e["body"])
    return 0


def main(argv: list[str] | None = None) -> int:
    # Bytes the CLI printed as they were (a marker that is not UTF-8) go out
    # unchanged, not as an encoding error.
    sys.stdout.reconfigure(errors="surrogateescape")
    ap = argparse.ArgumentParser(prog="run_views.py", allow_abbrev=False, description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="view", required=True)
    s = sub.add_parser("status", allow_abbrev=False, help="the run's state, target, model, report and live position")
    s.add_argument("--slot", required=True)
    s.add_argument("--agent", required=True)
    s.add_argument("--owner", required=True)
    s.add_argument("--copy", default="")
    s.add_argument("--vault", required=True)
    s.add_argument("--unit", required=True)
    s.add_argument("--json", action="store_true")
    for name, about, n_default in (("findings", "the per-turn findings ledger", 20),
                                   ("reports", "the run's reports with their status line", None),
                                   ("scans", "every evidence file under scans/", None),
                                   ("inbox", "what was sent to the run, and whether it has taken it", 50)):
        s = sub.add_parser(name, allow_abbrev=False, help=about)
        s.add_argument("--slot", required=True)
        s.add_argument("--json", action="store_true")
        if n_default:
            s.add_argument("-n", type=int, default=n_default)
    a = ap.parse_args(argv)
    return {"status": cmd_status, "findings": cmd_findings, "reports": cmd_reports,
            "scans": cmd_scans, "inbox": cmd_inbox}[a.view](a)


if __name__ == "__main__":
    sys.exit(main())

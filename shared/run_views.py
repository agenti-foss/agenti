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
    a = ap.parse_args(argv)
    return {"status": cmd_status}[a.view](a)


if __name__ == "__main__":
    sys.exit(main())

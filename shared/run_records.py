#!/usr/bin/env python3
"""run_records.py — the root-owned records the CLI keeps beside a run, written.

    python3 run_records.py history-hide --slot DIR --agent A --by=WHO --group G [--json] -- RUN_ID...

The CLI (shared/agenti) used to plan these writes in an inline Python heredoc,
pick the plan apart with two more `python3 -c` calls, append in bash, then print
with a fourth. Each verb is now one process. The files are the slot's own
root-owned ledgers (hidden.jsonl, acks.jsonl, …: the run can read them and
cannot forge an entry), appended one JSON line per event and handed to
root:<service group> 0640, as the CLI's _root_file did.

Output is byte-for-byte what the CLI printed (shared/test_cli_golden.py).
"""
from __future__ import annotations

import argparse
import grp
import json
import os
import sys
import time
from pathlib import Path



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
    a = ap.parse_args(argv)
    return {"history-hide": history_hide}[a.verb](a)


if __name__ == "__main__":
    sys.exit(main())

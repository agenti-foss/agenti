#!/usr/bin/env python3
"""action_approvals.py — the operator's decision on one action a run proposed
(the exploit agent's modules, carve-out B). `agenti <agent> action-pending |
action-approve | action-reject` shell to it, as root.

The run writes pending-actions.jsonl, so it is untrusted: read link-safe,
bad lines skipped, printed inert. Root writes action-approvals.jsonl (root's
file in root's folder), which the run can only read."""
from __future__ import annotations

import fcntl
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import fsutil
import run_files
from cli_text import JsonAwareArgumentParser, inert

PENDING, DECISIONS = "pending-actions.jsonl", "action-approvals.jsonl"
WAIT_S = 600            # how long a run waits for an answer; an older request can no longer fire
_ID = re.compile(r"[0-9a-f]{4,32}")


class ApprovalError(Exception):
    pass


def _rows(slot: Path, name: str) -> list[dict]:
    try:
        fh, _ = run_files.open_in_slot(slot, name)
    except run_files.FilesError:
        return []
    with fh:
        return fsutil.parse_jsonl(fh.read(run_files.MAX_READ_BYTES).decode("utf-8", "replace"))


def options_hash(module, options) -> str:
    """What an approval is bound to: exactly this module with these options. The run
    writes the hash beside its request, root and the runner compute it themselves
    (a declared one let an approval stand for another action: audit run 4, F15)."""
    return hashlib.sha256(json.dumps({"module": module, "options": options}, sort_keys=True).encode()).hexdigest()


def _requests(slot: Path) -> list[dict]:
    """The run's requests that can be decided: a proper id used once, options that
    are a table, a hash that fits them, and still waited for."""
    rows, seen = _rows(slot, PENDING), {}
    for r in rows:
        seen[str(r.get("request_id"))] = seen.get(str(r.get("request_id")), 0) + 1
    return [r for r in rows if _ID.fullmatch(str(r.get("request_id"))) and seen[r["request_id"]] == 1
            and isinstance(r.get("options"), dict) and r.get("options_hash") == options_hash(r.get("module"), r["options"])
            and not _too_old(r)]


def _too_old(r: dict) -> bool:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(r.get("proposed_at"))).total_seconds() > WAIT_S
    except (TypeError, ValueError):
        return True


def _summary(r: dict) -> str:
    return str(r.get("plain_summary") or f"Run {r.get('module', '?')} with options {r.get('options', {})}.")


def pending(base: Path, live: set[str], user: str = "") -> list[dict]:
    """The undecided requests of the runs going now (`live`: their slots): a
    finished run's request can never fire."""
    out = []
    for slot in sorted(base.iterdir()):
        if slot.name not in live or slot.is_symlink() or not slot.is_dir() \
                or (user and slot.name.split(".")[0] != user):
            continue
        decided = {str(d.get("request_id")) for d in _rows(slot, DECISIONS)}
        out += [{**r, "slot": slot.name} for r in _requests(slot) if r["request_id"] not in decided]
    return out


def find(slot: Path, agent: str, request_id: str) -> dict:
    """The undecided request with this id."""
    for d in _rows(slot, DECISIONS):           # decided: saying so helps more than "no such request"
        if d.get("request_id") == request_id:
            st = d.get("status", "decided")
            raise ApprovalError(f"request '{request_id}' was already {st} by {d.get(f'{st}_by', '?')}; "
                                "a decision cannot be changed")
    for r in _requests(slot):
        if r["request_id"] == request_id:
            return r
    raise ApprovalError(f"No pending request with id '{request_id}' (decided, no longer waited for, or its record does "
                        f"not add up). List them: sudo agenti {agent} action-pending")


def decide(slot: Path, agent: str, request_id: str, verb: str, *, by: str, via: str, reason: str = "",
           shown: str = "") -> dict:
    """Record the decision. `shown`: the hash of what the person saw (its first 12
    characters or more); the request must still be exactly that one."""
    with open(slot / DECISIONS, "a", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)              # two answers at once: the first one counts
        return _decide(slot, agent, request_id, verb, fh, by=by, via=via, reason=reason, shown=shown)


def _decide(slot, agent, request_id, verb, fh, *, by, via, reason, shown) -> dict:
    request = find(slot, agent, request_id)
    if len(shown) < 12 or not request["options_hash"].startswith(shown):
        raise ApprovalError(f"request '{request_id}' changed while it was being decided; nothing was recorded. Look at it again.")
    done = "approved" if verb == "approve" else "rejected"
    record = {"request_id": request_id, "options_hash": request["options_hash"], "module": request.get("module", ""),
              **({"options": request.get("options", {})} if verb == "approve" else {}),
              "plain_summary": _summary(request), "status": done, f"{done}_by": by, f"{done}_via": via,
              f"{done}_at": datetime.now(timezone.utc).isoformat(),
              **({"reason": reason} if verb == "reject" else {})}
    fh.write(json.dumps(record) + "\n")
    return {"ok": True, "request_id": request_id, f"{done}_by": by, "plain_summary": record["plain_summary"]}


def print_pending(rows: list[dict], agent: str) -> None:
    if not rows:
        print(f"No pending exploit approval requests for {agent}.")
    for r in rows:
        rid, owner, options = r["request_id"], r["slot"].split(".")[0], r.get("options")
        print(f"APPROVE THIS? {inert(_summary(r))}\n")
        for label, value in (("request_id", rid), ("slot", r["slot"]), ("module", inert(r.get("module", "?"))),
                             ("proposed", inert(r.get("proposed_at", "?"))[:19]), ("reason", inert(r.get("reason", "?")))):
            print(f"{label:<11}: {value}")
        if options and isinstance(options, dict):
            print("options    :")
            for k, v in options.items():
                print(f"  {inert(k)} = {inert(v)}")
        print(f"\n  approve: sudo agenti {agent} action-approve {rid} --owner {owner} --hash={r['options_hash'][:12]}")
        print(f"  reject:  sudo agenti {agent} action-reject  {rid} --owner {owner} --reason \"<why>\"\n")


def main(argv=None) -> int:
    p = JsonAwareArgumentParser(prog="action_approvals.py", description=__doc__, allow_abbrev=False)
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("pending", allow_abbrev=False, help="the undecided requests of the runs going now")
    q.add_argument("--base", required=True, type=Path)
    q.add_argument("--live", default="", help="the slots of the runs going now, separated by spaces")
    q.add_argument("--user", default="")
    q.add_argument("--json", action="store_true")
    h = sub.add_parser("hash", allow_abbrev=False, help="the options hash of one request, for its approval grant")
    w = sub.add_parser("show", allow_abbrev=False, help="one request, as a person reads it")
    d = sub.add_parser("decide", allow_abbrev=False, help="record one decision")
    d.add_argument("--verb", required=True, choices=("approve", "reject"))
    d.add_argument("--by", required=True)
    d.add_argument("--via", required=True)
    d.add_argument("--reason", default="")
    d.add_argument("--shown", required=True, help="the hash of the request the person saw")
    for s in (h, w, d):
        s.add_argument("--slot", required=True, type=Path)
        s.add_argument("--request", required=True)
    for s in (q, h, w, d):
        s.add_argument("--agent", required=True)
    a = p.parse_args(argv)
    try:
        if a.cmd == "pending":
            rows = pending(a.base, set(a.live.split()), a.user)
            print(json.dumps(rows, indent=2)) if a.json else print_pending(rows, a.agent)
        elif a.cmd == "hash":
            print(find(a.slot, a.agent, a.request)["options_hash"])
        elif a.cmd == "show":
            print_pending([{**find(a.slot, a.agent, a.request), "slot": a.slot.name}], a.agent)
        else:
            print(json.dumps(decide(a.slot, a.agent, a.request, a.verb, by=a.by, via=a.via, reason=a.reason,
                                    shown=a.shown)))
    except ApprovalError as e:
        print(json.dumps({"error": str(e)}))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

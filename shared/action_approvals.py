#!/usr/bin/env python3
"""action_approvals.py — the operator's decision on one action a run proposed
(the exploit agent's modules, carve-out B). `agenti <agent> action-pending |
action-approve | action-reject` shell to it, as root.

The run writes pending-actions.jsonl, so it is untrusted: read link-safe,
bad lines skipped, printed inert. Root writes action-approvals.jsonl (root's
file in root's folder), which the run can only read."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import fsutil
import run_files
from cli_text import JsonAwareArgumentParser, inert

PENDING, DECISIONS = "pending-actions.jsonl", "action-approvals.jsonl"


class ApprovalError(Exception):
    pass


def _rows(slot: Path, name: str) -> list[dict]:
    try:
        fh, _ = run_files.open_in_slot(slot, name)
    except run_files.FilesError:
        return []
    with fh:
        return fsutil.parse_jsonl(fh.read(run_files.MAX_READ_BYTES).decode("utf-8", "replace"))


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
        out += [{**r, "slot": slot.name} for r in _rows(slot, PENDING) if str(r.get("request_id")) not in decided]
    return out


def find(slot: Path, agent: str, request_id: str) -> dict:
    """The request as the run last wrote it."""
    hits = [r for r in _rows(slot, PENDING) if r.get("request_id") == request_id]
    if not hits:
        raise ApprovalError(f"No pending request with id '{request_id}'. List them: sudo agenti {agent} action-pending")
    return hits[-1]


def decide(slot: Path, agent: str, request_id: str, verb: str, *, by: str, via: str, reason: str = "",
           options_hash: str | None = None) -> dict:
    """Record the decision. `options_hash`: what the person authenticated for
    (the web's grant); the request must still be exactly that one."""
    request = find(slot, agent, request_id)
    if options_hash is not None and request.get("options_hash") != options_hash:
        raise ApprovalError(f"request '{request_id}' changed while it was being decided; nothing was recorded. Look at it again.")
    # One decision per request: the runner honours the first one on record, so a
    # second would be reported as done and never take effect.
    for d in _rows(slot, DECISIONS):
        if d.get("request_id") == request_id:
            st = d.get("status", "decided")
            raise ApprovalError(f"request '{request_id}' was already {st} by {d.get(f'{st}_by', '?')}; "
                                "a decision cannot be changed")
    done = "approved" if verb == "approve" else "rejected"
    record = {"request_id": request_id, "options_hash": request.get("options_hash", ""), "module": request.get("module", ""),
              **({"options": request.get("options", {})} if verb == "approve" else {}),
              "plain_summary": _summary(request), "status": done, f"{done}_by": by, f"{done}_via": via,
              f"{done}_at": datetime.now(timezone.utc).isoformat(),
              **({"reason": reason} if verb == "reject" else {})}
    with open(slot / DECISIONS, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    return {"ok": True, "request_id": request_id, f"{done}_by": by, "plain_summary": record["plain_summary"]}


def print_pending(rows: list[dict], agent: str) -> None:
    if not rows:
        print(f"No pending exploit approval requests for {agent}.")
    for r in rows:
        rid, owner, options = inert(r.get("request_id", "?")), r["slot"].split(".")[0], r.get("options")
        print(f"APPROVE THIS? {inert(_summary(r))}\n")
        for label, value in (("request_id", rid), ("slot", r["slot"]), ("module", inert(r.get("module", "?"))),
                             ("proposed", inert(r.get("proposed_at", "?"))[:19]), ("reason", inert(r.get("reason", "?")))):
            print(f"{label:<11}: {value}")
        if options and isinstance(options, dict):
            print("options    :")
            for k, v in options.items():
                print(f"  {inert(k)} = {inert(v)}")
        print(f"\n  approve: sudo agenti {agent} action-approve {rid} --owner {owner}")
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
    d = sub.add_parser("decide", allow_abbrev=False, help="record one decision")
    d.add_argument("--verb", required=True, choices=("approve", "reject"))
    d.add_argument("--by", required=True)
    d.add_argument("--via", required=True)
    d.add_argument("--reason", default="")
    d.add_argument("--options-hash", default=None)
    for s in (h, d):
        s.add_argument("--slot", required=True, type=Path)
        s.add_argument("--request", required=True)
    for s in (q, h, d):
        s.add_argument("--agent", required=True)
    a = p.parse_args(argv)
    try:
        if a.cmd == "pending":
            rows = pending(a.base, set(a.live.split()), a.user)
            print(json.dumps(rows, indent=2)) if a.json else print_pending(rows, a.agent)
        elif a.cmd == "hash":
            print(find(a.slot, a.agent, a.request).get("options_hash") or "")
        else:
            print(json.dumps(decide(a.slot, a.agent, a.request, a.verb, by=a.by, via=a.via, reason=a.reason,
                                    options_hash=a.options_hash)))
    except ApprovalError as e:
        print(json.dumps({"error": str(e)}))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

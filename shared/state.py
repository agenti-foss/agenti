"""
state.py — durable live status + per-turn findings.

What this is NOT: a reimplementation of Claude Agent SDK session persistence.
The SDK already saves the full conversation transcript to disk and supports
resuming it by session ID (see the SDK's sessions docs) — duplicating that
here would be speculative, unproven-need code. This module exists for what
the SDK does NOT give you:

  1. A place `status --json` can read "where is this run right now, what has
     it found so far" WITHOUT the process needing to still be alive, and
     without parsing raw stdout logs or the SDK's own transcript format
     (whose entry format is explicitly internal and can change between SDK
     releases — don't parse it directly, which is exactly why this module
     writes its own small, stable-shaped files instead).
  2. A durable findings ledger that survives past a single run, so pause/
     resume and crash recovery have something better than "freeze the OS
     process and hope" to fall back to — a future resume can summarize
     prior findings into the next prompt even when true SDK session
     continuity isn't available.

Two files per run directory (mirrors the existing scans/ + reports/ split —
this is neither raw tool output nor the final write-up, it's the live
record of what happened as it happened):

    state.json      current snapshot — phase, session_id, turn, target,
                     timestamps. Overwritten each update (atomic write, so a
                     crash mid-write never leaves a half-written file behind
                     — the reader always sees either the old or new value,
                     never a torn one).
    findings.jsonl   append-only ledger, one JSON object per tool call.
                     Never rewritten, so a crash loses at most the one
                     in-flight entry, never prior ones.

    history.jsonl    append-only, one JSON object per FINISHED run (written by
                     finished()). state.json only ever describes the current
                     or most recent run — start() overwrites it and truncates
                     findings.jsonl — so this is the structured record of
                     every run the agent has done, with its status and count
                     (the GUI's Task History). A run that is stopped and resumed
                     produces more than one line with the same run_id;
                     read_history() folds them, last line wins.

Written to `profile.data_root / "state"`, beside scans/ and reports/.

Terminal `status` vocabulary (what finished() is given, and what every
reader should expect): "completed", "incomplete", "failed", and trafficmon's
"no data" (a capture window that saw nothing — a real outcome, not a
failure). `reason`, new alongside history.jsonl, says WHY a run ended when
the status alone can't: "stopped" (operator stop), "interrupted" (operator
interrupt — abort the in-flight tool call, then end), "timeout" (wall-clock
backstop), "max_turns"/"max_budget" (the engagement's own configured turn
or budget ceiling was reached with no operator or exception involved —
agent_runtime.resource_cap_reason(); status is
"incomplete" here, same bucket as "interrupted", never "failed" — a cap
doing its job is not a crash), "error" (an unexpected exception), or None
for a natural end. "canceled" vs "paused" in a task-history view are
readings of this field, not statuses of their own.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import fsutil
import redaction

STATE_FILENAME = "state.json"
FINDINGS_FILENAME = "findings.jsonl"
HISTORY_FILENAME = "history.jsonl"
ACKS_FILENAME = "acks.jsonl"   # lives in the AGENT dir (root-owned), not state/
HIDDEN_FILENAME = "hidden.jsonl"   # same dir/ownership shape as acks.jsonl

# The fields history.jsonl carries over from state.json for each finished
# run. Deliberately a fixed list rather than "everything": the history file
# is read whole by the GUI, and a future field added to the live snapshot
# should not silently start bloating every history line.
_HISTORY_FIELDS = ("run_id", "session_id", "engagement_id", "target", "profile",
                   "launched_by", "launched_via", "turn", "findings_count",
                   "started", "resume_count", "report")


def _atomic_write(path: Path, text: str) -> None:
    """Write-then-rename: POSIX rename() is atomic, so a reader never sees a
    partially-written file, and a crash mid-write leaves the PREVIOUS good
    state.json in place rather than a truncated one."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def inbox_summary(entry: dict) -> str:
    """An operator's entry as the ledger words it; a report finds it there again."""
    return f"[{entry.get('author', '?')} via {entry.get('via', '?')}] {entry.get('body', '')}"


@dataclass
class StateStore:
    """One instance per run. Call record_* as the run progresses. Every
    write is a full snapshot to state.json (small — a handful of fields —
    so rewriting it each time costs nothing) plus, for findings, one
    appended line to findings.jsonl."""

    state_dir: Path

    def __post_init__(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._state_path = self.state_dir / STATE_FILENAME
        self._findings_path = self.state_dir / FINDINGS_FILENAME
        self._history_path = self.state_dir / HISTORY_FILENAME
        # Readable in-memory after start()/resume().
        self.run_id: str | None = None

    def start(self, *, engagement_id: str, target: str, profile_name: str,
              launched_by: str = "unknown", launched_via: str = "cli") -> None:
        """Call once, before the SDK client connects. There is no session_id
        yet — session_started() fills it in once the SDK's own init message
        arrives. `launched_by` is attribution — the human
        identity the CLI captured (from $SUDO_USER) when it wrote
        run-launched-by, which the caller reads and passes through here;
        state.py has no notion of "who" beyond the string it's given.
        `launched_via` records whether that identity came from a terminal
        ("cli") or an authenticated API principal ("api") — kept separate so an
        audit can distinguish the two rather than inferring it from a name."""
        now = time.time()
        # Our own id for this run, minted here rather than borrowed from the
        # SDK's session_id: that one only exists once the SDK's own init
        # message arrives, and a run that fails before then still needs a
        # handle for history.jsonl and for `acknowledge` to point at.
        # Preserved across resume(), because a resumed run is the same run
        # continuing (see resume()'s own docstring).
        self.run_id = uuid.uuid4().hex[:12]
        self._write({
            "phase": "starting",
            "run_id": self.run_id,
            "session_id": None,
            "engagement_id": engagement_id,
            "target": target,
            "profile": profile_name,
            "launched_by": launched_by,
            "launched_via": launched_via,
            "turn": 0,
            "findings_count": 0,
            "started": now,
            "updated": now,
        })
        # Fresh run: previous run's findings must not bleed into this one's
        # count/status. Truncate, don't append-forever.
        self._findings_path.write_text("")

    def resume(self, *, session_id: str, launched_by: str = "unknown",
               launched_via: str = "cli") -> bool:
        """Continue an existing run instead of starting a new one.

        The difference from start() that matters: start() TRUNCATES
        findings.jsonl, because a fresh run's count must not inherit the last
        one's. A resume is the same run continuing, so the ledger is APPENDED
        to and turn/findings_count/started are preserved — otherwise resuming
        would silently erase everything the run had already found, which is
        precisely the record a resumed run most needs to keep.

        Returns False if there is no prior state to continue, so the caller can
        fall back to a normal start rather than proceeding with an empty
        snapshot."""
        st = self._read()
        if not st:
            return False
        now = time.time()
        st.update({
            "phase": "running",
            "session_id": session_id,
            "resumed_from": session_id,
            "resume_count": int(st.get("resume_count", 0)) + 1,
            "launched_by": launched_by,
            "launched_via": launched_via,
            "updated": now,
        })
        # A run recorded before run_id existed can still be resumed; give it
        # one now so its eventual history line has a handle like every other.
        st.setdefault("run_id", uuid.uuid4().hex[:12])
        # It is running again: the old end is stale, and so is a question nobody
        # answered. Kept, it held every message back until the end of the turn
        # (audit run 4); the resume text names it instead.
        for old in ("status", "reason", "ended", "awaiting_operator"):
            st.pop(old, None)
        self._write(st)
        self.run_id = st["run_id"]
        return True

    def session_started(self, session_id: str) -> None:
        """Call once the SDK's SystemMessage(subtype='init') arrives —
        that's the first point a session_id exists to persist."""
        st = self._read()
        st["session_id"] = session_id
        st["phase"] = "running"
        st["updated"] = time.time()
        self._write(st)

    def record_event(self, *, turn: int, tool: str, verdict: str, summary: str) -> None:
        """One line of the run's ledger, in order: what the agent said
        (tool="agent:says", verdict="text"), what it is about to call
        (verdict="call", summary=the arguments), what came back (verdict ok,
        denied or error), a finding it recorded (tool="agent:finding",
        verdict=its severity). These make the console read like a terminal.
        `summary` should be short and free of secrets/raw output — this file is
        meant to be cheap to read entirely, not a second copy of scans/, where
        the full tool output already lives."""
        entry = {
            "turn": turn,
            "tool": tool,
            "verdict": verdict,
            "summary": summary,
            "ts": time.time(),
        }
        with self._findings_path.open("a") as f:
            f.write(json.dumps(redaction.redact_obj(entry)) + "\n")
        self._update(turn=turn)

    def set_findings(self, by_severity: dict[str, int]) -> None:
        """How many findings the agent has recorded (run_report.py), which is
        what the dashboard shows, and how many of each severity."""
        self._update(findings_count=sum(by_severity.values()), severities=dict(by_severity))

    def set_subagents(self, rows: list[dict]) -> None:
        """The run's subagents, as subagents.py lists them; none, no field."""
        if rows or "subagents" in self._read():
            self._update(subagents=rows)

    def subagents(self) -> list[dict]:
        return subagent_rows(self._read())

    def turn(self) -> int:
        return int(self._read().get("turn") or 0)

    def _update(self, **fields: Any) -> None:
        st = self._read()
        st.update(fields, updated=time.time())
        self._write(st)

    def record_inbox(self, *, turn: int, entry: dict) -> None:
        """Put an operator note/message into the SAME ledger as tool calls, so
        the timeline reads in order: what the agent did, what it was told, what
        it did next. A separate stream would force every reader — including the
        GUI — to merge two files by timestamp and get it subtly wrong."""
        kind = entry.get("kind", "note")
        self.record_event(
            turn=turn,
            tool=f"operator:{kind}",
            verdict="received",
            summary=inbox_summary(entry))

    def set_awaiting_operator(self, question: str) -> None:
        """Mark this run as blocked on a question only the human operator can
        answer — a self-initiated capability (the `ask_operator` tool,
        agent_runtime.py), distinct from the operator's own unilateral
        pause/resume. One more field on the same live snapshot, so
        `status --json`/the GUI need no new endpoint to see it — the pump
        loop stops issuing further model turns while this is set (see
        agent_runtime.pump_channels), and only clears it once a reply
        actually arrives."""
        st = self._read()
        st["awaiting_operator"] = {"question": question, "asked_at": time.time()}
        st["updated"] = time.time()
        self._write(st)

    def clear_awaiting_operator(self) -> None:
        st = self._read()
        if "awaiting_operator" in st:
            del st["awaiting_operator"]
            st["updated"] = time.time()
            self._write(st)

    def read_awaiting_operator(self) -> str | None:
        """The pending question, or None. A plain read of the live snapshot —
        kept as a method (not just read_live_status() below) so the SAME
        process that just called set_awaiting_operator() can poll its own
        state without re-instantiating a StateStore."""
        return (self._read().get("awaiting_operator") or {}).get("question")

    def finished(self, *, status: str, reason: str | None = None,
                 report: str | None = None) -> None:
        """Terminal snapshot PLUS one appended line to history.jsonl.

        `report` is the file name (not path) of the report this run wrote,
        so a history row can be opened as its own report rather than "the
        latest one" — which, after any later run, is somebody else's.

        `status` is the outcome (see the module docstring for the
        vocabulary); `reason` is why it ended, when that isn't obvious from
        the status alone — "stopped"/"interrupted"/"timeout"/"max_turns"/
        "max_budget"/"error", or None for a natural end. The GUI's task
        history sorts on this: an
        operator-stopped run and a crashed run are both "incomplete"-or-
        "failed" to the report but very different things to the person
        deciding what to do next."""
        now = time.time()
        st = self._read()
        st["phase"] = "finished"
        st["status"] = status
        st["reason"] = reason
        st["ended"] = now
        st["updated"] = now
        if report:
            st["report"] = report
        self._write(st)
        # One line per finished run. Append-only, like findings.jsonl, and
        # for the same reason: a crash mid-write loses at most this line,
        # never the ones before it. A resumed run appends a second line with
        # the same run_id; read_history() keeps the last.
        line = {k: st.get(k) for k in _HISTORY_FIELDS}
        line.update({"status": status, "reason": reason, "ended": now})
        try:
            with self._history_path.open("a") as f:
                f.write(json.dumps(redaction.redact_obj(line)) + "\n")
        except OSError:
            pass  # observability, never a reason to fail the run's own exit path

    def _write(self, fields: dict[str, Any]) -> None:
        _atomic_write(self._state_path, json.dumps(redaction.redact_obj(fields), indent=2))

    def _read(self) -> dict[str, Any]:
        try:
            return json.loads(self._state_path.read_text())
        except (OSError, json.JSONDecodeError):
            return {}


def _slot_text(base: Path, rel: str, tail: bool = False) -> str | None:
    """A run writes these files, and root reads them (status, dashboard,
    history, acknowledge, resume): read through run_files.open_in_slot, a
    descriptor walk from `base` that never follows a link and opens only a
    plain, singly-linked file without blocking (audit run 2; run 1 F16). Any
    refusal reads as "no data". At most run_files.MAX_READ_BYTES: the start
    of the file, or with `tail` (an append-only ledger) its end, from the
    first whole line."""
    import run_files
    try:
        fh, size = run_files.open_in_slot(base, rel)
    except run_files.FilesError:
        return None
    with fh:
        cut = tail and size > run_files.MAX_READ_BYTES
        if cut:
            fh.seek(size - run_files.MAX_READ_BYTES)
        data = fh.read(run_files.MAX_READ_BYTES)
    if cut:
        data = data.split(b"\n", 1)[-1]
    return data.decode("utf-8", errors="replace")


def _state_text(state_dir: Path, name: str, tail: bool = False) -> str | None:
    return _slot_text(state_dir.parent, f"{state_dir.name}/{name}", tail)


def read_live_status(state_dir: Path) -> dict[str, Any] | None:
    """Read-only, for `status --json` — no SDK, no running process required.
    Returns None if no run has ever recorded state in this directory (a
    fresh deploy, or an agent pre-dating this feature)."""
    raw = _state_text(state_dir, STATE_FILENAME)
    try:
        d = json.loads(raw) if raw else None
    except (ValueError, RecursionError):         # a run writes state.json (run 3, F63)
        return None
    return d if isinstance(d, dict) else None


def read_findings(state_dir: Path, limit: int | None = None) -> list[dict[str, Any]]:
    """Read-only. `limit` returns only the most recent N entries — a status
    view wants "what just happened," not the full history of a long run."""
    # One corrupt line (a torn write from a crash mid-append) or a bare `1` (valid
    # JSON; a run writes this file) must not lose every entry before it.
    return fsutil.parse_jsonl(_state_text(state_dir, FINDINGS_FILENAME, tail=True) or "", tail=limit)


def subagent_rows(live: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The run's subagents in a live status (subagents.Pool writes them)."""
    rows = (live or {}).get("subagents")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def read_subagent_findings(slot: Path, sub_id: str, limit: int | None = None) -> list[dict[str, Any]]:
    """One subagent's own ledger (subagents.py). `sub_id` is checked by the
    CLI; the walk starts at the slot, so nothing a run planted is followed."""
    return fsutil.parse_jsonl(_slot_text(Path(slot), f"state/subagents/{sub_id}/{FINDINGS_FILENAME}", tail=True) or "",
                              tail=limit)


def read_recent_activity(state_dir: Path, scan: int = 150, cap: int = 60) -> list[dict[str, Any]]:
    """What a dashboard card shows: the agent's LAST message, the steps it ran
    just before saying it, and anything it has done since. Everything older is
    left out — the card reads like the tail of the agent page's console, not a
    log. The boundary is the message (or operator input / question) before the
    last message. Falls back to the last few rows when the run has not spoken."""
    rows = read_findings(state_dir, limit=scan)
    boundary = ("agent:says", "ask_operator")

    def is_break(r: dict[str, Any]) -> bool:
        t = str(r.get("tool") or "")
        return t in boundary or t.startswith("operator:")

    last = next((i for i in range(len(rows) - 1, -1, -1) if rows[i].get("tool") == "agent:says"), None)
    if last is None:
        return rows[-5:]
    start = 0
    for i in range(last - 1, -1, -1):
        if is_break(rows[i]):
            start = i + 1
            break
    return rows[start:][-cap:]


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return fsutil.parse_jsonl(_slot_text(path.parent.parent, f"{path.parent.name}/{path.name}") or "")


def fold_history(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per run_id, the LAST line for it winning (a stop-then-resume
    writes two), most recently ended first. Lines with no run_id (pre-dating
    the field) are kept as their own entries rather than dropped — losing a
    run from the history because it predates a schema change would be the
    quiet kind of data loss this module exists to avoid."""
    by_id: dict[str, dict[str, Any]] = {}
    orphans: list[dict[str, Any]] = []
    for e in lines:
        e = _display_safe(e)
        if e is None:
            continue
        rid = e.get("run_id")
        if rid:
            by_id[rid] = e
        else:
            orphans.append(e)
    merged = list(by_id.values()) + orphans
    merged.sort(key=lambda e: fsutil.safe_number(e.get("ended")), reverse=True)
    return merged


# Fields a history view prints or compares. A run writes history.jsonl, so a
# row with a list for run_id or "soon" for ended once broke its owner's whole
# dashboard and Task History (audit run 3, F63).
_NUMBER_FIELDS = ("started", "ended", "turn", "findings_count", "resume_count")
_TEXT_FIELDS = ("status", "reason", "target", "engagement_id", "profile", "report",
                "launched_by", "launched_via", "session_id")


def _display_safe(e: dict[str, Any]) -> dict[str, Any] | None:
    """A history row every reader can use, or None to drop it: run_id must be
    text when present, numbers become numbers (0 when they are not), and text
    fields become text."""
    rid = e.get("run_id")
    if rid is not None and not isinstance(rid, str):
        return None
    e = dict(e)
    for k in _NUMBER_FIELDS:
        v = e.get(k)
        if v is not None and fsutil.safe_number(v) != v:      # not a usable number: 0
            e[k] = 0
    for k in _TEXT_FIELDS:
        v = e.get(k)
        if v is not None and not isinstance(v, str):
            e[k] = str(v)[:500]
    return e


def read_history(state_dir: Path) -> list[dict[str, Any]]:
    """Read-only, for `history --json`. Folded (see fold_history)."""
    return fold_history(_read_jsonl(state_dir / HISTORY_FILENAME))


def read_acks(agent_dir: Path) -> list[dict[str, Any]]:
    """acks.jsonl is written by the CLI as root — the agent can read it and
    cannot forge one, the same shape as inbox.jsonl. One
    line per acknowledgment: {"run_id", "by", "via", "ts"}."""
    return _read_jsonl(agent_dir / ACKS_FILENAME)


def _first_by_run(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The FIRST row for each run_id: "who did it" names whoever actually did,
    not whoever clicked last."""
    first: dict[str, dict[str, Any]] = {}
    for r in rows:
        rid = r.get("run_id")
        if rid and rid not in first:
            first[rid] = r
    return first


def merge_acks(history: list[dict[str, Any]],
               acks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Annotate each history entry with acknowledged / acknowledged_by /
    acknowledged_at. The FIRST ack for a run_id wins (_first_by_run)."""
    first = _first_by_run(acks)
    out = []
    for e in history:
        e = dict(e)
        a = first.get(e.get("run_id") or "")
        e["acknowledged"] = a is not None
        e["acknowledged_by"] = a.get("by") if a else None
        e["acknowledged_at"] = a.get("ts") if a else None
        out.append(e)
    return out


def read_hidden(agent_dir: Path) -> list[dict[str, Any]]:
    """hidden.jsonl is written by the CLI as root — the agent can read it and
    cannot forge one, the identical shape to acks.jsonl (a soft delete for
    Task History). One line per hide
    event: {"run_id", "by", "ts"}. This is a DISPLAY filter, never a record:
    history.jsonl, the findings ledger, reports and the audit log are never
    touched by hiding a row — see apply_hidden()."""
    return _read_jsonl(agent_dir / HIDDEN_FILENAME)


def apply_hidden(history: list[dict[str, Any]], hidden: list[dict[str, Any]], *,
                 include_hidden: bool = False) -> list[dict[str, Any]]:
    """Fold hidden.jsonl into a history list. Default (include_hidden=False,
    what `history` shows without --all): hidden rows are dropped entirely —
    a GUI operator who hid a run should not see it come back. With
    include_hidden=True (`history --all`): every row is kept, and a hidden
    one gains hidden / hidden_by / hidden_at fields, so an admin auditing
    what was hidden can see who did it and when. The FIRST hide for a
    run_id wins (_first_by_run). Rows are copied, never changed in place, and
    with include_hidden every row carries the three fields (one shape for
    the GUI)."""
    first = _first_by_run(hidden)
    out = []
    for e in history:
        h = first.get(e.get("run_id") or "")
        if h is not None and not include_hidden:
            continue
        if include_hidden:
            e = {**e, "hidden": h is not None, "hidden_by": h.get("by") if h else None,
                 "hidden_at": h.get("ts") if h else None}
        out.append(e)
    return out

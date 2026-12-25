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
import re
import subprocess
import sys
from pathlib import Path

import cli_text
import run_files
from cli_text import inert as _i, ok, warn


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


def status_obj(slot: Path, agent: str, owner: str, copy: str, vault: str, unit: str) -> dict:
    """One run's status, the `status --json` object, keys in the CLI's order."""
    state, frozen = _systemd(unit)
    last_name = newest_report(slot)
    team = _json_field(slot / "run-team", "team")
    return {"agent": agent, "owner": owner, "copy": copy or None, "name": _marker(slot, "run-name"),
            "vault": vault, "state": state, "freezer": frozen, "target": _marker(slot, "run-target"),
            "team": team or None, "model": _json_field(slot / "run-config.json", "model"),
            "last_report": f"{slot}/reports/{last_name}" if last_name else "", "live": state_json(slot)}


def cmd_status(a) -> int:
    slot = Path(a.slot)
    st = status_obj(slot, a.agent, a.owner, a.copy, a.vault, a.unit)
    if a.json:
        # The CLI's compact object around the run's state.json as json.dumps gives it.
        print("{" + ",".join(f"{json.dumps(k)}:{json.dumps(v)}" for k, v in st.items()) + "}")
        return 0
    model, state, frozen, target, team = st["model"], st["state"], st["freezer"], st["target"], st["team"] or ""
    live, last = st["live"], st["last_report"]
    last_name = last.rsplit("/", 1)[-1] if last else ""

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
    print(f"  · target   {_i(target) if target else '(none set)'}")
    if model:
        print(f"  · model    {_i(model)}")
    if team:
        print(f"  · team     {_i(team)} (this run was started by: agenti team {_i(team)} start)")
    if live:
        _live_lines(live)
    if last:
        print(f"  · report   {_i(last_name)}")
        text = (_slot_bytes(slot, f"reports/{last_name}") or b"").decode("utf-8", "surrogateescape")
        for head in ("**Status:**", "**Cost:**"):
            line = next((x for x in text.rstrip("\n").split("\n") if x.startswith(head)), None)
            if line is not None:
                print("             " + _i(line.replace("**", "")))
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
        extra = (f" session={_i(sid)}…" if sid else "") + (f" by={_i(by)}" if by else "")
        print(f"  · live     phase={_i(phase)} turn={_i(turn)} findings={_i(findings)}" + extra)
        import state
        for s in state.subagent_rows(st)[:20]:
            print(f"  · {_i(s.get('id', '?')):8} {_i(s.get('status', '?'))} on {_i(s.get('target', '?'))}"
                  f"{', ' + _i(s['label']) if s.get('label') else ''}"
                  f" (step {_i(s.get('turn', 0))}, findings={_i(s.get('findings', 0))})")
        awaiting = st.get("awaiting_operator") or {}
        question = awaiting.get("question", "")
        if question:
            print(f"  · WAITING ON YOU: {_i(question)}")
    except Exception:
        pass


def _newer(rows: list, since: float) -> list:
    """The rows recorded after `since` (the live feed asks only for what it has not seen)."""
    if not since:
        return rows
    import fsutil
    return [e for e in rows if isinstance(e, dict) and fsutil.safe_number(e.get("ts")) > since]


def _ledger(a) -> list:
    """The run's ledger, or one subagent's (--subagent), its last -n entries."""
    import state
    if a.subagent:
        return state.read_subagent_findings(Path(a.slot), a.subagent, limit=a.n)
    return state.read_findings(Path(a.slot) / "state", limit=a.n)


def cmd_findings(a) -> int:
    """The per-turn findings ledger: state.read_findings (link-safe, the END of
    an oversized ledger, a torn line skipped), the last -n entries."""
    rows = _newer(_ledger(a), a.since)
    if a.json:
        print(json.dumps(rows))
        return 0
    if not rows:
        print("  (none — no run has recorded findings here yet)")
    for e in rows:
        mark = "OK" if e.get("verdict") == "ok" else "!!"
        print("  [%s] turn %2s  %-24s %s" % (mark, _i(e.get("turn", "?")), _i(e.get("tool", "?")), _i(e.get("summary", ""))))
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
        print("  %-40s %6s  %s" % (_i(r["name"]), _size(r["bytes"]), _i(r.get("status", ""))))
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
            print("  #%-3s %s  %-7s %-8s %s" % (_i(e["id"]), when, _i(e["kind"]), mark, _i(e["author"])))
            print("       %s" % _i(e["body"]))
    return 0


def cmd_dashboard(owner: str, root: str, as_json: str, vault: str, slot_items: list[str]) -> int:
    """The dashboard: the owner's runs (the agent/slot items the CLI listed, in
    its order, with their unit states in $AGENTI_UNIT_STATES), teams, storage,
    keys and providers. Moved from the CLI's heredoc unchanged."""
    import os

    import state as st
    units = {}
    for block in os.environ.get("AGENTI_UNIT_STATES", "").split("\n\n"):
        kv = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if kv.get("Id"):
            units[kv["Id"]] = kv

    def read(path):
        try:
            return Path(path).read_text().strip()
        except OSError:
            return ""

    def jread(path):
        try:
            return json.loads(Path(path).read_text())
        except (OSError, ValueError):
            return {}

    out_slots = []
    for item in slot_items:
        agent, slot = item.split("/", 1)
        d = Path(root) / "org" / agent / "instances" / slot
        u = units.get(f"agenti-{agent}-instance@{slot}.service", {})
        active = u.get("ActiveState") or "unknown"
        # One slot's unreadable state costs that slot its card details, never
        # the owner's whole dashboard (audit run 3, F63).
        try:
            history = st.merge_acks(st.apply_hidden(st.read_history(d / "state"),
                                                    st.read_hidden(d)), st.read_acks(d))[:50]
            live, recent = st.read_live_status(d / "state") or {}, st.read_recent_activity(d / "state")
            json.dumps([history, live, recent])
        except Exception:  # noqa: BLE001 - a run writes these files
            history, live, recent = [], {}, []
        # Every start is its own slot, so slots pile up. One that is not running,
        # has no finished run on record (a launch that never started, files
        # attached and abandoned, history aged out) and is no team's member has
        # nothing to show.
        if active not in ("active", "activating", "reloading") and not history \
                and not jread(d / "run-team").get("team"):
            continue
        out_slots.append({
            "agent": agent, "slot": slot,
            "copy": slot[len(owner) + 1:] or None,
            "state": active,
            "freezer": u.get("FreezerState") if active == "active" else "n/a",
            "target": read(d / "run-target"),
            "name": read(d / "run-name") or None,
            "team": jread(d / "run-team").get("team") or None,
            "model": jread(d / "run-config.json").get("model") or "",
            "live": live,
            "recent": recent,
            "history": history,
        })

    teams = []
    for tf in sorted((Path(root) / "org" / "teams").glob("*.json")):
        doc = jread(tf)
        if doc.get("owner") == owner:
            teams.append({k: doc.get(k) for k in ("name", "members", "created_at", "acknowledged",
                                                  "acknowledged_by", "acknowledged_at")})

    import disk_encryption
    # Decision 5 (audit run 1): runs work on an unencrypted disk, and the dashboard
    # says so, every time, with the way to turn the vault on.
    storage = disk_encryption.status(root)
    if storage["encrypted"] is False:
        storage["warning"] = disk_encryption.WARNING
    # The API keys: encrypted on disk (keystore.py); whether they are unlocked,
    # and how they are sealed. Never a key, never a path.
    import keystore
    ks = keystore.status(root)
    keys = {k: ks[k] for k in ("state", "seal", "tpm", "needs_passphrase")}
    # Provider readiness is resolved through the same per-key tiers as a run.
    import provider_settings
    providers = {}
    if vault != "locked" and ks["state"] != "locked":
        try:
            providers = provider_settings.status(Path(root), owner)
            for rel in keystore.all_tiers(root):
                parts = rel.split("/")
                if len(parts) != 2 or parts[0] != "org":
                    continue
                for name, info in provider_settings.status(Path(root), owner, parts[1]).items():
                    if info["ready"]:
                        providers[name] = info
        except (OSError, ValueError, SystemExit):
            providers = {}
    api_key = ("unknown" if vault == "locked" else "locked" if ks["state"] == "locked" else
               "unknown" if not providers else
               "set" if any(p["ready"] for p in providers.values()) else "missing")
    result = {"owner": owner, "vault": vault, "storage": storage, "api_key": api_key, "keys": keys,
              "providers": providers, "slots": out_slots, "teams": teams}
    if as_json == "1":
        print(json.dumps(result))
    else:
        print(f"{owner}'s dashboard:")
        for sl in out_slots:
            label = (f"{sl['name']} ({sl['agent']})" if sl.get("name") else
                     sl["agent"] + (f" · {sl['copy']}" if sl["copy"] else ""))
            print(f"  {_i(label):<28} {_i(sl['state']):<10} {_i(sl['target'] or '—')}  ({len(sl['history'])} finished)")
        for t in teams:
            print(f"  team {_i(t['name']):<23} {'complete' if t.get('acknowledged') else 'open'}")
        if vault == "locked":
            print("  the vault is locked, so no run is visible. Unlock it:  sudo agenti vault unlock")
        elif not out_slots and not teams:
            print("  (no runs yet)")
    return 0


def cmd_history(a) -> int:
    """Finished runs, newest first, across the slots the CLI passed (every one
    of the owner's runs of this agent, or the one --copy names), with reviews
    merged and hidden rows left out unless --all. Moved from the CLI's heredoc."""
    import time
    try:
        import state
    except Exception as e:
        msg = f"could not load state.py ({e}) — reinstall: sudo apt install --reinstall agenti"
        print(json.dumps({"error": msg}) if a.json else f"  ({msg})")
        return 1
    rows = []
    for agent_dir in (Path(x) for x in a.dirs if x):
        try:          # one slot's unreadable history skips that slot only (run 3, F63)
            r = state.read_history(agent_dir / "state")
            r = state.apply_hidden(r, state.read_hidden(agent_dir), include_hidden=a.all)
            r = state.merge_acks(r, state.read_acks(agent_dir))
        except Exception:  # noqa: BLE001 - a run writes history.jsonl
            continue
        for row in r:
            row["copy"] = agent_dir.name.split(".", 1)[1] if "." in agent_dir.name else None
            rows.append(row)
    import fsutil
    rows.sort(key=lambda e: fsutil.safe_number(e.get("ended")), reverse=True)
    rows = rows[:a.n]
    if a.json:
        print(json.dumps(rows))
        return 0
    if not rows:
        msg = "no finished runs recorded for this agent yet" if not a.all else \
              "no finished runs recorded for this agent yet (including hidden ones)"
        print(f"  ({msg})")
        return 0
    cols = "  %-12s %-16s %-11s %-12s %5s  %-18s %-9s"
    head = cols % ("run_id", "ended", "status", "reason", "found", "target", "reviewed")
    if a.all:
        head += "  hidden"
    print(head)
    for e in rows:
        try:
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(fsutil.safe_number(e.get("ended"))))
        except (OverflowError, OSError, ValueError):
            when = "?"
        ack = ("by %s" % e.get("acknowledged_by")) if e.get("acknowledged") else "NO"
        line = cols % (
            _i(e.get("run_id") or "?"), when, _i(e.get("status") or "?"), _i(e.get("reason") or "-"),
            _i(e.get("findings_count") or 0),
            _i((e.get("target") or "-")[:18]), _i(ack))
        if a.all:
            line += "  " + (("by %s" % _i(e.get("hidden_by"))) if e.get("hidden") else "-")
        print(line)
    return 0


def cmd_team_show(a) -> int:
    """A team's record as text (--json is the CLI's plain `cat` of the file)."""
    d = json.load(open(a.team_file))
    name = d["name"]
    created_by = d["created_by"]
    acked_by = d.get("acknowledged_by")
    fixed_word = "yes" if d["fixed"] else "no"
    print(f"  team: {name}")
    print(f"  fixed membership: {fixed_word}")
    print(f"  created by {created_by}")
    if d.get("acknowledged"):
        print(f"  status: COMPLETE — marked by {acked_by}")
    print("  members:")
    for m in d["members"]:
        agent = m["agent"]
        scope_mode = m["scope_mode"]
        print(f"    {agent:<20} scope_mode={scope_mode}")
    return 0


def cmd_team_inbox(a) -> int:
    """The team channel, every writer's file merged (a member line's author is
    its file's, N02), the last -n entries. No per-entry "delivered" mark: each
    member keeps its own consumed marks."""
    import time

    import team_channel
    entries = [{k: v for k, v in e.items() if not k.startswith("_")}
               for e in team_channel.read_team_channel(Path(a.channel))]
    shown = entries[-a.n:]
    if a.json:
        print(json.dumps(shown))
    elif not shown:
        print("  (nothing posted to this team yet)")
    else:
        for e in shown:
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"]))
            print("  #%-3s %s  %-7s %s" % (_i(e["id"]), when, _i(e["kind"]), _i(e["author"])))
            print("       %s" % _i(e["body"]))
    return 0


def _team_owner_of(team_file: str) -> str:
    """A team's owner: its `owner` field, else `created_by` (teams made before
    private runs carry only that); "" when the file cannot be read."""
    try:
        d = json.load(open(team_file))
        return d.get("owner") or d.get("created_by") or ""
    except Exception:
        return ""


def cmd_team_owner(a) -> int:
    print(_team_owner_of(a.team_file))
    return 0


def cmd_team_list(a) -> int:
    """The teams (names, in the order given: the CLI sorts them in the user's
    locale) that `--owner` owns."""
    mine = [t for t in a.names if t and _team_owner_of(str(Path(a.teams_dir) / f"{t}.json")) == a.owner]
    if a.json:
        print(json.dumps({"teams": mine}))
    elif not mine:
        print("  (no teams yet)")
    else:
        for t in mine:
            print(f"  {t}")
    return 0


def _as_json(raw: str):
    try:
        return json.loads(raw)
    except Exception:
        return {"raw": raw}


def cmd_team_result(a) -> int:
    """The one JSON document `team <name> start` and `team <name> stop|pause|
    resume|status` print. The members arrive on stdin as NUL-separated records,
    each a one-letter kind and its text: `S`/`K`/`F` an agent that started or
    succeeded / was skipped / failed, `R` the JSON (or raw text) one member
    printed."""
    recs = [r.decode("utf-8", "surrogateescape") for r in sys.stdin.buffer.read().split(b"\0") if r]
    ok_agents = [r[1:] for r in recs if r[0] == "S"]
    skipped = [r[1:] for r in recs if r[0] == "K"]
    failed = [r[1:] for r in recs if r[0] == "F"]
    results = [_as_json(r[1:]) for r in recs if r[0] == "R"]
    if a.verb:
        out = {"team": a.team, "verb": a.verb, "ok": ok_agents, "results": results, "failed": failed}
    else:
        out = {"team": a.team, "started": ok_agents, "results": results, "skipped": skipped, "failed": failed}
    print(json.dumps(out))
    return 0


# A slot folder an agent asks for: a plain lowercase name, never a path.
SLOT_DIR_NAME = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
# The folders every slot gets already (shared/agenti ensure_slot_provisioned).
BASE_SLOT_DIRS = ("reports", "state", ".claude", "scans", "analysis")


def slot_dirs(manifest: str) -> list[str]:
    """The extra run-slot folders an agent's manifest asks for (`slot_dirs`,
    plugin API 2: exploit's loot/ and msf-logs/). A name that is not a plain
    lowercase word, or is one of the base folders, is refused outright, so a
    bad manifest cannot quietly make a different folder."""
    try:
        data = json.loads(Path(manifest).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    names = data.get("slot_dirs", []) if isinstance(data, dict) else []
    if not isinstance(names, list):
        raise SystemExit(f"{manifest}: slot_dirs must be a list of folder names")
    for n in names:
        if not isinstance(n, str) or not SLOT_DIR_NAME.match(n) or n in BASE_SLOT_DIRS:
            raise SystemExit(f"{manifest}: slot_dirs: {n!r} is not a plain lowercase folder name "
                             f"(or it is one every slot has already)")
    return list(dict.fromkeys(names))


def cmd_slot_dirs(a) -> int:
    for n in slot_dirs(a.manifest):
        print(n)
    return 0


def cmd_agents_catalog(a) -> int:
    """`agenti agents --json`: every installed agent's descriptor summary. The
    agents arrive on stdin, one `name<TAB>path-to-capabilities.json` per line
    (the CLI lists the shipped folder first, then the built one): a shipped
    agent wins over a built one of the same name."""
    import scope_kinds
    out = []
    for line in sys.stdin.read().splitlines():
        if not line:
            continue
        name, path = line.split("\t", 1)
        try:
            d = json.load(open(path))
        except Exception:
            d = {}
        out.append({
            "agent": name,
            "scope_kind": scope_kinds.LABELS.get(d.get("scope_kind") or "", d.get("scope_kind")),
            "category": d.get("category"),
            "title": d.get("title") or name,
            "description": d.get("description") or "",
            "built": d.get("built"),
            # Programs run without option checks: not recon-only (a built agent only).
            "unchecked": [n for n in (d.get("unchecked") or []) if isinstance(n, str)] if d.get("built") else [],
            "tools": [t.get("name") for t in (d.get("mcp_tools") or []) if t.get("name")],
            "launch_options": scope_kinds.launch_options(d),
            "programs": [i.get("name") for i in ((d.get("command_line_tools") or {}).get("items") or [])
                         if i.get("name")],
        })
    seen, uniq = set(), []
    for r in out:
        if r["agent"] not in seen:
            seen.add(r["agent"])
            uniq.append(r)
    uniq.sort(key=lambda r: r["agent"])
    print(json.dumps({"vault": a.vault, "agents": uniq}))
    return 0


NO_MEMBERS = 3      # exit status: the CLI says "team '<name>' has no members"
NO_CHANNEL = 4      # exit status: the CLI says "no channel for team '<name>'"


def cmd_team_consensus(a) -> int:
    """Whether every member agrees the project is complete
    (team_channel.team_consensus), from the team's membership file."""
    import team_channel
    try:
        agents = [m["agent"] for m in json.load(open(a.team_file))["members"]]
    except Exception:
        agents = []
    if not agents:
        return NO_MEMBERS
    d = team_channel.team_consensus(team_channel.read_team_channel(Path(a.channel)), agents)
    if a.json:
        print(json.dumps({"team": a.team, **d}))
        return 0
    print("complete:", d["complete"])
    for agent, m in d["members"].items():
        state = "voted" if m["voted"] and not m["stale"] else ("stale vote" if m["stale"] else "no vote yet")
        print(f"  {agent}: {state}")
    return 0


def cmd_team_report(a) -> int:
    """The team document (team_report.build, deterministic, no AI call): the
    roster from the team file, each member's NEWEST report from its team slot,
    the channel as the story of how they worked. --raw prints the document
    alone (for --promote); else JSON or text, as the CLI printed them."""
    import team_report
    try:
        doc = json.load(open(a.team_file))
        agents = [m["agent"] for m in doc["members"]]
    except Exception:
        doc, agents = {}, []
    if not agents:
        return NO_MEMBERS
    if not Path(a.channel).is_file():
        return NO_CHANNEL
    org = Path(a.org)
    members = []
    for agent in agents:
        slot = org / agent / "instances" / a.slot
        newest = newest_report(slot)
        members.append((agent, f"{slot}/reports/{newest}" if newest else ""))
    owner = doc.get("owner") or doc.get("created_by") or ""
    acked = doc.get("acknowledged_by") or ""
    # The CLI kept the document in a $(...), which drops trailing newlines.
    body = team_report.build(a.team, team_report.read_channel(Path(a.channel)), members,
                             owner=str(owner), acknowledged_by=str(acked)).rstrip("\n")
    if a.json and not a.raw:
        print(json.dumps({"team": a.team, "report_markdown": body}))
    else:
        print(body if a.raw else cli_text.inert_doc(body))       # --raw is the document itself, for the Outputs
    return 0


def cmd_snapshot(a) -> int:
    """What a run's live feed asks every poll, in one call: the status object
    and the last -n findings (the API used to make one CLI call for each)."""
    slot = Path(a.slot)
    print(json.dumps({"status": status_obj(slot, a.agent, a.owner, a.copy, a.vault, a.unit),
                      "findings": _newer(_ledger(a), a.since)}))
    return 0


def cmd_team_snapshot(a) -> int:
    """What the team page's live feed asks every poll, in one call: the team
    record (`team show`), every member's status (`team status`), the consensus
    and the channel. A member that is not installed (the CLI checked: --failed)
    fails the poll, as `team status` did."""
    import team_channel
    doc = json.load(open(a.team_file))
    agents = [m["agent"] for m in doc.get("members", [])] if isinstance(doc, dict) else []
    if not agents:
        return NO_MEMBERS
    org, failed = Path(a.org), list(a.failed)
    ok = [x for x in agents if x not in failed]
    results = [status_obj(org / x / "instances" / a.slot, x, a.owner, a.copy, a.vault,
                          f"agenti-{x}-instance@{a.slot}.service") for x in ok]
    status = {"team": a.team, "verb": "status", "ok": ok, "results": results, "failed": failed}
    if failed:
        print(json.dumps(status))
        return 1
    entries = team_channel.read_team_channel(Path(a.channel))
    print(json.dumps({"show": doc, "status": status,
                      "consensus": {"team": a.team, **team_channel.team_consensus(entries, agents)},
                      "inbox": [{k: v for k, v in e.items() if not k.startswith("_")} for e in entries][-a.n:]}))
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
        if name == "findings":
            s.add_argument("--since", type=float, default=0.0, help="only entries recorded after this time (epoch seconds)")
            s.add_argument("--subagent", default="", help="this subagent's ledger instead of the run's")
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["dashboard"]:
        # Positional, as the CLI's heredoc took them: owner, lib dir (unused
        # now: this file is in it), data root, "1" for JSON, vault state, then
        # agent/slot items.
        owner, _lib, root, as_json, vault, *items = argv[1:]
        return cmd_dashboard(owner, root, as_json, vault, items)
    s = sub.add_parser("history", allow_abbrev=False, help="finished runs, newest first")
    s.add_argument("-n", type=int, default=50)
    s.add_argument("--all", action="store_true", help="hidden rows too")
    s.add_argument("--json", action="store_true")
    s.add_argument("dirs", nargs="*", help="the run slots")
    s = sub.add_parser("team-show", allow_abbrev=False, help="a team's record, as text")
    s.add_argument("--team-file", required=True)
    s = sub.add_parser("team-inbox", allow_abbrev=False, help="the team channel")
    s.add_argument("--channel", required=True)
    s.add_argument("-n", type=int, default=50)
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("team-consensus", allow_abbrev=False, help="has every member voted the project complete")
    s.add_argument("--team", required=True)
    s.add_argument("--team-file", required=True)
    s.add_argument("--channel", required=True)
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("team-report", allow_abbrev=False, help="the assembled team document")
    for f in ("--team", "--team-file", "--channel", "--org", "--slot"):
        s.add_argument(f, required=True)
    s.add_argument("--json", action="store_true")
    s.add_argument("--raw", action="store_true", help="the document alone")
    s = sub.add_parser("snapshot", allow_abbrev=False, help="a run's live-feed poll: status and findings")
    for f in ("--slot", "--agent", "--owner", "--vault", "--unit"):
        s.add_argument(f, required=True)
    s.add_argument("--copy", default="")
    s.add_argument("-n", type=int, default=20)
    s.add_argument("--since", type=float, default=0.0, help="only findings recorded after this time (epoch seconds)")
    s.add_argument("--subagent", default="", help="this subagent's ledger instead of the run's")
    s = sub.add_parser("team-snapshot", allow_abbrev=False, help="the team page's poll: record, status, consensus, channel")
    for f in ("--team", "--team-file", "--channel", "--org", "--slot", "--owner", "--vault"):
        s.add_argument(f, required=True)
    s.add_argument("--copy", default="")
    s.add_argument("-n", type=int, default=50)
    s.add_argument("--failed", action="append", default=[], help="a member the CLI found not installed")
    s = sub.add_parser("agents-catalog", allow_abbrev=False, help="the installed agents' descriptor summaries (stdin)")
    s.add_argument("--vault", required=True)
    s = sub.add_parser("slot-dirs", allow_abbrev=False, help="the extra run-slot folders an agent's manifest asks for")
    s.add_argument("--manifest", required=True)
    s = sub.add_parser("team-owner", allow_abbrev=False, help="who owns a team")
    s.add_argument("--team-file", required=True)
    s = sub.add_parser("team-list", allow_abbrev=False, help="the named teams one user owns")
    s.add_argument("--teams-dir", required=True)
    s.add_argument("--owner", required=True)
    s.add_argument("--json", action="store_true")
    s.add_argument("names", nargs="*", help="team names, already sorted")
    s = sub.add_parser("team-result", allow_abbrev=False, help="the JSON a team start or fan-out prints")
    s.add_argument("--team", required=True)
    s.add_argument("--verb", default="", help="stop|pause|resume|status; none = a start")
    a = ap.parse_args(argv)
    return {"snapshot": cmd_snapshot, "team-snapshot": cmd_team_snapshot, "team-report": cmd_team_report, "status": cmd_status, "findings": cmd_findings, "reports": cmd_reports,
            "scans": cmd_scans, "inbox": cmd_inbox, "history": cmd_history, "team-show": cmd_team_show,
            "team-inbox": cmd_team_inbox, "team-consensus": cmd_team_consensus, "team-owner": cmd_team_owner,
            "team-list": cmd_team_list, "team-result": cmd_team_result,
            "agents-catalog": cmd_agents_catalog, "slot-dirs": cmd_slot_dirs}[a.view](a)


if __name__ == "__main__":
    sys.exit(main())

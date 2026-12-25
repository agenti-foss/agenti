#!/usr/bin/env python3
"""tool_settings_store.py — the root-side reader/writer for one agent's
allow-list OVERRIDE:
which catalog programs an admin added, which of the agent's own baseline
programs an admin removed. Mirrors shared/engagement_store.py's agent-scope
verbs: an atomic root-owned JSON file plus an append-only history.

File: org/<agent>/tool-settings.json, root:<service group> 0640 — the
agent reads it, only root writes it. Validation goes through
shared/tool_catalog.py so this file and shared/agent_runtime.py (which
applies the settings at run start) can never disagree about what's allowed.

    python3 tool_settings_store.py --org-dir ... --agent enum show
    python3 tool_settings_store.py --org-dir ... --agent enum set \
        --enable curl --enable sslscan --disable ping --by alice
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import fsutil
import paths
import tool_catalog as tc

SETTINGS_FILENAME = "tool-settings.json"
HISTORY_FILENAME = "tool-settings-history.jsonl"


class StoreError(Exception):
    def __init__(self, message: str = "", code: str = ""):
        super().__init__(message)
        self.code = code        # a stable name for a refusal a page reacts to ("no-allowlist")


def _gid(group: str | None) -> int | None:
    return fsutil.gid_of(group, StoreError)


def _own(path: Path, gid: int | None) -> None:
    fsutil.own_root_group(path, gid)


def _atomic_write(path: Path, text: str, gid: int | None) -> None:
    fsutil.write_root_owned(path, text, gid, StoreError)


def settings_path(org_dir: Path, agent: str) -> Path:
    return Path(org_dir) / agent / SETTINGS_FILENAME


def _history_path(org_dir: Path, agent: str) -> Path:
    return Path(org_dir) / agent / HISTORY_FILENAME


def read_settings(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"enable": [], "disable": [], "approvable": []}
    except (OSError, ValueError) as e:
        raise StoreError(f"cannot read {path}: {e}")
    if not isinstance(data, dict):
        raise StoreError(f"cannot read {path}: it is not a JSON object")
    return data


def _master_dir(shared_dir: Path, agent: str) -> Path:
    """A shipped agent's code folder, else one built in Settings (under the
    data root's shared/)."""
    shipped = paths.shipped_agents() / agent
    return shipped if shipped.is_dir() else Path(shared_dir) / "agents" / agent


def catalog_for(shared_dir: Path, *, strict: bool = False) -> dict:
    """The reviewed catalog (shipped with the code) plus the admin's additions
    (the data root's shared/). Every reader of the catalog goes through here:
    the two files live in different folders, so a path built by hand finds
    neither."""
    return tc.load_catalog(paths.catalog_file(), Path(shared_dir) / tc.ADMIN_CATALOG_FILENAME, strict=strict)


def resolve(org_dir: Path, shared_dir: Path, agent: str, base: set) -> tuple[dict, dict, set]:
    """(catalog, validated settings, effective programs) for one agent, the
    catalog read leniently: for readers that fall back on any error."""
    catalog = catalog_for(shared_dir)
    settings = tc.validate_settings(read_settings(settings_path(Path(org_dir), agent)), catalog, base)
    return catalog, settings, tc.effective_binaries(base, settings, catalog)


def settings_for_run(org_dir: Path, shared_dir: Path, agent: str, base: set) -> tuple[dict, dict]:
    """(catalog, validated settings) exactly as a run applies them. No settings
    file means no admin changes. Raises tc.CatalogError or StoreError when they
    cannot be applied, and the run then refuses to start (operator decision
    2026-10-21). Used by agent_runtime.resolve_tool_allowlist and by preflight."""
    catalog = catalog_for(shared_dir, strict=True)
    raw = read_settings(settings_path(Path(org_dir), agent))
    return catalog, tc.validate_settings(raw, catalog, base)


def has_enforced_list(shared_dir: Path, agent: str) -> bool:
    """Whether admins may change this agent's program list here: a recon agent
    run from its manifest by recon_runner (enum, recon agents built in
    Settings), the one runner that applies these settings. A file-analysis
    agent's programs change through the builder's edit wizard, a hand-written
    agent's in its code: offering this list for them showed changes no run
    applied."""
    md = _master_dir(shared_dir, agent)
    try:
        caps = json.loads((md / "capabilities.json").read_text(encoding="utf-8"))
        manifest = json.loads((md / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return (isinstance(caps, dict) and isinstance(manifest, dict)
            and manifest.get("kind", "recon") == "recon"
            and bool((caps.get("command_line_tools") or {}).get("enforced")))


def baseline(shared_dir: Path, agent: str) -> tuple[set[str], dict[str, str]]:
    """This agent's own enforced allow-list, from its (world-readable)
    capabilities.json — the SAME descriptor the operator-facing Tools panel
    reads, so "baseline" here can never claim more than the code grants."""
    caps_path = _master_dir(shared_dir, agent) / "capabilities.json"
    try:
        caps = json.loads(caps_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise StoreError(f"no tools descriptor for '{agent}' (reinstall: sudo apt install --reinstall agenti)")
    except (OSError, ValueError) as e:
        raise StoreError(f"cannot read {caps_path}: {e}")
    cli = caps.get("command_line_tools") or {}
    if not has_enforced_list(shared_dir, agent):
        raise StoreError(
            f"'{agent}' has no enforced shell allow-list an admin can change here — a file-analysis "
            f"agent's programs change through Settings → Agents → Edit, and a hand-written agent "
            f"calls a fixed set of programs. There is nothing here to add to or remove from.",
            code="no-allowlist")
    items = cli.get("items") or []
    names = {i["name"] for i in items if i.get("name")}
    purposes = {i["name"]: i.get("purpose", "") for i in items if i.get("name")}
    return names, purposes


def view(org_dir: Path, shared_dir: Path, agent: str) -> dict:
    base, purposes = baseline(shared_dir, agent)
    catalog = catalog_for(shared_dir)
    settings_error = None
    try:
        raw = read_settings(settings_path(org_dir, agent))
    except StoreError as e:
        # Runs of this agent refuse to start until it is replaced; saving
        # this agent's program list (cmd_set) replaces it.
        raw, settings_error = {}, f"{e} — runs of {agent} refuse to start until an admin saves its program list again"
    try:
        settings = tc.validate_settings(raw, catalog, base)
    except tc.CatalogError:
        # A catalog entry an admin once enabled may have been retired since;
        # don't let a stale file make this verb unusable — report it as-is
        # and let `set` fail loudly if asked to write it back unchanged.
        settings = {"enable": sorted(set(raw.get("enable", [])) & tc.catalog_names(catalog)),
                   "approvable": sorted(set(raw.get("approvable", [])) & tc.catalog_names(catalog)),
                   "disable": sorted(set(raw.get("disable", [])) & base)}
    effective = tc.effective_binaries(base, settings, catalog)
    return {
        "agent": agent,
        "settings_error": settings_error,
        "baseline": sorted(base),
        "settings": settings,
        "effective": sorted(effective),
        "added": sorted(effective - base),
        "removed": sorted(base - effective),
        "approvable": sorted(tc.approvable_programs(settings, catalog, effective)),
        "purposes": tc.effective_purposes(purposes, settings, catalog),
        "extra_denied_patterns": sorted(set(tc.extra_denied_patterns(settings, catalog)
                                            + tc.builtin_extra_denied(catalog, effective))),
        # Each program with whether it is installed on this server right now
        # (an enabled program that is not installed fails at run time).
        "catalog": [{**p, "installed": bool(tc.which_program(p.get("name", ""))),
                     "install_hint": None if tc.which_program(p.get("name", "")) else f"sudo apt install {p.get('name', '')}"}
                    for p in catalog.get("programs", []) if isinstance(p, dict) and p.get("name") not in base],
    }


def cmd_show(args) -> dict:
    out = view(Path(args.org_dir), Path(args.shared_dir), args.agent)
    hist = _history_path(Path(args.org_dir), args.agent)
    rows = fsutil.parse_jsonl(hist.read_text(encoding="utf-8"), tail=args.n) if hist.exists() else []
    out["history"] = rows[::-1]
    out["ok"] = True
    return out


def cmd_set(args) -> dict:
    org_dir, shared_dir = Path(args.org_dir), Path(args.shared_dir)
    base, _purposes = baseline(shared_dir, args.agent)
    catalog = catalog_for(shared_dir)
    new = tc.validate_settings({"enable": args.enable or [], "disable": args.disable or [],
                                "approvable": args.approvable or []}, catalog, base)
    path = settings_path(org_dir, args.agent)
    try:
        old = read_settings(path)
    except StoreError:
        old = {"unreadable": True}          # always replaced
    if (old.get("enable", []) == new["enable"] and old.get("disable", []) == new["disable"]
            and old.get("approvable", []) == new["approvable"]):
        out = view(org_dir, shared_dir, args.agent)
        out.update({"ok": True, "unchanged": True})
        return out
    gid = _gid(args.group)
    _atomic_write(path, json.dumps(new, indent=2) + "\n", gid)
    row = {"ts": time.time(), "by": args.by, "via": args.via,
          "enable": new["enable"], "disable": new["disable"], "approvable": new["approvable"]}
    hist = _history_path(org_dir, args.agent)
    existed = hist.exists()
    with open(hist, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    if not existed:
        _own(hist, gid)
    out = view(org_dir, shared_dir, args.agent)
    out.update({"ok": True, "unchanged": False})
    return out


def run_rules(org_dir: Path, shared_dir: Path, agent: str) -> dict:
    """What a run of `agent` starting now enforces from the admin's settings:
    its programs and the catalog's blocked-argument patterns for them. Root
    records it (run-programs) at every start and resume, so a later change can
    tell which live runs it tightens (audit run 3, F53)."""
    import tool_catalog as _tc
    base, _ = baseline(shared_dir, agent)
    catalog, settings = settings_for_run(org_dir, shared_dir, agent, base)
    eff = _tc.effective_binaries(base, settings, catalog)
    # For every program it holds, the agent's own too: a rule an admin adds for
    # nmap applies to enum although nobody switched nmap on (audit run 4).
    denied = _tc.patterns_for_programs(eff, catalog) + _tc.builtin_extra_denied(catalog, eff)
    return {"programs": sorted(eff), "denied": sorted({f"{r.program}: {r}" for r in denied})}


def why_tightened(org_dir: Path, shared_dir: Path, agent: str, started: dict) -> str:
    """'' when the admin's settings still allow everything a run started with
    and block nothing new; else why it must stop (owner decision 2026-11-16:
    stop affected runs, as an engagement change does). Settings that cannot be
    applied any more stop it too."""
    try:
        now = run_rules(org_dir, shared_dir, agent)
    except Exception as e:  # noqa: BLE001 - unreadable settings: the run loses cover
        return f"its program settings cannot be applied any more ({e})"
    lost = sorted(set(started.get("programs") or []) - set(now["programs"]))
    if lost:
        return f"{', '.join(lost)} {'was' if len(lost) == 1 else 'were'} removed from its programs"
    new = sorted(set(now["denied"]) - set(started.get("denied") or []))
    if new:
        return f"{len(new)} new blocked-argument rule{'s' if len(new) > 1 else ''} apply to its programs"
    return ""


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(allow_abbrev=False, prog="tool_settings_store.py")
    ap.add_argument("--org-dir", required=True)
    ap.add_argument("--shared-dir", default=None)
    ap.add_argument("--agent", required=True)
    ap.add_argument("--group", default=None)
    sub = ap.add_subparsers(dest="verb", required=True)
    s = sub.add_parser("show", allow_abbrev=False); s.add_argument("-n", type=int, default=30)
    s = sub.add_parser("set", allow_abbrev=False)
    s.add_argument("--enable", action="append", default=[])
    s.add_argument("--disable", action="append", default=[])
    s.add_argument("--approvable", action="append", default=[])
    s.add_argument("--by", required=True)
    s.add_argument("--via", choices=("cli", "api"), default="cli")
    sub.add_parser("run-rules", allow_abbrev=False)
    s = sub.add_parser("tightened", allow_abbrev=False)
    s.add_argument("--started-file", required=True, help="root's run-programs marker")
    return ap


def main(argv: list[str]) -> int:
    args = _build_parser().parse_args(argv)
    if not args.shared_dir:
        args.shared_dir = str(Path(args.org_dir).parent / "shared")
    if args.verb == "run-rules":
        try:
            print(json.dumps(run_rules(Path(args.org_dir), Path(args.shared_dir), args.agent)))
        except (StoreError, tc.CatalogError) as e:
            print(f"{e}", file=sys.stderr)
            return 2
        return 0
    if args.verb == "tightened":
        p = Path(args.started_file)
        try:
            text = fsutil.read_regular_text(p)
            started = json.loads(text) if text else None
        except (OSError, ValueError):
            started = None
        if not isinstance(started, dict):
            if has_enforced_list(Path(args.shared_dir), args.agent):
                print("it started without a record of its programs, so the change cannot be checked "
                      "against it")
                return 3              # fails closed
            print("covered")          # an agent with no admin program list
            return 0
        why = why_tightened(Path(args.org_dir), Path(args.shared_dir), args.agent, started)
        print(why or "covered")
        return 3 if why else 0
    try:
        out = (cmd_show if args.verb == "show" else cmd_set)(args)
    except (StoreError, tc.CatalogError) as e:
        code = getattr(e, "code", "")
        print(json.dumps({"ok": False, "error": str(e), **({"code": code} if code else {})}))
        return 2
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

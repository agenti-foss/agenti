"""
retention.py — the 30-day working-data sweep.

Task history and run working data auto-delete after 30 days, regardless of
agent. One rule, deliberately simple: the date (the operator chose it over
"30 days or 50 runs").

WHAT COUNTS AS "WORKING DATA", AND WHAT DOES NOT
--------------------------------------------------
The raw scan/page/evidence output an agent's tools save to disk while a run
is happening (enum's scans/, research's pages/, trafficmon's evidence/),
and the files an operator attached to a run (files/), age out by file
MODIFICATION TIME, independent of which run produced it.
These directories are FLAT and shared
across every run of an agent, not one-per-run, so "age out the individual
files by mtime" is the correct unit here, not "delete run N's directory."

Task HISTORY (state/history.jsonl, shared/state.py) ages out by its own
`ended` timestamp, which is exact — no mtime guessing needed.

`reports/` is NEVER touched by this module: a report is an OUTPUT, kept
indefinitely under a different rule. Promoting a report into the permanent Outputs store
(shared/outputs.py's promote_output, gated by shared/iam.py's
outputs_check) is how an operator opts a specific file into that indefinite
lifecycle; nothing here does it automatically, and nothing here can delete
anything already promoted, since a promoted copy lives in a completely
different directory tree.

`findings.jsonl`/`state.json` only ever describe the CURRENT run and are
truncated/overwritten by StateStore.start() on every new run — they never
accumulate historical data that needs sweeping, so this module does not
touch them either.

The model's own conversation (`.claude/`, state/conversation.json) repeats the
scan output word for word, so it goes by the same rule, once its run has ended
(audit run 4): a run whose conversation has aged out can no longer be resumed.
So does what the exploit agent brought back (loot/, msf-logs/).
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import time
from pathlib import Path
from typing import Any

import fsutil
import slot_read
import state as state_mod

__all__ = ["DEFAULT_RETENTION_DAYS", "WORKING_DATA_SUBDIRS",
          "sweep_working_data", "sweep_history", "sweep_agent", "prune_slot", "remove_runs"]

DEFAULT_RETENTION_DAYS = 30

# Sub-directories, relative to an agent's own directory, that hold run
# working data for at least one of the real agent shapes today. A directory
# that does not exist for a given agent is simply skipped — this list is a
# deliberate superset, not agent-specific knowledge duplicated here.
WORKING_DATA_SUBDIRS = (
    "scans",
    "pages",
    "evidence",
    "analysis",    # saved output of a file-analysis agent's programs
    "files",       # files an operator attached to a run (run_files.py)
    "loot", "msf-logs",      # what the exploit agent brought back, and its console's logs
)
# The model's conversation: working data too, but only of a run that has ended.
TRANSCRIPTS = (".claude", "state/conversation.json")


def _atomic_write(path: Path, text: str) -> None:
    """Root replacing a file in a folder the run's account can write: the
    temporary file is created fresh (O_EXCL|O_NOFOLLOW), so a link planted at
    its name is removed, never written through (audit run 1, F21 family)."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        os.unlink(tmp)            # removes a planted link itself, not its target
    except FileNotFoundError:
        pass
    # The replacement keeps the original's owner and mode: the run appends to
    # this file, and a root-owned copy would stop it doing so.
    try:
        old = os.stat(path, follow_symlinks=False)
        owner, mode, times = (old.st_uid, old.st_gid), stat.S_IMODE(old.st_mode), (old.st_atime, old.st_mtime)
    except OSError:
        owner, mode, times = None, 0o600, None
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
        if owner and os.geteuid() == 0:
            os.fchown(fh.fileno(), *owner)
        os.fchmod(fh.fileno(), mode)
    if times:                 # a sweep is not a use of the run (_newest_mtime)
        os.utime(tmp, times, follow_symlinks=False)
    os.replace(tmp, path)


def _read_plain(path: Path) -> str | None:
    """The text of a plain file the run wrote, never following a link (None
    for a link, a hard link to another file, or anything that is not a
    regular file: the singly-linked rule of run_files.open_in_slot). Never
    capped: the caller rewrites the file from what it read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return None
        return fh.read().decode("utf-8", errors="replace")


def sweep_working_data(agent_dir: Path, *, now: float | None = None,
                       retention_days: int = DEFAULT_RETENTION_DAYS,
                       dry_run: bool = False, live: bool = False) -> dict[str, Any]:
    """Delete files older than `retention_days` (by mtime) inside every
    working-data subdirectory that exists under `agent_dir`. Never touches
    `reports/`, nor the conversation of a `live` run. With dry_run=True
    nothing is actually deleted, but the summary reports exactly what would
    have been."""
    now = time.time() if now is None else now
    cutoff = now - retention_days * 86400
    removed: list[str] = []
    bytes_freed = 0
    # Every folder below the slot is written by the run's account, which could
    # swap one for a link between this sweep's age check and its delete. So
    # the walk goes by directory descriptor, never enters a link, and deletes
    # by name relative to the descriptor it just checked (audit run 1, F21).
    try:
        slot_fd = os.open(agent_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        slot_fd = None
    try:
        for rel in (*WORKING_DATA_SUBDIRS, *(() if live else TRANSCRIPTS)) if slot_fd is not None else ():
            if rel == "state/conversation.json":
                with contextlib.suppress(OSError):
                    sfd = os.open("state", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=slot_fd)
                    try:
                        st = os.stat("conversation.json", dir_fd=sfd, follow_symlinks=False)
                        if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                            removed.append(rel)
                            bytes_freed += st.st_size
                            if not dry_run:
                                os.unlink("conversation.json", dir_fd=sfd)
                    finally:
                        os.close(sfd)
                continue
            try:
                walk = slot_read.walk_fd(slot_fd, rel)     # never opens a swapped-in link (F62)
                for root, _dirs, files, rfd in walk:
                    for name in files:
                        try:
                            st = os.stat(name, dir_fd=rfd, follow_symlinks=False)
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode) or st.st_mtime >= cutoff:
                            continue
                        removed.append(str(Path(root) / name))
                        bytes_freed += st.st_size
                        if not dry_run:
                            try:
                                os.unlink(name, dir_fd=rfd)
                            except OSError:
                                pass
            except OSError:
                continue
    finally:      # the slot's descriptor never outlives the walk, whatever happens in it
        if slot_fd is not None:
            os.close(slot_fd)
    if not dry_run:
        _drop_empty_file_dirs(agent_dir / "files")
    return {"removed_files": removed, "bytes_freed": bytes_freed, "dry_run": dry_run}


def _drop_empty_file_dirs(root: Path) -> None:
    """A run's files folder whose files have all aged out goes too (its index
    on its own describes nothing). The pending folder is kept."""
    if not root.is_dir():
        return
    for d in root.iterdir():
        if d.name == "pending" or not d.is_dir():
            continue
        if any(p.is_file() and not p.name.startswith(".") for p in d.iterdir()):
            continue
        for p in d.iterdir():
            p.unlink(missing_ok=True)
        try:
            d.rmdir()
        except OSError:
            pass


def sweep_history(state_dir: Path, *, now: float | None = None,
                  retention_days: int = DEFAULT_RETENTION_DAYS,
                  dry_run: bool = False) -> dict[str, Any]:
    """Prune history.jsonl entries whose `ended` timestamp is older than the
    retention window. Rewrites the file atomically — a crash mid-sweep
    leaves it exactly as it was before this call, never half-written, the
    same write-then-rename state.py itself uses. A line with no `ended`
    field at all (should not happen, but a corrupt or pre-history-field
    line must not become unremovable forever) is treated as ELIGIBLE for
    removal rather than kept indefinitely; a line that fails to PARSE at
    all is kept — this sweep must never be the reason a not-yet-understood
    but possibly valid record disappears."""
    now = time.time() if now is None else now
    cutoff = now - retention_days * 86400
    path = state_dir / state_mod.HISTORY_FILENAME
    text = _read_plain(path)
    if text is None:
        return {"kept": 0, "pruned": 0, "dry_run": dry_run}
    lines = text.splitlines()
    kept_lines: list[str] = []
    pruned = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        # A row that is not a JSON object with a numeric "ended" is kept as it
        # is and never stops the sweep (audit run 1, F37: one such row raised
        # and every slot after it went unswept).
        # A row a run made up (a list for run_id, "soon" or 1e18 for ended,
        # nesting too deep to parse) is removed like one with no "ended", so it
        # cannot live forever (audit run 3, F63); a torn line is still kept.
        try:
            e = json.loads(line)
        except RecursionError:
            pruned += 1
            continue
        except ValueError:
            kept_lines.append(line)
            continue
        if not isinstance(e, dict):
            kept_lines.append(line)
            continue
        ended = e.get("ended")
        if ended is not None and (not fsutil.safe_number(ended) or ended > now + 86400
                                  or not isinstance(e.get("run_id", ""), (str, type(None)))):
            ended = None
        if ended is not None and ended >= cutoff:
            kept_lines.append(line)
        else:
            pruned += 1
    if not dry_run and pruned:
        _atomic_write(path, ("\n".join(kept_lines) + "\n") if kept_lines else "")
    return {"kept": len(kept_lines), "pruned": pruned, "dry_run": dry_run}


def sweep_agent(agent_dir: Path, *, now: float | None = None,
                retention_days: int = DEFAULT_RETENTION_DAYS,
                dry_run: bool = False, working_days: int | None = None, live: bool = False) -> dict[str, Any]:
    """Run both sweeps for one agent directory (its one state/ folder).
    `working_days` (the engagement's own limit, engagement_working_days) ages
    the run's working data out sooner; history keeps `retention_days`."""
    result: dict[str, Any] = {
        "working_data": sweep_working_data(
            agent_dir, now=now, dry_run=dry_run, live=live,
            retention_days=retention_days if working_days is None else min(working_days, retention_days)),
        "history": {},
    }
    sdir = agent_dir / "state"
    if sdir.is_dir():
        result["history"]["run"] = sweep_history(
            sdir, now=now, retention_days=retention_days, dry_run=dry_run)
    return result


TERMS_FILE = "run-data-terms"          # in the slot, root's (run_coverage.py data-terms)


def run_terms(slot: Path) -> dict | None:
    """The engagement a run worked under and what it said about data, as root
    noted it at the run's last start; None for a run from before that."""
    try:
        d = json.loads(_read_plain(slot / TERMS_FILE) or "")
    except ValueError:
        return None
    return d if isinstance(d, dict) and d.get("engagement_id") else None


def engagement_working_days(org_dir: Path, default_days: int = DEFAULT_RETENTION_DAYS,
                            today: str | None = None, started: dict | None = None) -> tuple[int, str]:
    """(days, why): how long run working data may be kept under the
    engagement's signed terms (audit run 3, F14; owner decision 3: enforce).
    retention_days N > 0 keeps it at most N days; 0 ("destroy on engagement
    close") keeps the usual period while the engagement runs and nothing once
    its end date has passed. The approved record and a change waiting for
    approval both apply (the stricter wins). No engagement: the default.
    `started` (run_terms): a run of ANOTHER engagement keeps its own terms as
    well, or saving the next client's engagement would cancel the last one's
    promise (audit run 4); one of the same engagement follows the record, so
    an extended end date counts."""
    import datetime as _dt

    import engagement_context as ec
    today = today or _dt.date.today().isoformat()
    days, why = default_days, f"the platform's {default_days} days"
    try:
        records = ec._records_in_play(Path(org_dir))
    except ec.EngagementError:
        records, why = [], why + " (no readable engagement)"
    if started and started.get("engagement_id") not in {rec.get("engagement_id") for rec in records}:
        records = [*records, started]
    for rec in records:
        rd = rec.get("retention_days") or 0
        until = str(rec.get("valid_until") or "")
        if isinstance(rd, int) and rd > 0 and rd < days:
            days, why = rd, f"the engagement's {rd} days"
        elif rd == 0 and until and until < today:
            days, why = 0, f"the engagement closed on {until} (destroy on close)"
    return days, why


# ---------------------------------------------------------------------------
# Emptied runs: archive the audit record, then remove the folder (user
# decision 2026-11-10). Once the sweep above has aged a solo run out (no
# report, no history row, nothing written for the retention period), its
# folder still holds what invariant 6 keeps: audit.log, the step ledger, its
# start record and instruction snapshot. Those go into one compressed,
# root-only file per run under <agent>/archive/, kept forever; the SDK's own
# transcripts (.claude/) do not. Then the folder and its systemd drop-ins go.
# A finished run's drop-ins (team, scope, API key) are removed too: start and
# resume write them again, under the same slot lock this takes.
# ---------------------------------------------------------------------------
RUN_SLOT_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\.run-[0-9a-f]{8}")
UNIT_RE = re.compile(r"agenti-[a-z0-9][a-z0-9_-]*-instance@[^/@]+\.service")
START_LOCK = ".start.lock"


@contextlib.contextmanager
def slot_start_lock(slot: Path):
    """The slot's start lock (the CLI's _hold_start_lock), without waiting:
    yields False when a start or resume holds it right now."""
    fd = os.open(slot / START_LOCK, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def unit_state(unit: str) -> str:
    """systemd's ActiveState for a unit ('' when systemctl cannot say)."""
    try:
        r = subprocess.run(["systemctl", "show", unit, "-p", "ActiveState", "--value"],
                           capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def _newest_mtime(slot: Path) -> float:
    """The newest change to a file under the slot (never following a link),
    leaving out the start lock this sweep itself touches, and folders, whose
    time changes when the sweep deletes from them."""
    newest = 0.0
    for root, _dirs, files in os.walk(slot, followlinks=False):
        for name in files:
            if name == START_LOCK and root == str(slot):
                continue
            with contextlib.suppress(OSError):
                newest = max(newest, os.lstat(os.path.join(root, name)).st_mtime)
    return newest


class ArchiveIncomplete(Exception):
    """Something in the run folder cannot be archived in full: the folder is kept."""


# Left out of the archive: both engines' session transcripts (every tool
# result verbatim; not the audit record, audit run 3 F50) and the start lock.
_NOT_ARCHIVED = (".claude/", "state/conversation.json", ".tmp/")


def archive_dir(org_dir: Path, agent: str) -> Path:
    """Where an agent's archives are kept for good: outside its own folder,
    which goes when a built agent is removed (audit run 4). Older ones, made
    inside it, are moved here."""
    dest, old = Path(org_dir) / "archive" / agent, Path(org_dir) / agent / "archive"
    for d in (dest.parent, dest):
        d.mkdir(mode=0o700, exist_ok=True)
    if old.is_dir() and not old.is_symlink():
        for f in old.iterdir():
            if not (dest / f.name).exists():
                os.replace(f, dest / f.name)
        with contextlib.suppress(OSError):
            old.rmdir()
    return dest


def _archive(slot: Path, dest: Path, leave_out: tuple[str, ...] = ()) -> int:
    """The run's audit record, COMPLETE, into dest (a new .tar.gz, root 0600):
    every file of the slot but the transcripts and `leave_out` (folders), each
    streamed in full from the
    descriptor that was checked (no size cut; audit run 3, F49). A link, a FIFO,
    a run-made hard link, or a file that changed while it was copied raises
    ArchiveIncomplete, and nothing is left at dest: the caller keeps the folder
    rather than delete what was not archived."""
    import run_files
    names, odd = [], []
    for root, dirs, files in os.walk(slot, followlinks=False):
        rel_root = Path(root).relative_to(slot)
        if str(rel_root) == ".":
            dirs[:] = [d for d in dirs if d not in leave_out]
        for d in list(dirs):
            if (Path(root) / d).is_symlink():
                odd.append(str(rel_root / d))
                dirs.remove(d)
        for f in files:
            rel = str(rel_root / f) if str(rel_root) != "." else f
            if rel == START_LOCK or rel.startswith(_NOT_ARCHIVED):
                continue
            names.append(rel)
    if odd:
        raise ArchiveIncomplete(f"{odd[0]} is a link")
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for rel in sorted(names):
                st0 = os.lstat(slot / rel)
                # Attached files are root's own hard links (team copies share one).
                shared = stat.S_ISREG(st0.st_mode) and st0.st_uid == 0 and rel.startswith("files/")
                try:
                    fh, size = run_files.open_in_slot(slot, rel, single_link=not shared)
                except run_files.FilesError as e:
                    raise ArchiveIncomplete(f"{rel}: {e}")
                with fh:
                    st = os.fstat(fh.fileno())
                    info = tarfile.TarInfo(f"{slot.name}/{rel}")
                    info.size, info.mtime, info.mode = st.st_size, int(st.st_mtime), 0o600
                    try:
                        tar.addfile(info, fh)
                    except OSError as e:          # tarfile: the file ended early
                        raise ArchiveIncomplete(f"{rel} changed while it was archived ({e})")
                    if os.fstat(fh.fileno()).st_size != st.st_size:
                        raise ArchiveIncomplete(f"{rel} changed while it was archived")
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return len(names)


def prune_slot(agent: str, slot: Path, *, now: float | None = None,
               retention_days: int = DEFAULT_RETENTION_DAYS, dry_run: bool = False,
               state_of=unit_state, systemd_dir: Path | None = None) -> dict[str, Any]:
    """After sweep_agent: remove a finished run's systemd drop-ins, and archive
    then remove the run's folder once it is emptied. Everything under the
    slot's start lock, and only while its unit is inactive."""
    now = time.time() if now is None else now
    unit = f"agenti-{agent}-instance@{slot.name}.service"
    sd = Path(systemd_dir or os.environ.get("SYSTEMD_DIR", "/etc/systemd/system"))
    out: dict[str, Any] = {"pruned": False, "dropins_removed": False, "archive": None}
    if not UNIT_RE.fullmatch(unit):
        return {**out, "kept": "not a run slot"}
    with slot_start_lock(slot) as locked:
        if not locked:
            return {**out, "kept": "starting now"}
        if state_of(unit) not in ("inactive", "failed"):
            return {**out, "kept": "running"}
        dropins = sd / f"{unit}.d"
        if dropins.is_dir() and not dropins.is_symlink():
            if not dry_run:
                shutil.rmtree(dropins)
            out["dropins_removed"] = True
        import run_files
        reasons = [why for why, hit in (
            ("not a solo run", not RUN_SLOT_RE.fullmatch(slot.name)),
            ("has a report", bool(run_files.walk_regular(slot, "reports"))),
            ("has task history", bool((state_mod._slot_text(slot, "state/history.jsonl") or "").strip())),
            ("used recently", now - _newest_mtime(slot) < retention_days * 86400)) if hit]
        if reasons:
            return {**out, "kept": reasons[0]}
        dest = archive_dir(slot.parents[2], agent) / f"{slot.name}.tar.gz"
        if dest.exists():
            return {**out, "kept": f"{dest} already exists"}
        if not dry_run:
            try:
                _archive(slot, dest)
            except ArchiveIncomplete as e:
                return {**out, "kept": f"archive incomplete ({e})"}
            # The run's audit.log is append-only (audit run 3, F59): cleared
            # first, or the delete stops half way. Links are not followed.
            subprocess.run(["chattr", "-R", "-a", str(slot)], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.rmtree(slot)
        out.update(pruned=True, archive=str(dest))
    return out


def _delete(folder: Path) -> None:
    subprocess.run(["chattr", "-R", "-a", str(folder)], check=False,        # append-only audit logs (run 3, F59)
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(folder)


class RemovalRefused(Exception):
    """Nothing was removed; the message says why."""


def remove_runs(org_dir: Path, agent: str, slot: str | None = None, *, state_of=unit_state) -> list[str]:
    """Remove one run (`slot`), or every run of `agent`, on request. Each run's
    audit record is archived first (owner decision 13, 2026-11-15): its audit
    log, step ledger, start record, instructions and reports, without the
    client's data. All of them or none: what cannot be archived stops it.
    Under every slot's start lock, so nothing starts meanwhile."""
    base = Path(org_dir) / agent / "instances"
    slots = [base / slot] if slot else sorted(p for p in base.iterdir() if p.is_dir() and not p.is_symlink()) if base.is_dir() else []
    dest, stamp, made = archive_dir(org_dir, agent), time.strftime("%Y%m%d-%H%M%S"), []
    with contextlib.ExitStack() as locks:
        try:
            for s in slots:
                if not locks.enter_context(slot_start_lock(s)):
                    raise RemovalRefused(f"{s.name} is just being started")
                if state_of(f"agenti-{agent}-instance@{s.name}.service") not in ("inactive", "failed"):
                    raise RemovalRefused(f"{s.name} is still running, or systemd gave no answer about it")
            for s in slots:
                to = dest / f"{s.name}-{stamp}.tar.gz"
                try:
                    _archive(s, to, leave_out=WORKING_DATA_SUBDIRS)
                except (ArchiveIncomplete, OSError) as e:
                    raise RemovalRefused(f"the audit record of {s.name} could not be archived ({e})")
                made.append(to)
        except BaseException:
            for f in made:
                f.unlink(missing_ok=True)
            raise
        for s in slots:
            _delete(s)
    return [str(f) for f in made]


def remove_team_channel(org_dir: Path, team: str) -> str:
    """The same for a deleted team's messages."""
    folder = Path(org_dir) / "teams" / f"{team}.d"
    if not folder.is_dir() or folder.is_symlink():
        return ""
    to = archive_dir(org_dir, "teams") / f"{team}-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    try:
        _archive(folder, to)
    except (ArchiveIncomplete, OSError) as e:
        raise RemovalRefused(f"the messages of team {team} could not be archived ({e})")
    _delete(folder)
    # How far each member had read them: a new team of that name starts at its own beginning.
    for mark in Path(org_dir).glob(f"*/instances/*.team-{team}/state/team-inbox-consumed-{team}"):
        with contextlib.suppress(OSError):
            mark.unlink()
    return str(to)


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(allow_abbrev=False, prog="retention.py")
    ap.add_argument("--org-dir", required=True, type=Path)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("remove-runs", allow_abbrev=False, help="archive, then delete, an agent's runs")
    r.add_argument("--agent", required=True)
    r.add_argument("--slot", default=None)
    t = sub.add_parser("remove-team-channel", allow_abbrev=False, help="archive, then delete, a team's messages")
    t.add_argument("--team", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "remove-runs":
            print("\n".join(remove_runs(a.org_dir, a.agent, a.slot)))
        else:
            print(remove_team_channel(a.org_dir, a.team))
    except RemovalRefused as e:
        print(e)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

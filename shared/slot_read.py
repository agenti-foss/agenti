"""
slot_read.py — root reading what a run wrote, without trusting it (audit run 1, F16).

Moved out of run_files.py unchanged. Everything below a run slot's root is
written by the run's account, so root must never follow a link planted there
(reports/report.md -> /etc/shadow) or read a file swapped in after a check:
every read walks from the slot by directory descriptor, refuses a link at every
step and opens only a regular file with one name (no hard link elsewhere).
run_files re-exports these names (and FilesError), so callers are unchanged.
Stdlib only.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path


class FilesError(Exception):
    """A refusal worded for the person who caused it."""


MAX_WALK_DEPTH = 32


def walk_fd(parent_fd: int, folder: str):
    """Like os.fwalk(folder, dir_fd=parent_fd, follow_symlinks=False), yielding
    (root, dirs, files, root_fd), but every directory is opened relative to its
    parent's descriptor with O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK: a link, a
    FIFO or a device a run swapped in for a directory is refused before
    anything is opened through it. os.fwalk opened the name first and compared
    afterwards, so root could block on a FIFO or open a device a run pointed
    it at (audit run 3, F62). At most MAX_WALK_DEPTH levels deep."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK

    def rec(pfd: int, name: str, rel: str, depth: int):
        try:
            fd = os.open(name, flags, dir_fd=pfd)
        except OSError:
            return
        try:
            dirs, files = [], []
            with os.scandir(fd) as it:
                for e in it:
                    try:
                        (dirs if e.is_dir(follow_symlinks=False) else files).append(e.name)
                    except OSError:
                        continue
            yield rel, dirs, files, fd
            if depth < MAX_WALK_DEPTH:
                for d in dirs:
                    yield from rec(fd, d, f"{rel}/{d}", depth + 1)
        finally:
            os.close(fd)

    yield from rec(parent_fd, folder, folder, 0)


def _open_dir(parent_fd: int | None, name: str | Path) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    return os.open(name, flags) if parent_fd is None else os.open(name, flags, dir_fd=parent_fd)


def _plain_files(slot, folder: str, wanted) -> list[tuple[str, os.stat_result]]:
    """(name, stat) of the regular files directly in slot/<folder> whose name
    `wanted` accepts. Never follows a link; skips anything that is not a
    regular file; [] when the folder cannot be opened."""
    try:
        root = _open_dir(None, Path(slot))
    except OSError:
        return []
    try:
        d = _open_dir(root, folder)
    except OSError:
        os.close(root)
        return []
    out = []
    try:
        for name in os.listdir(d):
            if not wanted(name):
                continue
            try:
                st = os.stat(name, dir_fd=d, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                out.append((name, st))
    finally:
        os.close(d)
        os.close(root)
    return out


# --- root reading what a run wrote (audit run 1, F16) ---------------------
# Everything below a run slot's root is written by the run's account. Root
# must never follow a link planted there (reports/report.md -> /etc/shadow) or
# read a file swapped in after a check, so every read walks from the slot by
# directory descriptor, refuses a link at every step and opens only a regular
# file with one name (no hard link to somewhere else).
MAX_READ_BYTES = 64 * 1024 * 1024


def open_in_slot(slot, relpath, single_link=True):
    """(open binary file, size) for slot/<relpath>, or a FilesError. Never
    follows a link; regular, singly-linked files only (single_link=False only
    for root-written attached files, which team copies hard-link)."""
    parts = Path(relpath).parts
    if not parts or any(p in ("", ".", "..") or "/" in p for p in parts):
        raise FilesError(f"'{relpath}' is not a path inside this run.")
    opened = []
    try:
        dfd = _open_dir(None, Path(slot))
        opened.append(dfd)
        for part in parts[:-1]:
            dfd = _open_dir(dfd, part)
            opened.append(dfd)
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError:
            raise FilesError(f"'{relpath}' is not in this run.")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (single_link and st.st_nlink != 1):
            os.close(fd)
            raise FilesError(f"'{relpath}' is not a plain file of this run, so it is not read.")
        return os.fdopen(fd, "rb"), st.st_size
    except FilesError:
        raise
    except OSError:
        raise FilesError(f"'{relpath}' is not in this run (or a folder on the way is a link).")
    finally:
        for o in opened:
            os.close(o)


def list_regular(slot, folder: str, suffix: str = "") -> list[dict]:
    """The plain files directly in slot/<folder> (optionally ending in
    `suffix`), newest first: {name, bytes, mtime}. Links, hard-linked files
    and anything that is not a regular file are skipped, never followed."""
    rows = [{"name": name, "bytes": st.st_size, "mtime": st.st_mtime}
            for name, st in _plain_files(slot, folder, lambda n: not suffix or n.endswith(suffix))
            if st.st_nlink == 1]
    rows.sort(key=lambda r: (-r["mtime"], r["name"]))
    return rows


def walk_regular(slot, folder: str, suffixes: tuple[str, ...] = ()) -> list[dict]:
    """Every plain file anywhere under slot/<folder> (optionally ending in one
    of `suffixes`), newest first: {name (relative to the folder), bytes,
    mtime}. Walks by descriptor and never enters a link; sizes come from that
    walk, so no other program is ever handed a name the run chose."""
    rows = []
    try:
        base = _open_dir(None, Path(slot))
    except OSError:
        return []
    try:
        for root, _dirs, files, rfd in walk_fd(base, folder):
            for name in files:
                if suffixes and not name.endswith(suffixes):
                    continue
                try:
                    st = os.stat(name, dir_fd=rfd, follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    rel = str(Path(root).relative_to(folder) / name)
                    rows.append({"name": rel, "bytes": st.st_size, "mtime": st.st_mtime})
    except OSError:
        pass
    finally:
        os.close(base)
    rows.sort(key=lambda r: (-r["mtime"], r["name"]))
    return rows


def find_regular(slot, folder: str, name: str) -> list[str]:
    """Every plain file called `name` anywhere under slot/<folder>, as paths
    relative to the slot. Walks by descriptor and never enters a link."""
    out = []
    try:
        base = _open_dir(None, Path(slot))
    except OSError:
        return []
    try:
        for root, _dirs, files, rfd in walk_fd(base, folder):
            if name in files:
                try:
                    st = os.stat(name, dir_fd=rfd, follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    out.append(str(Path(root) / name))
    finally:
        os.close(base)
    return sorted(out)

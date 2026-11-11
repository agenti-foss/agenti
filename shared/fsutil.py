"""fsutil.py — the file helpers the root-run stores share.

The engagement, tool-settings and tool-approval stores each had their own copy
of these: look up the service account's group, then replace a file so that a
reader never sees half of it and the service account can read but not change it
(root:<group> 0640, like run-target). One copy now; each store passes its own
error class, so a failure still reads in that store's own words.
"""
from __future__ import annotations

import grp
import json
import os
from pathlib import Path


def gid_of(group: str | None, error: type[Exception] = ValueError) -> int | None:
    """The group's id; None for no group. An unknown group raises `error`."""
    if not group:
        return None
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        raise error(f"unknown group {group!r} — is the service account provisioned?") from None


def own_root_group(path: Path, gid: int | None) -> None:
    """root:<gid> 0640: the service account can READ it, nothing but root can
    write it. The chown is skipped when not root (the unit tests), where the
    file simply stays the caller's."""
    os.chmod(path, 0o640)
    if os.geteuid() == 0 and gid is not None:
        os.chown(path, 0, gid)


def write_root_owned(path: Path, text: str, gid: int | None, error: type[Exception] = OSError) -> None:
    """Write `text` to a temporary file beside `path`, give it root:<gid> 0640,
    then rename it over `path` (atomic: a crash leaves the old file). A failure
    removes the temporary file and raises `error`."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        own_root_group(tmp, gid)
        os.replace(tmp, path)
    except OSError as e:
        tmp.unlink(missing_ok=True)
        raise error(f"cannot write {path}: {e}") from None


def parse_jsonl(text: str, tail: int | None = None) -> list[dict]:
    """The JSON-object lines of a .jsonl file's text, oldest first. A torn line
    (a crash mid-append) or a line that is valid JSON but not an object (`1`) is
    skipped, so one bad line never costs the rows before it. `tail` keeps only
    the last N lines (of the file, bad ones included) before parsing."""
    lines = text.splitlines()
    if tail:
        lines = lines[-tail:]
    out = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out

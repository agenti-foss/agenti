"""fsutil.py — the file helpers the root-run stores share.

The engagement, tool-settings and tool-approval stores each had their own copy
of these: look up the service account's group, then replace a file so that a
reader never sees half of it and the service account can read but not change it
(root:<group> 0640, like run-target). One copy now; each store passes its own
error class, so a failure still reads in that store's own words.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import grp
import json
import math
import os
import stat
import subprocess
import sys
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


def safe_number(value) -> float:
    """A run-written number as a float; 0.0 for anything else (a string, a
    list, NaN, infinity, a bool, an int too big for a float). A run writes its
    own ledgers, so one bad value must never stop a reader (audit run 3, F63)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        f = float(value)
    except OverflowError:
        return 0.0
    return f if math.isfinite(f) else 0.0


def _whole(value):
    if isinstance(value, str):
        return value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(value, list):
        return [_whole(v) for v in value]
    if isinstance(value, dict):
        return {_whole(k): _whole(v) for k, v in value.items()}
    return value


MAX_NESTING = 40


def _too_deep(value) -> bool:
    level = [value]
    for _ in range(MAX_NESTING):
        level = [v for x in level for v in (x.values() if isinstance(x, dict) else x) if isinstance(v, (dict, list))]
        if not level:
            return False
    return True


def loads(text: str, constant=lambda _: None):
    """json.loads for text a run had a hand in, as a value that can be written
    out again: half a character (a lone \\ud83d escape) becomes U+FFFD, NaN and
    Infinity become null. Each of them once made a dashboard answer 500 until
    the run was deleted (audit run 4). One nested deeper than MAX_NESTING is
    refused like bad JSON: the parser takes levels its writer cannot."""
    value = json.loads(text, parse_constant=constant)
    if isinstance(value, (dict, list)) and _too_deep(value):
        raise json.JSONDecodeError("nested too deep", "", 0)
    return _whole(value) if "\\ud" in text or "\\uD" in text else value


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
            row = loads(line)
        except (ValueError, RecursionError):   # a run writes these: '[' * 200000 too (run 3, F63)
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


@contextlib.contextmanager
def root_lock(folder: Path, name: str):
    """One writer at a time for root's own appends in `folder`. The lock is a
    root-only file of its own: whoever can open a file for reading can hold its
    flock, and a run that did so to its inbox or its team's channel froze every
    post (audit run 4)."""
    fd = os.open(Path(folder) / f".{name}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# --------------------------------------------------------------------------- run-written files
def open_regular(path) -> int:
    """A read-only descriptor for `path`, refused unless it is a regular file:
    never a link (O_NOFOLLOW), and never blocking on a FIFO or device a run
    left in its folders (O_NONBLOCK; audit run 3, F67: a FIFO froze the
    agent's event loop and so its time limit). The caller closes it."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{Path(path).name} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_regular_text(path, default: str = "") -> str:
    """The text of `path` when it is a regular file; `default` when it is
    missing, a link, a FIFO, a device or a folder. Race-free (open_regular),
    where `is_file() and not is_symlink()` then `read_text()` was not: for
    root's run markers inside a slot the run can write. Other read errors
    and bad UTF-8 raise."""
    try:
        fd = open_regular(path)
    except FileNotFoundError:
        return default
    except OSError as e:
        if e.errno in (None, errno.ELOOP, errno.ENXIO):
            return default
        raise
    with os.fdopen(fd, encoding="utf-8") as f:
        return f.read()


GREP_TIMEOUT_S = 10
GREP_MAX_MATCHES = 5000
# The model's pattern runs here, in a child: Python's re cannot be interrupted,
# and a backtracking pattern held a run past its wall clock (audit run 2, F32;
# run 3, F66). It reads the descriptor the parent opened (never a path a run
# could swap), with an empty environment (no keys), and returns line numbers.
_GREP_CHILD = r"""
import json, os, re, sys
try:
    rx = re.compile(sys.argv[1], re.IGNORECASE)
except re.error as e:
    print(json.dumps({"error": str(e)})); sys.exit(0)
fd, cap, split = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4] == "splitlines"
hits, n, more = [], 0, False
with os.fdopen(fd, "r", encoding="utf-8", errors="replace", newline="") as f:
    lines = f.read().splitlines() if split else (ln.rstrip("\r\n") for ln in f)
    for n, line in enumerate(lines, 1):
        if rx.search(line):
            if len(hits) < cap:
                hits.append(n)
            else:
                more = True
print(json.dumps({"lines": hits, "total": n, "more": more}))
"""


class PatternTimeout(Exception):
    """The pattern ran longer than GREP_TIMEOUT_S and was stopped. The message
    ("took longer than ... and was stopped. Use ...") carries the advice and
    follows the caller's own subject."""


def grep_fd(fd: int, pattern: str, *, splitlines: bool = False, timeout: float = GREP_TIMEOUT_S,
            cap: int = GREP_MAX_MATCHES) -> dict:
    """{"lines": [matching line numbers, at most `cap`], "total", "more"} for
    the file open at `fd`, matched case-insensitively in a child killed after
    `timeout`. Lines are the file's own (newline-split) or, with `splitlines`,
    str.splitlines()'s. Raises PatternTimeout, re.error (a bad pattern, as
    the callers expect) or OSError. Blocks: call it off an event loop."""
    import re
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        proc = subprocess.run([sys.executable, "-I", "-c", _GREP_CHILD, pattern, str(fd), str(cap),
                               "splitlines" if splitlines else "lines"],
                              pass_fds=(fd,), env={}, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise PatternTimeout(f"took longer than {timeout:g}s and was stopped. Use a simpler pattern "
                             f"(no nested repeats such as (a+)+), or a line range.")
    finally:
        os.lseek(fd, 0, os.SEEK_SET)
    try:
        out = json.loads(proc.stdout)
    except ValueError:
        raise OSError(f"the search could not run: {proc.stderr.strip()[-200:]}")
    if "error" in out:
        raise re.error(out["error"])
    return out

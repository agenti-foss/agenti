"""
cli_bridge.py — the "one implementation, not two divergent ones" mechanism
(CLI first: the API shells out to the CLI verb).

Every route in main.py shells out to the installed `agenti` CLI binary via
`sudo -n` and parses its output. This module contains NO knowledge of the
vault layout, systemd, root-owned run-config files, or any other runtime
detail — that would be reaching past the CLI into files or systemd
directly. If a future change tightens
a CLI safety check, every API caller inherits it automatically, because
there is only one place the check lives.

WHY sudo -n (never-prompt) rather than running this whole process as root:
the API's OWN authentication (sessions and per-user keys, checked by
agenti-authd) decides whether a request may act at all; the API process
itself stays an unprivileged service account (agenti-api) with a narrow,
auditable sudoers grant for exactly this one binary (shared/agenti-api.sudoers;
configure.sh creates the account and installs the grant). `-n` is essential: if the sudoers
grant is ever missing or misconfigured, this must fail immediately with a
clear error, never hang waiting on a password prompt nobody can answer.

WHY EVERY CALL PASSES --json, EVEN FOR VERBS WHOSE SUCCESSFUL OUTPUT ISN'T
JSON (pause, resume, reports, scans, report, logs): a PRECONDITION failure
(unknown agent, no active run, vault locked, ...) always goes through
shared/agenti's die(), which is --json-aware for every verb regardless of
whether that verb's own successful output is. Passing --json unconditionally
means a failure always comes back as clean, parseable {"error": "..."}.
"""

from __future__ import annotations

import contextlib
import contextvars
import copy
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import fsutil  # noqa: E402  (standard library only, like iam.py)

# The only program this account may run as root (audit run 1, fix 2). Its sudo
# rule allows it with NO arguments: the command travels as one JSON line on
# stdin, so nothing of it (passwords, link tokens, grants) reaches sudo's log
# or the process list. See shared/api_bridge.py.
API_BRIDGE = os.environ.get("AGENTI_API_BRIDGE", "/usr/lib/agenti/api_bridge.py")
DEFAULT_TIMEOUT_S = 30.0
KILL_GRACE_S = 15.0     # after a timeout: root's own deadline is 5 s later, its kill 5 s after that

# ---------------------------------------------------------------------------
# Input validation for anything that becomes an argv element.
#
# There is no shell here (subprocess gets a list, never a string), so shell
# metacharacters are inert — `agent="enum; id"` is just a nonexistent agent
# name, confirmed by probing the live service. The real hazard is different
# and was found the same way: `agenti`'s grammar is positional, so a path
# param in the AGENT slot can escape into the CLI's TOP-LEVEL verb table.
# `GET /vault/unlock/status` became `agenti vault unlock status --json` and
# actually reached the vault verb — an operation this API deliberately has
# no route for, and `vault lock` would have been a live denial of service
# through a URL that reads like a 404.
#
# Two rules, both enforced here rather than in main.py, because this is the
# one place argv is built: a route that forgets to validate cannot exist if
# the check lives next to the thing it protects.
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Names an agent may never have, because they are words the CLI already
# dispatches on at the top level (`agenti agents`, `agenti team ...`,
# `agenti engagement ...`, `agenti dashboard`, ...): an agent with one of
# these names could never be addressed. Keep in sync with the CLI's own
# top-level dispatch in shared/agenti.
RESERVED_NAMES = frozenset({
    "new", "admin", "vault", "keys", "gui", "help", "docs", "agents", "setup", "setup-code", "verify",
    "team", "engagement", "dashboard", "models", "outputs",
})
# Report/scan filenames, which also reach argv. Uppercase is allowed here
# (engagement IDs are uppercase); a leading '-' is not, so a filename can
# never be read as a flag.
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_name(value: str, kind: str = "name") -> str:
    """Raises ValueError so FastAPI renders a 422 with this message — the
    correct status for malformed input, and it never reaches a subprocess."""
    if not NAME_RE.match(value or ""):
        raise ValueError(
            f"invalid {kind} {value!r}: must be lowercase letters, digits, "
            f"'-' or '_', starting with a letter or digit, max 64 characters")
    # Only where a name is a COMMAND WORD (agenti <agent> ..., agenti team
    # <name> ...). A user's name is only ever an option's value, so a user
    # may be called "admin" (iam.py allows it).
    if kind in ("agent", "team") and value in RESERVED_NAMES:
        raise ValueError(
            f"invalid {kind} {value!r}: that name is reserved — it is one of "
            f"the agenti CLI's own top-level commands ({', '.join(sorted(RESERVED_NAMES))}) "
            f"and cannot be used in the {kind} position")
    return value


def validate_filename(value: str) -> str:
    if not FILENAME_RE.match(value or ""):
        raise ValueError(
            f"invalid filename {value!r}: must be a plain filename — letters, "
            f"digits, '.', '-' or '_', starting with a letter or digit, and no "
            f"path separators")
    return value


class AgentiError(Exception):
    """Raised for every way a shelled-out `agenti` call can fail. `status_code`
    is chosen to be a reasonable HTTP status for main.py to return directly —
    this module doesn't import FastAPI, so it can't raise an HTTPException
    itself, but it hands back enough to construct one without guessing."""

    def __init__(self, message: str, status_code: int = 400, code: str = ""):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code            # a stable name for a refusal a page reacts to ("" = none)


class CallerToken:
    """authd's assertion of who this request is from (audit run 3, design
    item 7.3), renewed through `refresh` (the same session or key, checked by
    authd again) when it is close to expiry: a live feed outlasts one."""

    RENEW_AFTER_S = 40          # of iam.CALLER_ASSERTION_TTL_S (60): renewed with time to spare

    def __init__(self, assertion: str, refresh=None):
        self.assertion, self._refresh, self._at = assertion, refresh, time.monotonic()

    def current(self) -> str:
        if self._refresh is not None and time.monotonic() - self._at > self.RENEW_AFTER_S:
            self.assertion, self._at = self._refresh(), time.monotonic()
        return self.assertion


# Set by rbac for each authenticated request; every root call carries it.
CALLER: contextvars.ContextVar = contextvars.ContextVar("agenti_caller", default=None)


def _bridge(args: tuple, *, timeout: float, text: bool, stdin_text: str | None = None,
            stdin_file=None) -> subprocess.CompletedProcess:
    """Run `agenti <args> --json` as root through the bridge: one JSON line on
    stdin, then the body (an instruction text, or an attached file's bytes) if
    the verb takes one. Root never opens a path this account chose."""
    cmd = ["sudo", "-n", API_BRIDGE]
    token = CALLER.get()
    # Root ends the command itself a little after this side stops waiting (N01).
    line = {"argv": [*args, "--json"], "deadline": min(1800, math.ceil(timeout) + 5)}
    if token is not None:
        line["caller"] = token.current()
    header = (json.dumps(line) + "\n").encode("utf-8")
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise AgentiError("sudo is not available on this host — is agenti installed?", 500)
    pipe, proc.stdin = proc.stdin, None         # fed by the thread below, not by communicate()

    def feed() -> None:
        try:
            pipe.write(header)
            if stdin_text is not None:
                pipe.write(stdin_text.encode("utf-8"))
            elif stdin_file is not None:
                shutil.copyfileobj(stdin_file, pipe, 1 << 16)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    writer = threading.Thread(target=feed, daemon=True)
    writer.start()
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()             # sudo; root's own deadline ends the command it ran
        try:
            proc.communicate(timeout=KILL_GRACE_S)
        except subprocess.TimeoutExpired:
            for f in (proc.stdout, proc.stderr):    # never wait on a straggler holding the pipes
                with contextlib.suppress(OSError):
                    f.close()
        raise AgentiError(f"agenti {' '.join(args[:2])} did not finish within {timeout}s", 504)
    finally:
        writer.join(timeout=5)
    if text:
        # A stray non-UTF-8 byte in a report or log is shown, not a 500.
        out, err = out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _run(*args: str, timeout: float, stdin_text: str | None = None,
         stdin_file=None) -> subprocess.CompletedProcess:
    return _bridge(args, timeout=timeout, text=True, stdin_text=stdin_text, stdin_file=stdin_file)


def _unexpected(what: str, raw: str, status: int) -> "AgentiError":
    """Root's raw output never goes back to the browser: it can carry bytes a
    run planted (a link to a root-only file once came back in a 502, audit
    run 2). Nor does it go to the journal, where an enrollment link or a run's
    data would outlive the request (CodeQL, 2026-10-24): only its size and
    SHA-256 are logged, under a reference; the admin re-runs the verb at the
    console to see the output itself."""
    ref = secrets.token_hex(4)
    digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]
    print(f"[agenti-api] {what} ref={ref}: {len(raw)} chars, sha256 {digest}", file=sys.stderr)
    return AgentiError(f"{what} (ref {ref}) — an admin can see it in: journalctl -u agenti-api", status)


def _fail_text(returncode: int, stdout: str, stderr: str) -> None:
    """Shared failure path for every runner below. A precondition failure
    (the common case) went through die(), which prints clean JSON even for
    verbs whose SUCCESS output isn't JSON — try that first. Fall back to raw
    stdout/stderr only if even that isn't parseable, so nothing is silently
    swallowed."""
    stdout = stdout.strip()
    if not stdout:
        raise _unexpected(f"agenti produced no output (rc={returncode}); check that the agenti-api "
                          f"sudoers grant is installed", stderr.strip(), 500)
    try:
        data = fsutil.loads(stdout)
    except json.JSONDecodeError:
        raise _unexpected(f"agenti failed with an unexpected reply (rc={returncode})", stdout, 400)
    if isinstance(data, dict) and isinstance(data.get("error"), str):
        code = data.get("code")
        raise AgentiError(data["error"], 400, code if isinstance(code, str) else "")
    raise _unexpected(f"agenti failed with an unexpected reply (rc={returncode})", stdout, 400)


# A very short cache for the few read verbs whose answer does NOT depend on who
# is asking (the agent catalog: every signed-in user sees the same list).
# Every call costs a sudo + bash + python
# round trip (300-900 ms on the Pi), and a Settings load makes several of
# these. 3 seconds is long enough to share one page load and short enough that
# nothing visibly lags; any `admin ...` call (every create/rename/delete/build
# goes through it) empties the cache at once. Never used for per-run verbs.
_CACHEABLE_FIRST_ARGS = {"agents"}
_CACHE_TTL_S = 3.0
_read_cache: dict[tuple, tuple[float, object]] = {}


def run_agenti(*args: str, timeout: float = DEFAULT_TIMEOUT_S,
               stdin_text: str | None = None, stdin_file=None) -> dict | list:
    if args and args[0] == "admin":
        _read_cache.clear()
    if stdin_file is not None:
        return _run_agenti_uncached(*args, timeout=timeout, stdin_file=stdin_file)
    if stdin_text is None and args and args[0] in _CACHEABLE_FIRST_ARGS:
        now = time.monotonic()
        hit = _read_cache.get(args)
        if hit and now - hit[0] < _CACHE_TTL_S:
            return copy.deepcopy(hit[1])
        out = _run_agenti_uncached(*args, timeout=timeout, stdin_text=stdin_text)
        _read_cache[args] = (now, copy.deepcopy(out))
        return out
    return _run_agenti_uncached(*args, timeout=timeout, stdin_text=stdin_text)


def _run_agenti_uncached(*args: str, timeout: float = DEFAULT_TIMEOUT_S,
                         stdin_text: str | None = None, stdin_file=None) -> dict | list:
    """For verbs whose SUCCESSFUL output is JSON (the majority). Almost all
    emit an object; `findings` is the one exception (a bare JSON array),
    hence dict | list."""
    proc = _run(*args, timeout=timeout, stdin_text=stdin_text, stdin_file=stdin_file)
    if proc.returncode != 0:
        _fail_text(proc.returncode, proc.stdout, proc.stderr)
    stdout = proc.stdout.strip()
    try:
        return fsutil.loads(stdout)
    except json.JSONDecodeError:
        raise _unexpected("agenti produced an unexpected reply", stdout, 502)


def run_agenti_text(*args: str, timeout: float = DEFAULT_TIMEOUT_S) -> str:
    """For verbs whose SUCCESSFUL output is plain text, not JSON: pause,
    resume (a colored 'ok' line), reports/scans/report (a listing or a
    report's raw Markdown body), logs (raw journalctl text). --json is
    still passed (see module docstring) so a PRECONDITION failure still
    comes back as a clean, parseable error — only the SUCCESS path is
    returned verbatim, uninterpreted."""
    proc = _run(*args, timeout=timeout)
    if proc.returncode != 0:
        _fail_text(proc.returncode, proc.stdout, proc.stderr)
    return proc.stdout


def run_agenti_bytes(*args: str, timeout: float = DEFAULT_TIMEOUT_S) -> bytes:
    """For verbs whose SUCCESSFUL output is an arbitrary binary file (today
    `admin outputs-cat`: a kept output can be an image, a PDF, anything). Only
    a failure is decoded, and it is always die()'s JSON text; success bytes
    come back untouched."""
    proc = _bridge(args, timeout=timeout, text=False)
    if proc.returncode != 0:
        _fail_text(proc.returncode, proc.stdout.decode("utf-8", errors="replace"),
                   proc.stderr.decode("utf-8", errors="replace"))
    return proc.stdout

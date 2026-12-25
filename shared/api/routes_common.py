"""routes_common.py — what the routes share: the argument types, the CLI call helpers, the approval and session helpers. No route lives here.

Split out of main.py so each routes_*.py reads as one area of the API."""
from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Annotated, Optional
from fastapi import HTTPException, Query, Request
from fastapi.responses import Response as RawResponse
from pydantic import AfterValidator, BaseModel, Field

# iam.py is installed one level up (/usr/lib/agenti/iam.py) so that the
# root CLI and this service share exactly one copy. This must run BEFORE the
# local imports below (`import iam` here is evaluated before rbac's own insert).
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cli_bridge import (
    AgentiError,
    run_agenti,
    run_agenti_bytes,
    run_agenti_text,
    validate_filename,
    validate_name,
)
import docx as report_docx
import iam
import proxytrust
import sessions
from rbac import Caller, _authd, require

# Every {agent} path param and every caller-supplied filename is
# validated BEFORE it can become an argv element — see cli_bridge's own
# comment for the escape this closes (an agent called "vault" reaching the CLI's
# top-level vault verb). Declared as annotated types rather than a per-route
# dependency so the constraint is part of each signature, visible in the
# generated OpenAPI schema, and hard to omit silently.
AgentName = Annotated[str, AfterValidator(lambda v: validate_name(v, "agent"))]


TeamName = Annotated[str, AfterValidator(lambda v: validate_name(v, "team"))]


# Same regex iam.py's own validate_name() enforces for a principal — a name
# that would be refused at the CLI is refused here before it is ever built
# into an argv, same reasoning as the three names above.
PrincipalName = Annotated[str, AfterValidator(lambda v: validate_name(v, "user"))]


# Which of the user's runs of an agent ("--copy" in the CLI). Every start is
# its own isolated run in a fresh slot; this is the label that names it. Same
# name rule as every other segment: it becomes part of a path and of a systemd
# unit name. None on a start means "generate one" (the reply says which); None
# on any other route means the one run going, else the latest.
SubagentId = Annotated[str, Field(pattern=r"^sub-[1-9][0-9]?$")]     # one of a run's subagents
CopyLabel = Annotated[str, AfterValidator(lambda v: validate_name(v, "copy"))]


def _each(flag: str, values) -> list:
    """`flag value` for every value: a repeatable CLI option."""
    return [x for v in values for x in (flag, v)]


def _opt(*pairs) -> list:
    """`flag value` for every (flag, value) pair whose value is not None."""
    return [x for flag, v in pairs if v is not None for x in (flag, str(v))]


def _slot(owner: str, copy: "str | None" = None) -> list:
    """`--owner <user> [--copy <label>]` — WHICH run a per-run CLI verb acts on.
    The CLI refuses an API call without --owner, so a route can only ever name
    the run of the user it resolved here."""
    return ["--owner", owner, *(["--copy", copy] if copy else [])]


# Any free-text field that becomes a CLI argument — a password, a search
# secret, a target, a model name — has one real hazard: a leading '-' would
# be consumed as a FLAG by the CLI's own argparse/getopts, not as data (`-t
# --budget` would silently set the target to the literal string "--budget").
# subprocess is always called with a list, so this is the only injection
# shape that survives that; rejecting it up front turns it into a clear 422
# instead of a confusing failure three layers down.
def _no_leading_dash(v: str) -> str:
    # The value is never repeated in the message: this field may be a password.
    if v.startswith("-"):
        raise ValueError("may not start with '-' (it would be read as a flag)")
    return v


ArgValue = Annotated[str, AfterValidator(_no_leading_dash)]


def _no_control(v: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in v):
        raise ValueError("may not contain line breaks or control characters")
    return v


# A key or vault passphrase: it goes to root as one stdin line, so a line
# break would split it. Checked before any approval is asked for.
Passphrase = Annotated[str, Field(min_length=12, max_length=512), AfterValidator(_no_control)]
# One that already exists (unlocking the vault), so of any length: chosen at the
# terminal, it was held to cryptsetup's rules, not to ours.
ExistingPassphrase = Annotated[str, Field(min_length=1, max_length=512), AfterValidator(_no_control)]


# A grant id from authd (secrets.token_urlsafe: base64url, so about 1 in 64
# starts with '-'). Checked by its alphabet, never by the leading-dash rule,
# and always passed to the CLI as --grant=<id>.
GrantId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,128}$")]


# How many rows a list view asks for (findings, history, a team's chat): a
# positive count the CLI accepts (a negative one used to slice from the start).
Count = Annotated[int, Query(ge=1, le=99_999)]


# An engagement capability name (engagement_context.CAPABILITY_RE).
CapabilityName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]


# A run's display name (the CLI's valid_run_name re-checks it: trimmed, no
# control characters). Never an address — only what people read.
RunName = Annotated[str, Field(min_length=1, max_length=60), AfterValidator(_no_leading_dash)]


# A passkey re-authentication token (authd's reauth_webauthn_finish): what
# any approval popup sends instead of a password and 2FA code.
ReauthToken = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,64}$")]


# An enrollment or password-reset link token (iam._link_token): base64url, never
# a leading '-'. Bounded, so a junk path never reaches the root CLI (N13).
LinkToken = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_-]{15,127}$")]


# What an approval popup sends: password + 2FA code, or a passkey reauth token.
class ReauthRequest(BaseModel):
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


# The same proof for a change to one's own account (the current password).
class SelfProofRequest(BaseModel):
    current: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


ReportFile = Annotated[str, AfterValidator(validate_filename)]


# A WebAuthn credential id, as a URL path segment. base64url by construction
# (that's the whole reason base64URL, not plain base64, is used for anything
# that travels in a URL — no '/' to break path segmentation), constrained to
# that exact alphabet here so garbage in the path is a clean 422 rather than
# an opaque "no such passkey" from three layers down.
def _b64url_id_ok(v: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,512}", v):
        raise ValueError("must be a base64url credential id")
    return v


Base64UrlId = Annotated[str, AfterValidator(_b64url_id_ok)]


# Behind a reverse proxy or tunnel (agenti gui configure --behind-proxy). The unit
# sets these; absent, nothing here changes. See api/proxytrust.py.
BEHIND_PROXY = os.environ.get("AGENTI_BEHIND_PROXY", "") == "1"


CLIENT_IP_HEADER = (os.environ.get("AGENTI_CLIENT_IP_HEADER", "")
                    or proxytrust.DEFAULT_CLIENT_IP_HEADER).lower()


def _http_error(e: "AgentiError") -> HTTPException:
    """The HTTP error for a refused CLI call: its status and message, and its
    stable code (if it has one) as X-Agenti-Code, so a page reacts to the code
    instead of matching the words."""
    return HTTPException(status_code=e.status_code, detail=e.message,
                         headers={"X-Agenti-Code": e.code} if e.code else None)


def _call(*args: str, **kw) -> dict | list:
    """One CLI verb (cli_bridge.run_agenti; kw: stdin_text, stdin_file,
    timeout). A refusal becomes an HTTP error with its own status and message."""
    try:
        return run_agenti(*args, **kw)
    except AgentiError as e:
        raise _http_error(e)


def _call_text(*args: str) -> str:
    try:
        return run_agenti_text(*args)
    except AgentiError as e:
        raise _http_error(e)


def _call_bytes(*args: str) -> bytes:
    try:
        return run_agenti_bytes(*args)
    except AgentiError as e:
        raise _http_error(e)


def _owner(caller: "Caller", user: "str | None") -> str:
    """Whose run a request is about. Runs are private to the user who launched
    them: with no `user` it is the caller's own, and
    naming someone else is allowed only down the dashboard ladder
    (iam.dashboard_access — an admin may open an operator's). Only the routes
    where an admin may act for someone — view, stop, mark complete, kept
    files — take `user` at all; launching, messaging and the rest never do."""
    if user is None or user == caller.principal:
        return caller.principal
    r = _authd("dashboard_access", viewer=caller.principal, target=user)
    if not r["allowed"]:
        raise HTTPException(status_code=403,
                            detail=f"you may not open {user}'s dashboard — {r['reason']}")
    return user


def _client_addr(request: Request) -> str:
    """The source address for login throttling.

    Direct deploys use the TCP peer and never read a forwarding header: with
    nothing in front, a header is purely attacker-controlled, and honoring it
    would let one client claim a fresh address per attempt. Behind a proxy
    (--behind-proxy) every peer is 127.0.0.1, so the real address comes from
    the proxy's header, trusted only from a loopback peer. Rules and tests:
    api/proxytrust.py, shared/test_proxytrust.py."""
    peer = request.client.host if request.client else ""
    # Every line of a repeated header, joined: a proxy that appends its own
    # line (rather than one merged value) must still be the right-most entry,
    # never a copy the client sent first (audit run 1, N14).
    return proxytrust.client_addr(peer, lambda h: ",".join(request.headers.getlist(h)) or None,
                                  behind_proxy=BEHIND_PROXY, header=CLIENT_IP_HEADER)


# The link pages need no sign-in (the token is the credential), so they get
# their own brake: per address, a few dozen tries in five minutes, and at most
# four at once overall, each of which costs a root CLI process (audit run 1,
# N13). Over either limit: 429, and nothing reaches root.
LINK_WINDOW_S, LINK_MAX_PER_ADDR, LINK_MAX_INFLIGHT, LINK_ADDRS_MAX = 300, 30, 4, 10000


_link_hits: dict[str, deque] = {}


_link_lock = threading.Lock()


_link_inflight = threading.BoundedSemaphore(LINK_MAX_INFLIGHT)


class _LinkGate:
    def __init__(self, request: Request):
        # "" (behind a proxy that sent no client address) means "do not
        # throttle by address", as for login (proxytrust): falling back to
        # the TCP peer would put every caller in 127.0.0.1's one bucket.
        self.addr = _client_addr(request)

    def __enter__(self):
        now = time.monotonic()
        with _link_lock:
            if self.addr:
                q = _link_hits.pop(self.addr, None) or deque()
                while q and now - q[0] > LINK_WINDOW_S:
                    q.popleft()
                _link_hits[self.addr] = q            # most recently seen last
                if len(q) >= LINK_MAX_PER_ADDR:
                    raise HTTPException(status_code=429, detail="too many link attempts from this "
                                        "address — wait a few minutes and try again")
                q.append(now)
                while len(_link_hits) > LINK_ADDRS_MAX:   # bounded: forget the least recent
                    _link_hits.pop(next(iter(_link_hits)))
        if not _link_inflight.acquire(blocking=False):
            raise HTTPException(status_code=429, detail="the server is busy — try again in a moment")
        return self

    def __exit__(self, *exc):
        _link_inflight.release()
        return False


# ---- re-authenticating with a passkey, for ANY approval popup ---------------
# Two calls, like every WebAuthn ceremony: begin asks for the caller's OWN
# passkeys; finish has agenti-authd verify the assertion and return a
# single-use, two-minute token. The popup then performs its action with that
# token in place of a password and 2FA code; every consumer re-checks the
# token is for the same account (iam.consume_reauth_token).
def _browser_session(request: Request, caller: Caller, detail: str) -> str:
    """The signed-in browser session's id, or a 400 with `detail`: whatever
    needs a person re-authenticating in a browser cannot be done with an API
    key (invariant 9: an API key never approves)."""
    sid = request.cookies.get(sessions.COOKIE_NAME)
    if caller.via != "session" or not sid:
        raise HTTPException(status_code=400, detail=detail)
    return sid


_VERSION_RE = r"^\d+-[0-9a-f]{12}$"


def _context_view(kind: str, who: list[str], version: Optional[str] = None) -> dict:
    if version is not None:
        if not re.fullmatch(_VERSION_RE, version):
            raise HTTPException(status_code=422, detail="not a saved version id")
        out = _call("admin", "context-read", "version", kind, *who, f"--version={version}")
        return {"version": version, "version_text": out.get("text", "")}
    return _call("admin", "context-read", "view", kind, *who, "-n", "30")


def _session_for_approval(request: Request, caller: "Caller", what: str,
                          cli: str = "the matching sudo agenti command") -> str:
    """The caller's browser session, which a fresh re-authentication needs:
    an API key cannot approve anything (invariant 9)."""
    return _browser_session(request, caller, f"{what} needs a signed-in browser session: you re-enter "
                            "your password and a fresh 2FA code (or use a passkey). An API key "
                            f"cannot do it — from a terminal use {cli} instead.")


def _approve(sid: str, body, action: dict, request: Request) -> dict:
    """authd's single-use grant for exactly `action` (on the organization, the
    one resource), from the caller re-proving themselves (password + 2FA, or a
    passkey token) in this request's body."""
    return _authd("approve_action", session_id=sid, password=body.password or "",
                  reauth=body.reauth or "", totp=body.totp or "",
                  action={**action, "resource": iam.ORG_RESOURCE}, addr=_client_addr(request))


# Word documents are built in a child process: the converter parses text a
# model wrote, and this process serves every user (audit run 3, F01). The
# child has its own CPU and memory limit (docx._child_main) and a wall clock
# here; at most DOCX_CONCURRENCY build at once.
DOCX_WALL_SECONDS = 20
DOCX_CONCURRENCY = 2
_docx_slots = threading.BoundedSemaphore(DOCX_CONCURRENCY)


def _docx_bytes(md: str, title: str) -> bytes:
    import subprocess
    if not _docx_slots.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Word documents are being built for others right now; "
                                                    "try again in a moment.")
    try:
        proc = subprocess.run([sys.executable, "-I", report_docx.__file__],
                              input=json.dumps({"markdown": md, "title": title, "creator": "Agenti"},      # as UTF-8: an escape is 3 times
                                               ensure_ascii=False).encode("utf-8", "replace"),        # as long as an accented letter
                              capture_output=True, timeout=DOCX_WALL_SECONDS, env={})
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=503, detail="this report took too long to turn into a Word document. "
                                                    "Download it as HTML or print it to PDF instead.")
    finally:
        _docx_slots.release()
    if proc.returncode == 3:
        raise HTTPException(status_code=413, detail=f"this report is larger than "
                            f"{report_docx.MAX_REPORT_BYTES >> 20} MB, too large for a Word document. "
                            "Download it as HTML instead.")
    if proc.returncode != 0 or not proc.stdout.startswith(b"PK"):
        raise HTTPException(status_code=503, detail="the Word document could not be built (it ran out of "
                                                    "time or memory). Download the report as HTML instead.")
    return proc.stdout


def _docx(md: str, title: str, filename: str) -> RawResponse:
    return RawResponse(
        content=_docx_bytes(md, title),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# Operator inbox
#
# Two routes, two permissions, because they are two different powers. A note is
# recorded and reproduced in the report but NEVER reaches the model, so it is
# safe at viewer level. A message is injected into the live conversation, so it
# is operator level — it steers a process that touches networks.
#
# Neither can widen what the agent may DO: the tool allow-list and the scope
# boundary are enforced in the tool layer and by root, not by the prompt
#. That is what makes a chat channel defensible on this
# platform specifically, and it is proven rather than asserted — a message
# instructing an out-of-scope scan was sent to a live run and the boundary
# still refused the target.
# ---------------------------------------------------------------------------
# A say/note body (and a start's instructions): sent to root on stdin, never as
# an argument, because any local account can read a process's command line
# (audit run 3, F24). Still one line, as it always was.
InboxText = Annotated[str, Field(min_length=1, max_length=1 << 20), AfterValidator(_no_control)]


class InboxRequest(BaseModel):
    body: InboxText


# ---------------------------------------------------------------------------
# Files an operator attaches to a run. The browser
# sends a file's raw bytes (not a multipart form, so no extra dependency);
# they are spooled to an anonymous temp file — no name on disk — and piped
# to `agenti ... attach -` on stdin. Root never opens a path this account
# chose. Every rule (names, limits, where it goes) is the CLI's
# (run_files.py); the cap here only stops a huge body filling the disk.
# ---------------------------------------------------------------------------
UPLOAD_MAX_BYTES = 100 * 1024 ** 2          # = run_files.MAX_FILE_BYTES


UploadName = Annotated[str, Field(min_length=1, max_length=255)]


AttachedName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")]


# The spool lives in this service's private, RAM-backed /tmp: at most this many
# uploads at once (so at most this many times UPLOAD_MAX_BYTES), and a spool is
# closed, so freed, however its request ends (audit run 2).
UPLOAD_CONCURRENCY = 3


_upload_slots = asyncio.Semaphore(UPLOAD_CONCURRENCY)


async def _spool_upload(request: Request):
    import tempfile
    f = tempfile.TemporaryFile()
    try:
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > UPLOAD_MAX_BYTES:
                raise HTTPException(status_code=413, detail="that file is larger than the 100 MB limit.")
            f.write(chunk)
        if not size:
            raise HTTPException(status_code=400, detail="that file is empty.")
        f.seek(0)
        return f
    except BaseException:
        f.close()
        raise


async def _attach(request: Request, *args: str) -> dict:
    from starlette.concurrency import run_in_threadpool
    if _upload_slots.locked():
        raise HTTPException(status_code=429, detail=f"{UPLOAD_CONCURRENCY} uploads are already in progress; "
                                                    f"try again when one has finished.")
    async with _upload_slots:
        f = await _spool_upload(request)
        try:
            return await run_in_threadpool(_call_stdin, f, *args)
        finally:
            f.close()


def _call_stdin(f, *args: str) -> dict:
    return _call(*args, stdin_file=f, timeout=180)


# The live stream. Server-sent events rather than a WebSocket because SSE is
# a plain GET: the browser's EventSource sends the session cookie and this
# route authorizes through the same require() dependency as every other
# read — no second auth path for a WebSocket handshake. The API process
# cannot read state files itself (the org directory is 0750 root:<service
# account>), so the server polls the same two CLI verbs the GUI would
# otherwise poll from the browser and forwards only what CHANGED — one
# connection per open tab instead of N tabs each hammering sudo, and the
# browser sees a new finding within STREAM_POLL_S of it landing on disk.
# Measured on the Pi: status ≈0.3s, findings ≈0.06s per poll.
STREAM_POLL_S = 2.0          # while a run is active


STREAM_IDLE_POLL_S = 6.0     # nothing running: cheap to keep open, no need to hurry


STREAM_MAX_S = 6 * 3600      # a tab left open reconnects (EventSource does that itself)


STREAM_REAUTH_S = 30.0       # how often an open stream re-checks who may see it


STREAM_MAX_PER_USER = 6      # open live feeds per signed-in user


STREAM_MAX_TOTAL = 48        # and on the whole box (audit run 1, N03)


_streams: dict[str, int] = {}


_streams_lock = threading.Lock()


_STREAM_AUTH = require("agent:read")


def _sse(event: str, data) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


def _stream_take(principal: str) -> str:
    """'' when a stream slot was taken for `principal`, else why not."""
    with _streams_lock:
        if sum(_streams.values()) >= STREAM_MAX_TOTAL:
            return "the server has too many live feeds open — reload the page in a minute"
        if _streams.get(principal, 0) >= STREAM_MAX_PER_USER:
            return (f"you have {STREAM_MAX_PER_USER} live feeds open already — close a tab "
                    f"you no longer need, then reload")
        _streams[principal] = _streams.get(principal, 0) + 1
        return ""


def _stream_give(principal: str) -> None:
    with _streams_lock:
        n = _streams.get(principal, 0) - 1
        if n > 0:
            _streams[principal] = n
        else:
            _streams.pop(principal, None)


async def _stream_still_allowed(request: Request, caller: "Caller", user: "str | None") -> str:
    """'' while the viewer may still see this stream, else why not. The
    permission, the session (revoked, logged out, disabled) and the dashboard
    ladder are asked again, so a feed stops soon after any of them is taken
    away (audit run 1, F32)."""
    try:
        now = await _STREAM_AUTH(request)
        if now.principal != caller.principal:
            return "you are signed in as someone else now"
        await asyncio.to_thread(_owner, now, user)
        return ""
    except HTTPException as e:
        return str(e.detail)

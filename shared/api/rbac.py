"""
rbac.py — authentication and authorization for every API route.

One dependency, declared by every route, resolving:

    credential  ->  principal  ->  role  ->  permission on the organization

The permission is not inferred from the URL. Each route names its permission
explicitly, and the one resource there is — the organization — is what it is
checked against. **A route that declares no permission gets no access** — there is no fallback that grants, so a new endpoint added without a
decision about who may call it fails closed rather than inheriting one.

WHERE THE ANSWERS COME FROM
---------------------------
Nothing here opens a database. Every question — "is this session valid",
"whose key is this", "may they do this" — is asked of agenti-authd over its
Unix socket (authd_client.py), and the decision is logged THERE, by a process
this one cannot write to. authd re-opens iam.db per request, so a key revoked
by the CLI stops working on the very next call.
"""

from __future__ import annotations

import math
import sys
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import iam  # noqa: E402  — for the permission catalog and resource grammar ONLY; never opened
import cli_bridge  # noqa: E402
import sessions  # noqa: E402
from authd_client import AuthdError, call as authd_call  # noqa: E402


@dataclass(frozen=True)
class Caller:
    """Who is making this request, and how they proved it. Routes thread the
    principal into the CLI (--owner, --author, --by) so every record names a
    person rather than the service account."""
    principal: str
    via: str                      # "key" | "session"
    totp_enrolled: bool = False
    mfa_setup_required: bool = False
    # authd's signed statement of who this is, for authorize and for root
    # (design item 7.3); `token` renews it for a long request (a live feed).
    assertion: str = field(default="", repr=False)
    token: object = field(default=None, repr=False, compare=False)


# A session that is real but must not be used for anything except setting
# up the second factor its policy requires (iam.two_factor_required). The
# list is the smallest set that lets a person comply: who am I, enroll, and
# leave. /auth/password is deliberately NOT here — it is a credential change
# on an account the policy says is under-protected.
MFA_SETUP_ALLOWED_PATHS = frozenset({
    "/auth/me", "/auth/logout", "/auth/mfa/enrol/start", "/auth/mfa/enrol/confirm",
    # A passkey satisfies the 2FA requirement on its own (see
    # iam.mfa_setup_required's docstring) — registering one is a second,
    # equally valid way to comply, so a confined session must be able to
    # reach it exactly like TOTP enrollment above.
    "/auth/webauthn/register/start", "/auth/webauthn/register/finish",
})


def _authd(op: str, **fields) -> dict:
    """Relay a refusal with authd's own status and message — a 401 from
    authd is a 401 here, a 503 ("the authentication service is not
    reachable") is a 503, so a client sees the real cause."""
    try:
        return authd_call(op, **fields)
    except AuthdError as e:
        # A lockout says when to try again, as the standard header.
        headers = {"Retry-After": str(math.ceil(e.retry_after))} if e.retry_after else {}
        if e.code:
            headers["X-Agenti-Code"] = e.code
        raise HTTPException(status_code=e.status, detail=e.message, headers=headers or None)


def _authenticate(request: Request) -> Caller:
    """Two credential types, ONE resulting Caller — so every route's permission
    check is identical regardless of how the caller proved who they are, and no
    route can accidentally be laxer for one than the other.

    A session cookie is tried first: a browser sends it automatically, and a
    caller holding both almost certainly means a human in the GUI."""
    sid = request.cookies.get(sessions.COOKIE_NAME)
    if sid:
        r = _authd("authenticate", session_id=sid)
        sessions.check_csrf(request, r["csrf"])
        needs_mfa = bool(r.get("mfa_setup_required"))
        if needs_mfa and request.url.path not in MFA_SETUP_ALLOWED_PATHS:
            # 403, not 401: the session IS valid, and sending the person back
            # to the login page would loop. The structured `code` is what the
            # GUI's fetch wrapper keys on to route them to Settings instead.
            raise HTTPException(
                status_code=403,
                detail={"code": "mfa_setup_required",
                        "message": "two-factor authentication is required for this "
                                   "account and has not been set up yet — enroll an "
                                   "authenticator app in Settings before doing "
                                   "anything else"})
        return Caller(r["principal"], "session", totp_enrolled=bool(r.get("totp_enrolled")),
                      mfa_setup_required=needs_mfa, assertion=r.get("assertion", ""),
                      token=cli_bridge.CallerToken(
                          r.get("assertion", ""),
                          lambda: _authd("authenticate", session_id=sid).get("assertion", "")))

    authorization = request.headers.get("authorization", "")
    scheme, _, presented = authorization.partition(" ")
    if scheme.lower() != "bearer" or not presented:
        raise HTTPException(
            status_code=401,
            detail="not authenticated — sign in at /auth/login, or send "
                   "Authorization: Bearer agk_<prefix>_<secret>")
    r = _authd("authenticate_key", key=presented)
    return Caller(r["principal"], "key", assertion=r.get("assertion", ""),
                  token=cli_bridge.CallerToken(
                      r.get("assertion", ""),
                      lambda: _authd("authenticate_key", key=presented).get("assertion", "")))


async def _authenticate_for_request(request: Request) -> Caller:
    """_authenticate, off the event loop, then the caller's assertion set for
    every root call this request makes (cli_bridge.CALLER). Async on purpose:
    a context variable set here reaches the route (run in a worker thread with
    a copy of this context); one set in a sync dependency would not."""
    caller = await run_in_threadpool(_authenticate, request)
    cli_bridge.CALLER.set(caller.token)
    return caller


def require(permission: str):
    """Build the dependency a route declares. Usage:

        @app.post("/agents/{agent}/start")
        def start(agent: AgentName, body: StartRequest,
                  caller: Caller = Depends(require("agent:start"))) -> dict:

    The resource is always the organization, so no route has to construct a
    resource string and get it wrong."""
    if permission not in iam.PERMISSIONS:
        # Raised at import time, not request time: a typo'd permission is a
        # deploy-time failure, never a silent always-deny in production.
        raise RuntimeError(
            f"route declares unknown permission {permission!r}. "
            f"Valid: {', '.join(iam.PERMISSIONS)}")

    async def dependency(request: Request) -> Caller:
        caller = await _authenticate_for_request(request)
        r = await run_in_threadpool(_authd, "authorize", assertion=caller.assertion,
                                    permission=permission)
        if not r["allowed"]:
            # 403 with the reason: the caller IS authenticated, so telling
            # them which permission they lack is helpful rather than leaky —
            # they already know who they are, and an opaque denial is the
            # thing that makes people demand admin.
            raise HTTPException(
                status_code=403,
                detail=f"{caller.principal} lacks {permission} — {r['reason']}")
        return caller

    return dependency


def authenticated():
    """Authenticate, but require no specific permission.

    For the handful of routes that every valid principal must be able to call
    regardless of role: "who am I" and "what can I do"."""
    return _authenticate_for_request


def resolved_access(principal: str) -> dict:
    """{"role", "permissions"}: what this principal may do, in one answer (the
    GUI's first question, so it never has to probe endpoints to find out)."""
    return _authd("permissions", principal=principal)


__all__ = ["Caller", "require", "authenticated", "resolved_access", "Depends",
           "MFA_SETUP_ALLOWED_PATHS"]

"""
sessions.py — the session COOKIE and the CSRF check.

The session store itself is agenti-authd's (a store the web tier could write is
one a compromised web tier could forge). What is left here is what only the
HTTP layer can do: put the session id in a cookie with the right flags, take it
back out, and check the CSRF header against the value authd returned.

THE COOKIE, AND THE FLAG THAT FOLLOWS THE BIND
----------------------------------------------
HttpOnly (no JS access), SameSite=Strict (no cross-site sends), Path=/, and
Secure ONLY when the service is actually serving HTTPS — a Secure cookie is
never sent over plain HTTP, so setting it unconditionally would break login on
a loopback install, and NOT setting it on a LAN install would hand the session
to anyone on the network. configure.sh (agenti gui configure) permits a
non-loopback bind only with TLS configured, and in that case sets AGENTI_TLS=1 on the unit, which is what
SECURE_COOKIE reads. The flag and the bind are one decision, not two.

CSRF: SameSite=Strict already blocks cross-site form posts in every browser that
implements it, and a required X-Agenti-CSRF header echoing a per-session value
is the belt to those suspenders — the same double-layer shape used for the tool
allow-list and for scope filtering in research-agent.
"""

from __future__ import annotations

import os
import re
import secrets

from fastapi import HTTPException, Request, Response

COOKIE_NAME = "agenti_session"
CSRF_HEADER = "x-agenti-csrf"
# "1" when the BROWSER is on HTTPS: either this process serves TLS itself, or a
# trusted proxy/tunnel on the same host terminates it (--behind-proxy). Both
# cases come from the one decision in configure.sh (agenti gui configure).
SECURE_COOKIE = os.environ.get("AGENTI_TLS", "") == "1"
# Cookie lifetimes only. The authoritative lifetimes live in authd.py; these
# mirror them so the browser drops the cookie at about the time the row
# would have expired anyway. A mismatch is harmless: authd decides.
SESSION_TTL_S = 8 * 60 * 60
PENDING_TTL_S = 5 * 60


def set_cookie(response: Response, session_id: str, *, pending: bool = False) -> None:
    response.set_cookie(
        COOKIE_NAME, session_id,
        httponly=True, samesite="strict", path="/",
        max_age=PENDING_TTL_S if pending else SESSION_TTL_S,
        secure=SECURE_COOKIE,
    )


def clear_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")


# The reads a browser makes by itself, where no header can be set: a download
# link and an EventSource. They may carry the value as ?csrf= instead.
_QUERY_CSRF_PATH = re.compile(r"^/(?:agents/[^/]+/(?:report\.docx|stream)|teams/[^/]+/(?:report\.docx|stream)"
                              r"|outputs/[^/]+/[^/]+)$")


def check_csrf(request: Request, csrf: str) -> None:
    """Only for cookie-authenticated requests, and for EVERY method. The
    cookie reaches any port of this host (browsers do not scope cookies by
    port), so another local account's server could receive it; the csrf value
    lives in this origin's own storage, which no other port can read, and
    without it the cookie gets nothing, reads included (audit run 3, N12).
    A bearer key is not an ambient credential: no check applies to it."""
    if request.method == "OPTIONS":
        return
    presented = request.headers.get(CSRF_HEADER, "")
    if not presented and request.method in ("GET", "HEAD") and _QUERY_CSRF_PATH.match(request.url.path):
        presented = request.query_params.get("csrf", "")
    if not presented or not secrets.compare_digest(presented, csrf):
        if request.method in ("GET", "HEAD"):
            # A read without it: this browser tab has no record of signing in
            # (another port, or cleared storage). 401, so the page signs in again.
            raise HTTPException(
                status_code=401,
                detail=f"sign in again: this request did not carry the {CSRF_HEADER} value "
                       f"from this browser's sign-in")
        raise HTTPException(
            status_code=403,
            detail=f"missing or invalid {CSRF_HEADER} header. Cookie-authenticated "
                   f"requests must echo the csrf value returned by /auth/login.")

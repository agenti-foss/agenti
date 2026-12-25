"""
main.py — thin API layer over the `agenti` CLI: the app, its middleware and
error handlers, and the GUI mount. The routes are in routes_*.py, one module per
area (auth, platform, users, outputs, settings, review, engagement, runs,
teams); what they share is in routes_common.py.

Every route does exactly two things: check a permission, then build the
equivalent `agenti` argv and call cli_bridge.run_agenti()/run_agenti_text(). No
route touches the vault, systemd, or any harness file directly — see
cli_bridge.py's own docstring for why that matters. If you're adding a route and
find yourself reaching for a file path or a systemctl call instead of an `agenti`
sub-command, stop: either the CLI needs that verb added first, or this route
doesn't belong here.

EVERY ROUTE NAMES ITS PERMISSION. `caller: Caller = Depends(require("..."))` is
not decoration — it IS the authentication and the authorization check, and the
`Caller` it returns is the authenticated principal, threaded into mutating CLI
calls so attribution records a person rather than the service account. A route
that omits it gets neither check, which is why every one has it and why that is
auditable by grepping routes_*.py for `Depends(require(`.

Deliberately NOT exposed:
  - purge                       — CLI-only interactive typed-name confirmation
  - export                      — writes outside the vault to a caller path
  - set-key                     — needs a silent-prompt secret, not a body
  - evidence                    — raw multi-file dump, lower priority
  - logs -f (follow)            — needs streaming; logs (bounded, -n) is here instead
  - creating accounts or granting/restoring authority without a grant: the web
    tier opens neither identity store, and every such change needs a
    re-authenticated, single-use grant agenti-authd mints (invariant 9).
  - vault lock/passphrase change/disable — terminal only. The web may turn the
    vault on (decision 6) and unlock it after a restart (user's decision,
    2026-12-22), each behind a fresh grant, the passphrase in the request body
    and on stdin only.
  - keys lock/passphrase change/reset, and reading a key in any form —
    terminal only. The web may unlock the API keys and set their FIRST key
    passphrase (operator decision 2026-11-08), each behind a fresh grant.
"""
from __future__ import annotations

import logging
import os
import re
import sys
import traceback
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from routes_common import BEHIND_PROXY
from bodylimit import BodyLimit
import proxytrust
import routes_common  # noqa: F401  (sets up the import path first)

import routes_auth
import routes_platform
import routes_users
import routes_outputs
import routes_settings
import routes_review
import routes_engagement
import routes_runs
import routes_teams

# uvicorn's access log goes to the journal, and an unused enrollment or reset
# link in it is a working credential (audit run 2, confirmed live): the token
# part of those paths is blanked before the line is written. The pages' own
# links carry it after "#", which never reaches the server, and the calls in
# the body (audit run 4): the path form is only a page cached before that. A
# ?token= (a link sent before the "#", audit run 3 F05) is blanked too.
_LINK_PATH = re.compile(r"^(/(?:enrol|password-reset)/)[^/?#\s]+")
# csrf= too: the four browser-made reads (a download link, the live feed) carry
# the session's second secret in the query, and it never belongs in a log
# (audit run 3, N12).
_TOKEN_QUERY = re.compile(r"([?&](?:token|csrf)=)[^&#\s]*")


def redact_link_tokens(path: str) -> str:
    return _TOKEN_QUERY.sub(r"\1<token>", _LINK_PATH.sub(r"\1<token>", path))


class _RedactLinkTokens(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = (*args[:2], redact_link_tokens(args[2]), *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactLinkTokens())


app = FastAPI(
    # FastAPI's own explorer would publish a map of every route to anyone,
    # signed in or not, and load its page from a third-party CDN.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


if BEHIND_PROXY:
    # Answer only to this deploy's own public name (plus loopback for health
    # checks). A loopback service that answers to ANY Host can be reached by
    # DNS rebinding or a misrouted proxy vhost.
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=proxytrust.allowed_hosts(os.environ.get("AGENTI_HOSTNAME", "")))


# Pages, scripts and stylesheets must never be served stale: a browser or the
# Cloudflare edge holding an old settings.js against a new settings.html broke
# whole Settings tabs (2026-10-05). "no-cache" means "check with the server
# before using a stored copy" — the ETag makes that check cheap. Deploys also
# stamp ?v=<hash> on every script and stylesheet link (packaging/install-tree.sh).
_REVALIDATE_SUFFIXES = (".html", ".js", ".css", "/")


@app.middleware("http")
async def _gui_cache_policy(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path.endswith(_REVALIDATE_SUFFIXES) and "cache-control" not in response.headers:
        response.headers["Cache-Control"] = "no-cache"
    # Framed only by this same origin (the admin's dashboard pop-up frames a
    # page of its own): another origin on the same site could otherwise frame
    # a signed-in page and steer one-click approvals (audit run 2, confirmed
    # live). The referrer stays on this origin, so a link token in the address
    # bar is never sent elsewhere.
    response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'self'")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


# Added last, so it runs first: an oversized body is refused before any other
# middleware, the sign-in check or a parse sees it (bodylimit.py, audit run 3 N02).
app.add_middleware(BodyLimit)


@app.exception_handler(RequestValidationError)
async def _validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """A 422 names the field and what is wrong with it, and never repeats
    what was sent. FastAPI's default echoes each value back (`input`), and
    a field may be a password, a 2FA code or an API key."""
    detail = [{k: err[k] for k in ("loc", "msg", "type") if k in err} for err in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(detail)})


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """A truly uncaught exception (a real bug) still answers with one JSON
    object, not FastAPI's plain-text 500. It does not shadow HTTPException's
    own handler (Starlette picks the most specific match). The traceback goes
    to stderr with a reference, via print(): uvicorn's own loggers would not
    emit this one. The client gets only the reference and a generic message,
    never internal paths or logic."""
    ref = uuid.uuid4().hex[:12]
    print(f"[agenti-api] unhandled exception [ref={ref}] on "
          f"{request.method} {redact_link_tokens(request.url.path)}", file=sys.stderr)
    traceback.print_exc(file=sys.stderr)
    return JSONResponse(
        status_code=500,
        content={"error": f"an unexpected error occurred (ref={ref}) — "
                          f"see journalctl -u agenti-api for the real cause"})


# The routes, one module per area. Starlette matches in registration order;
# none of these paths shadow each other (the route golden checks every one).
for _module in (routes_auth, routes_platform, routes_users, routes_outputs, routes_settings, routes_review, routes_engagement, routes_runs, routes_teams):
    app.include_router(_module.router)


# ---------------------------------------------------------------------------
# The web GUI — static files, served by THIS service.
#
# Mounted LAST, on purpose: Starlette matches routes in registration order,
# so every API route above wins and the mount only sees what nothing else
# claimed. Serving the pages from the same origin as the API is what makes
# the session cookie (HttpOnly, SameSite=Strict — sessions.py) work at all
# without CORS or a second service; a separate GUI process on another port
# would be a different site to the browser and the cookie would never be
# sent. There is no new execution path here — the pages call the routes
# above, and only those.
#
# The directory is installed next to this file (packaging/install-tree.sh); a checkout
# without it (or a dev sandbox) still imports and serves the API — the GUI
# is additive, and its absence is a warning, not a crash.
# ---------------------------------------------------------------------------
GUI_DIR = Path(__file__).resolve().parent / "gui"

if GUI_DIR.is_dir():
    from fastapi.staticfiles import StaticFiles
    app.mount("/", StaticFiles(directory=str(GUI_DIR), html=True), name="gui")
else:
    print(f"[agenti-api] no GUI directory at {GUI_DIR} — API only", file=sys.stderr)

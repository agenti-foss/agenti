"""routes_auth.py — web routes for sign-in and out, the session, own-account changes (password, 2FA), passkeys, first-run setup and the re-authentication popup's passkey step.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

from typing import Annotated, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from routes_common import (
    ArgValue,
    BEHIND_PROXY,
    Base64UrlId,
    CLIENT_IP_HEADER,
    GrantId,
    PrincipalName,
    ReauthRequest,
    ReauthToken,
    SelfProofRequest,
    _LinkGate,
    _browser_session,
    _call,
    _client_addr,
)
import paths
import sessions
from authd_client import AuthdError, call as authd_call
from rbac import Caller, _authd, authenticated, require, resolved_access

router = APIRouter()


# ---------------------------------------------------------------------------
# Login — password, then TOTP when enrolled
#
# Two steps, two endpoints, and a SHORT-LIVED pending session between them. The
# pending session is what remembers "this browser proved the password" without
# granting anything: rbac refuses it for every real route, and it expires in
# minutes rather than hours.
#
# None of it happens in this process: the password goes to agenti-authd over
# its socket, which alone reads the hash and creates the session row; what
# comes back is a session id for the cookie. (This process does see the
# password in flight, since it terminates TLS: authd.py's docstring says so.)
# ---------------------------------------------------------------------------
# Field caps refuse an oversized sign-in with a 422 before agenti-authd sees it:
# authd reads at most 64 KB per request and dropped the connection on more,
# which surfaced as a 500 (audit run 3, N02). 1024 = iam.MAX_PASSWORD_LENGTH.
class LoginRequest(BaseModel):
    user: str = Field(max_length=128)
    password: str = Field(max_length=1024)


@router.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response) -> dict:
    r = _authd("login", principal=body.user, password=body.password,
               addr=_client_addr(request))
    pending = bool(r["pending"])
    sessions.set_cookie(response, r["session_id"], pending=pending)
    return {
        "user": r["principal"],
        "totp_required": r["totp_required"],
        "mfa_setup_required": bool(r.get("mfa_setup_required")),
        "must_change_password": r["must_change_password"],
        # The CSRF value is returned in the BODY, not a cookie: a value the
        # browser stores and replays automatically would defeat the point.
        "csrf": None if pending else (r.get("csrf") or ""),
    }


class TotpRequest(BaseModel):
    code: str = Field(max_length=64)


@router.post("/auth/totp")
def totp(body: TotpRequest, request: Request, response: Response) -> dict:
    sid = request.cookies.get(sessions.COOKIE_NAME)
    if not sid:
        raise HTTPException(status_code=401, detail="no pending login — POST /auth/login first")
    # authd verifies the code AND rotates the session id on success — the
    # standard session-fixation defense, done where the rows live.
    r = _authd("totp", session_id=sid, code=body.code, addr=_client_addr(request))
    sessions.set_cookie(response, r["session_id"])
    return {"user": r["principal"], "authenticated": True,
            "csrf": r["csrf"], "note": r.get("note", "")}


@router.post("/auth/logout")
def logout(request: Request, response: Response) -> dict:
    sid = request.cookies.get(sessions.COOKIE_NAME)
    if sid:
        try:
            authd_call("logout", session_id=sid)
        except AuthdError:
            # The cookie is cleared regardless: a client calling logout wants
            # to end up logged out. If authd was unreachable the row outlives
            # the cookie until its TTL, which is the same as closing the tab.
            pass
    sessions.clear_cookie(response)
    # Always 200: whether a session existed is not information worth leaking,
    # and a client calling logout wants to end up logged out either way.
    return {"logged_out": True}


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------
@router.get("/auth/me")
def me(caller: Caller = Depends(authenticated())) -> dict:
    """Who am I and what may I do — the GUI's first call, so it can render the
    right controls rather than discovering its permissions by collecting 403s.

    Deliberately requires NO permission beyond a valid credential: any signed-in
    user must be able to ask who they are."""
    access = resolved_access(caller.principal)
    return {
        "user": caller.principal,
        "authenticated_via": caller.via,
        "role": access["role"],
        "permissions": list(access["permissions"]),
        # Every page's top bar asks this, so every page can say it (the
        # vault-locked banner; only an admin gets its Unlock button).
        "vault_locked": paths.vault_locked(),
        # Session callers only (a key has no second factor): whether 2FA is
        # enrolled, and whether the require-2fa policy is holding this session
        # to the enrollment routes until it is (rbac.MFA_SETUP_ALLOWED_PATHS).
        "totp_enrolled": caller.totp_enrolled,
        "mfa_setup_required": caller.mfa_setup_required,
    }


# ---------------------------------------------------------------------------
# Self-service account management.
#
# The API still cannot write iam.db directly — that has not changed. What
# changed is that `agenti admin self ...` (shared/iam.py) is a narrow,
# root-gated CLI verb the API IS allowed to invoke (it is deliberately absent
# from shared/agenti's IAM_WRITE_VERBS refusal list), and every subcommand
# re-proves the caller's CURRENT password — and current 2FA code, if
# enrolled — before touching anything. That re-proof is what makes it safe:
# a forged session or a compromised API process holds neither, so this
# still defeats exactly the attack the read-only iam.db property exists to
# stop. See shared/agenti's IAM_WRITE_VERBS comment and
# iam.reauthenticate_self()'s docstring for the full reasoning.
# ---------------------------------------------------------------------------
def _self_proof(body) -> list[str]:
    """How a self-service change proves it's really you: a passkey token, or
    your current password (and 2FA code, once you have one)."""
    if getattr(body, "reauth", None):
        return [f"--reauth={body.reauth}"]
    out = [f"--current={body.current or ''}"]
    if body.totp:
        out.append(f"--totp={body.totp}")
    return out


class ChangePasswordRequest(BaseModel):
    current: Optional[ArgValue] = None
    new: ArgValue
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None
    # From /auth/password/start: the page re-authenticates first, then shows
    # the new-password box (operator note 2026-11-08, like 2FA set-up).
    grant: Optional[GrantId] = None


@router.post("/auth/password/start")
def change_password_start(body: SelfProofRequest, request: Request,
                          caller: Caller = Depends(authenticated())) -> dict:
    """Re-authenticate before the new password is chosen. Writes nothing;
    returns a single-use grant for one password change of this account."""
    return _call("admin", "self", "password-start", caller.principal, *_self_proof(body),
                 "--addr", _client_addr(request))


@router.post("/auth/password")
def change_password(body: ChangePasswordRequest, request: Request,
                    caller: Caller = Depends(authenticated())) -> dict:
    proof = [f"--grant={body.grant}"] if body.grant else _self_proof(body)
    args = ["admin", "self", "password", caller.principal, *proof,
            f"--new={body.new}", "--addr", _client_addr(request)]
    return _call(*args)


@router.post("/auth/mfa/enrol/start")
def mfa_enrol_start(body: SelfProofRequest, request: Request,
                    caller: Caller = Depends(authenticated())) -> dict:
    """Returns a candidate secret, its otpauth:// URI, and a single-use
    `grant` /confirm consumes instead of asking for the password/2FA code a
    second time — see confirm_totp_enrolment()'s docstring for why the
    two-step shape exists, and iam.py's mint_action_grant call in the
    mfa-start dispatch for why re-authenticating only once here is safe.
    Writes NOTHING itself. The GUI renders the URI as a QR code client-side."""
    args = ["admin", "self", "mfa-start", caller.principal, *_self_proof(body),
            "--addr", _client_addr(request)]
    return _call(*args)


class MfaConfirmRequest(BaseModel):
    # Deliberately NO current/totp fields — see mfa_enrol_start's docstring
    # and iam.py's mfa-confirm dispatch: /start already re-authenticated and
    # minted a single-use grant bound to this exact secret, so asking again
    # here would be both redundant and actively broken (the same OLD 2FA
    # code sent twice trips its own replay defense) — the identical class of
    # bug already found and fixed once for WebAuthn register/finish, below.
    grant: GrantId
    secret: ArgValue
    code: ArgValue


@router.post("/auth/mfa/enrol/confirm")
def mfa_enrol_confirm(body: MfaConfirmRequest, request: Request,
                      caller: Caller = Depends(authenticated())) -> dict:
    """Commits the secret from /start — but only after proving a CURRENT
    code was actually generated from it, so a mistyped secret or a clock
    problem cannot leave the account enrolled in something it cannot
    authenticate with later. The re-authentication itself already happened
    at /start; `grant` is what proves that here without asking again.
    Returns fresh recovery codes, shown once."""
    return _call("admin", "self", "mfa-confirm", caller.principal,
               f"--grant={body.grant}", "--secret", body.secret, "--code", body.code)


# ---------------------------------------------------------------------------
# WebAuthn / passkeys.
#
# Registration mirrors the mfa-start/mfa-confirm shape above: two round
# trips, current password (+ current 2FA if enrolled) proven only at the
# FIRST one (because a hijacked session cookie holds neither), with the
# second trusting a single-use grant instead of asking again — the same
# reasoning, applied to a real WebAuthn ceremony rather than a TOTP secret.
# What's different is where the actual verification happens — a real attestation
# needs real elliptic-curve signature math, which only agenti-authd's own
# dedicated environment can do, so /finish asks
# authd to verify for real and hands back a single-use GRANT bound to the
# exact verified fields. This route then asks the root CLI to commit them —
# `admin passkey-commit` trusts the grant, never this process's own relay
# of the fields, so a compromised API cannot register an attacker-chosen
# key against someone else's account.
#
# Login is the passwordless path: no session exists yet, so both routes
# here are deliberately UNAUTHENTICATED, the same posture as /auth/login.
#
# One CLI-argument-building subtlety worth being explicit about: several
# fields below (credential_id, x, y, grant) are base64url strings authd
# generated from real cryptographic data — NOT text a person typed — so
# they cannot be rejected for "starts with a dash" the way ArgValue rejects
# ordinary form fields (base64url's alphabet includes '-', so a value
# legitimately starting with one is a matter of when, not if). Passed with
# `--flag=value` (one token) rather than `--flag`, `value` (two), which is
# the standard fix for argparse's "expected one argument" failure on a
# value that merely LOOKS like another option — verified directly against
# argparse before relying on it.
# ---------------------------------------------------------------------------
# A real passkey's fields are a few KB at most (an attestation with its
# certificates included); four fields at this cap stay under authd's 64 KB.
_WEBAUTHN_MAX = 12_000


class WebauthnCredentialResponse(BaseModel):
    clientDataJSON: str = Field(max_length=_WEBAUTHN_MAX)
    attestationObject: Optional[str] = Field(default=None, max_length=_WEBAUTHN_MAX)
    authenticatorData: Optional[str] = Field(default=None, max_length=_WEBAUTHN_MAX)
    signature: Optional[str] = Field(default=None, max_length=_WEBAUTHN_MAX)


class WebauthnCredential(BaseModel):
    id: Base64UrlId
    response: WebauthnCredentialResponse


def _session_id(request: Request, caller: Caller) -> str:
    return _browser_session(request, caller, "confirming with a passkey needs a signed-in browser session")


@router.post("/auth/reauth/webauthn/begin")
def reauth_webauthn_begin(request: Request, caller: Caller = Depends(authenticated())) -> dict:
    return _authd("reauth_webauthn_begin", session_id=_session_id(request, caller))


class CredentialRequest(BaseModel):
    credential: WebauthnCredential


@router.post("/auth/reauth/webauthn/finish")
def reauth_webauthn_finish(body: CredentialRequest, request: Request,
                           caller: Caller = Depends(authenticated())) -> dict:
    return _authd("reauth_webauthn_finish", session_id=_session_id(request, caller),
                  credential=body.credential.model_dump())


@router.get("/auth/setup-status")
def setup_status(request: Request) -> dict:
    """Unauthenticated: true until an admin can sign in, so the login page
    sends people to the setup page instead of refusing silently. `local`
    says whether this browser may use the setup page (it works only on the
    Agenti machine itself)."""
    r = _authd("setup_status")
    return {"setup_needed": bool(r.get("setup_needed")), "reachable": _setup_reachable(request)}


# ---------------------------------------------------------------------------
# First-run setup from the browser (operator decision 2026-10-26). Like the
# link routes below, no sign-in: nobody can sign in yet. What stands in for
# it is the setup code, which only someone at the host's terminal can read
# (sudo agenti setup-code), checked by agenti-authd (twenty tries, then it is
# burnt); a right code buys a single-use grant for exactly one admin name,
# spent by the root CLI. The page opens from any browser that reaches the GUI
# directly, this machine or another on its network (operator decision
# 2026-11-04; before, loopback only), but never through a tunnel or proxy,
# which could put it on the internet: proxy mode refuses it outright, and a
# forwarding header anywhere refuses it too. A page posted from another site
# (an Origin that is not this Host) is refused.
# ---------------------------------------------------------------------------
_FORWARDING_HEADERS = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip",
                       "cf-connecting-ip", "true-client-ip")


def _setup_reachable(request: Request) -> bool:
    if BEHIND_PROXY:
        return False
    if any(request.headers.get(h) for h in (*_FORWARDING_HEADERS, CLIENT_IP_HEADER or "")):
        return False
    origin = request.headers.get("origin")
    if origin:
        host = request.headers.get("host", "").strip().lower()
        if not host or origin.split("://", 1)[-1].split("/", 1)[0].strip().lower() != host:
            return False
    return True


class SetupAdminRequest(BaseModel):
    code: Annotated[str, Field(min_length=1, max_length=64)]
    name: PrincipalName


@router.post("/setup/admin")
def setup_first_admin(body: SetupAdminRequest, request: Request) -> dict:
    """Step 1 of the setup page: the setup code and the first admin's name.
    Returns the admin's one-time enrollment token; the page goes on to the
    enrollment page with it for the password and 2FA."""
    if not _setup_reachable(request):
        raise HTTPException(status_code=403, detail=(
            "setup is not offered through a tunnel or proxy: open Agenti at its own "
            "address (on the machine: sudo agenti gui status shows it), or at its "
            "terminal run: sudo agenti setup"))
    with _LinkGate(request):
        g = _authd("setup_begin", code=body.code, principal=body.name)
        r = _call("admin", "setup-first-admin", body.name, f"--grant={g['grant']}")
    return {"user": body.name, "enrolment_token": r.get("enrolment_token")}


@router.get("/auth/webauthn/config")
def webauthn_config() -> dict:
    """Unauthenticated: the login page needs to know whether to even show a
    'sign in with a passkey' button before anyone has signed in."""
    return _authd("webauthn_config")


@router.post("/auth/webauthn/register/start")
def webauthn_register_start(body: ReauthRequest, request: Request,
                            caller: Caller = Depends(authenticated())) -> dict:
    sid = _browser_session(request, caller, "registering a passkey needs a signed-in browser session "
                           "— an API key has no browser to run the ceremony in")
    return _authd("webauthn_register_begin", session_id=sid, password=body.password or "",
                  totp=body.totp or "", reauth=body.reauth or "", addr=_client_addr(request))


class WebauthnRegisterFinishRequest(BaseModel):
    # Deliberately NO password/totp fields — see op_webauthn_register_finish's
    # docstring in authd.py for why re-proving the credential here would be
    # both redundant (the challenge consumed below already proves begin's
    # reauth happened) and broken (a TOTP code accepted once is refused again).
    name: str = Field(default="", max_length=64)
    credential: WebauthnCredential


@router.post("/auth/webauthn/register/finish")
def webauthn_register_finish(body: WebauthnRegisterFinishRequest, request: Request,
                             caller: Caller = Depends(authenticated())) -> dict:
    sid = _browser_session(request, caller, "registering a passkey needs a signed-in browser session")
    r = _authd("webauthn_register_finish", session_id=sid,
              addr=_client_addr(request), name=body.name,
              credential=body.credential.model_dump())
    out = _call("admin", "passkey-commit", caller.principal,
               f"--credential-id={r['credential_id']}", f"--alg={r['alg']}",
               f"--x={r['x']}", f"--y={r['y']}", "--sign-count", str(r["sign_count"]),
               f"--name={r['name']}", f"--grant={r['grant']}")
    return out


@router.post("/auth/webauthn/login/start")
def webauthn_login_start(request: Request) -> dict:
    return _authd("webauthn_login_begin", addr=_client_addr(request))


@router.post("/auth/webauthn/login/finish")
def webauthn_login_finish(body: CredentialRequest, request: Request,
                          response: Response) -> dict:
    r = _authd("webauthn_login_finish", addr=_client_addr(request),
              credential=body.credential.model_dump())
    sessions.set_cookie(response, r["session_id"])
    return {"user": r["principal"], "authenticated": True, "csrf": r["csrf"],
            "mfa_setup_required": bool(r.get("mfa_setup_required"))}


@router.get("/auth/webauthn/passkeys")
def webauthn_list_passkeys(caller: Caller = Depends(authenticated())) -> list:
    """Self only — the caller's own devices, never someone else's; see
    `admin passkey-list`'s comment for why this reads via a dedicated
    top-level verb rather than as a sub-verb of `principal` (fully refused
    to the API regardless of sub-verb)."""
    return _call("admin", "passkey-list", caller.principal)


@router.post("/auth/webauthn/passkeys/{credential_id}/remove")
def webauthn_remove_passkey(credential_id: Base64UrlId, body: SelfProofRequest,
                            request: Request,
                            caller: Caller = Depends(authenticated())) -> dict:
    return _call("admin", "self", "passkey-remove", caller.principal, *_self_proof(body),
                 f"--credential-id={credential_id}", "--addr", _client_addr(request))


class SetWebauthnRequest(BaseModel):
    enabled: bool


@router.post("/admin/webauthn")
def set_webauthn(body: SetWebauthnRequest,
                 caller: Caller = Depends(require("iam:manage"))) -> dict:
    """A feature flag, not a permission grant — see set-webauthn's own
    comment in shared/iam.py for why this is API-reachable while
    set-policy is not."""
    return _call("admin", "set-webauthn", "on" if body.enabled else "off")

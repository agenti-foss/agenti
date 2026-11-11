"""routes_users.py — web routes for the admin Users view (create, disable, rename, delete, reset, roles), the history, and the enrolment and password-reset links.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

from typing import Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, model_validator

from routes_common import (
    ArgValue,
    LinkToken,
    PrincipalName,
    ReauthRequest,
    ReauthToken,
    _LinkGate,
    _approve,
    _browser_session,
    _call,
    _session_for_approval,
)
from rbac import Caller, require

router = APIRouter()


# ---------------------------------------------------------------------------
# The admin Users view.
#
# Every route below shells to one of the narrow verbs deliberately absent
# from shared/agenti's IAM_WRITE_VERBS refusal list (see that file's own
# comment); "user", "bind" and "issue-key" stay fully refused to the API.
# Removing authority (demoting, listing) needs no grant. Everything that
# creates an account or grants or restores authority (create, enable, bind
# via web-bind, rename, delete, resetting someone else's password or 2FA)
# runs only on a fresh, single-use approval grant from agenti-authd
# (invariant 9).
# ---------------------------------------------------------------------------
@router.get("/admin/users")
def list_principals(caller: Caller = Depends(require("iam:read"))) -> list:
    # NOT "admin user list" — "user" is fully refused to the API
    # regardless of sub-verb (refuse_iam_writes_from_api matches the
    # top-level verb name only). list-users is the dedicated read-only
    # twin, same shape as list-keys just above it in shared/iam.py.
    return _call("admin", "list-users")


class CreatePrincipalRequest(BaseModel):
    name: PrincipalName
    kind: Literal["user", "service"] = "user"
    role: Literal["operator", "admin"] = "operator"
    # A service principal authenticates with an API key, never a password —
    # minting it an enrollment link would be dead weight nobody consumes.
    no_link: bool = False
    # The creating admin re-authenticates for EVERY new account (operator
    # decision 2026-10-22): password + 2FA, or a passkey token.
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/users")
def create_principal(body: CreatePrincipalRequest, request: Request,
                     caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _browser_session(request, caller, "creating a user needs a signed-in browser session: the "
                           "creating admin re-enters their password and a fresh 2FA code (or uses a "
                           "passkey). An API key cannot do this — use the CLI: sudo agenti admin "
                           f"create-user {body.name}")
    action = {"op": "create-user", "principal": body.name, "kind": body.kind, "role": body.role}
    g = _approve(sid, body, action, request)
    args = ["admin", "create-user", body.name, "--kind", body.kind, "--role", body.role,
            f"--grant={g['grant']}"]
    if body.no_link:
        args.append("--no-link")
    result = _call(*args)
    if isinstance(result, dict):
        result["by"] = caller.principal
    return result


@router.post("/admin/users/{name}/disable")
def disable_principal(name: PrincipalName, body: ReauthRequest, request: Request,
                      caller: Caller = Depends(require("iam:manage"))) -> dict:
    """Disable a user: a fresh password + 2FA/passkey check like re-enable
    (operator decision 2026-11-08), so a stolen session cannot lock people out."""
    sid = _session_for_approval(request, caller, "Disabling a user", f"sudo agenti admin disable-user {name}")
    if name == caller.principal:
        raise HTTPException(status_code=400, detail="you cannot disable the account you are "
                                                    "currently using — ask another admin to do it.")
    action = {"op": "disable-principal", "principal": name}
    g = _approve(sid, body, action, request)
    return _call("admin", "disable-user", name, "--by", caller.principal, f"--grant={g['grant']}")


@router.post("/admin/users/{name}/enrolment-link")
def reissue_enrolment_link(name: PrincipalName,
                           caller: Caller = Depends(require("iam:manage"))) -> dict:
    """For a principal whose original link expired before they used it."""
    return _call("admin", "mint-enrolment-link", name)


# ---------------------------------------------------------------------------
# Bounded access grants from the browser — see iam.py's
# WEB_GRANTABLE_ROLES comment for the whole argument, including why admin is
# safe to add here: it is bounded by web_bind()'s own approver check, not by
# "the API already has this anyway". Two routes:
#
#   POST /admin/users/{name}/access               grant operator or admin. Needs
#                                                  the caller's fresh
#                                                  re-authentication (authd mints
#                                                  a single-use grant bound to
#                                                  this exact action; the root
#                                                  CLI consumes it).
#   POST /admin/users/{name}/access/remove        remove such a binding. No
#                                                  re-auth: removing authority is
#                                                  fail-safe. Same bound.
# ---------------------------------------------------------------------------
WebRole = Literal["operator", "admin"]


class GrantAccessRequest(BaseModel):
    role: WebRole
    # What the approver proves: password + a fresh 2FA code, or a passkey
    # re-authentication token. authd re-derives which are required from the
    # action's own `op`/`role`, never from what this request claims.
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/users/{name}/access")
def grant_access(name: PrincipalName, body: GrantAccessRequest, request: Request,
                 caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Granting access",
                         f"sudo agenti admin bind user {name} --role {body.role}")
    action = {"op": "bind", "principal": name, "role": body.role}
    g = _approve(sid, body, action, request)
    return _call("admin", "web-bind", name, "--role", body.role, f"--grant={g['grant']}")


class RemoveAccessRequest(BaseModel):
    role: WebRole


@router.post("/admin/users/{name}/access/remove")
def remove_access(name: PrincipalName, body: RemoveAccessRequest,
                  caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _call("admin", "web-unbind", name, "--role", body.role, "--by", caller.principal)


@router.get("/admin/bindings")
def list_bindings(user: Optional[PrincipalName] = None,
                  caller: Caller = Depends(require("iam:read"))) -> list:
    # The typed parameter makes a bad name a 422 instead of an unhandled 500.
    args = ["admin", "bindings"]
    if user:
        args += ["--user", user]
    return _call(*args)


# ---------------------------------------------------------------------------
# Renaming/hard-deleting a user (the operator's own explicit choice — "a
# genuine hard delete", "a real rename" — over the softer disable/display-
# name conventions everything above this comment uses). Unlike the bounded
# grants above, there is no ROLE the caller picks: the resource being
# approved is always the organization, so it is never taken from the request
# body. Same re-authenticated, single-use action-grant mechanism as
# grant_access(), because a rename re-points every audit/run-history record
# that names the account, and a delete is irreversible: both are judged to
# need a human re-proving their OWN credential fresh, not merely a route
# whose permission check the caller's session already satisfies.
# ---------------------------------------------------------------------------
class RenamePrincipalRequest(BaseModel):
    new_name: PrincipalName
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/users/{name}/rename")
def rename_principal_route(name: PrincipalName, body: RenamePrincipalRequest, request: Request,
                           caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Renaming a user",
                         f"sudo agenti admin rename-user {name} {body.new_name} --grant <id>")
    action = {"op": "rename-principal", "principal": name, "new_name": body.new_name}
    g = _approve(sid, body, action, request)
    return _call("admin", "rename-user", name, body.new_name,
                f"--grant={g['grant']}")


@router.post("/admin/users/{name}/delete")
def delete_principal_route(name: PrincipalName, body: ReauthRequest, request: Request,
                           caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Deleting a user",
                         f"sudo agenti admin delete-user {name} --grant <id>")
    action = {"op": "delete-principal", "principal": name}
    g = _approve(sid, body, action, request)
    return _call("admin", "delete-user", name, f"--grant={g['grant']}")


@router.post("/admin/users/{name}/enable")
def enable_principal_route(name: PrincipalName, body: ReauthRequest, request: Request,
                           caller: Caller = Depends(require("iam:manage"))) -> dict:
    """Re-enable a disabled user. Enabling restores whatever access the account
    kept, so it needs the same re-authenticated single-use grant as rename and
    delete."""
    sid = _session_for_approval(request, caller, "Re-enabling a user", f"sudo agenti admin user enable {name}")
    action = {"op": "enable-principal", "principal": name}
    g = _approve(sid, body, action, request)
    return _call("admin", "enable-user", name, f"--grant={g['grant']}")


# ---------------------------------------------------------------------------
# Resetting a DIFFERENT user's password or MFA — the operator's own explicit
# request, after the authority rule had kept this CLI-only:
# "resetting someone else's credentials is restoring authority", so it needs
# the same re-authenticated, single-use action grant as rename/delete above,
# not a bare permission check. Admin only, from the GUI.
#
# Two independent actions, per the operator's own explicit ask ("I want the
# resetting password job and resetting MFA job to be separate tasks"):
# resetting one never touches the other, and each mints its own grant, so
# approving one can never be silently spent on the other.
# ---------------------------------------------------------------------------
class ResetPasswordRequest(BaseModel):
    mode: Literal["direct", "link"]
    new_password: Optional[ArgValue] = None
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None

    @model_validator(mode="after")
    def _mode_shape(self):
        if self.mode == "direct" and not self.new_password:
            raise ValueError("mode 'direct' requires new_password")
        if self.mode == "link" and self.new_password:
            raise ValueError("mode 'link' must not include new_password")
        return self


@router.post("/admin/users/{name}/reset-password")
def reset_principal_password_route(name: PrincipalName, body: ResetPasswordRequest, request: Request,
                                   caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Resetting a user's password",
                         f"sudo agenti admin user set-password {name}")
    action = {"op": "reset-password", "principal": name,
             "mode": body.mode}
    if body.mode == "direct":
        action["new_password"] = body.new_password
    g = _approve(sid, body, action, request)
    if body.mode == "direct":
        return _call("admin", "reset-user-password", name, 
                     f"--new={body.new_password}", f"--grant={g['grant']}")
    return _call("admin", "reset-user-password", name, 
                "--link", f"--grant={g['grant']}")


@router.post("/admin/users/{name}/reset-mfa")
def reset_principal_mfa_route(name: PrincipalName, body: ReauthRequest, request: Request,
                              caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Resetting a user's 2FA",
                         f"sudo agenti admin user reset-2fa {name}")
    action = {"op": "reset-mfa", "principal": name}
    g = _approve(sid, body, action, request)
    return _call("admin", "reset-user-mfa", name, f"--grant={g['grant']}")


@router.get("/admin/user-history")
@router.get("/admin/principal-history", include_in_schema=False)
def principal_history(caller: Caller = Depends(require("iam:read"))) -> list:
    return _call("admin", "user-history")


# ---------------------------------------------------------------------------
# Enrollment link consumption — the ONE pair of routes in this file with no
# `Depends(authenticated())` / `Depends(require(...))` at all, and that is
# deliberate, not an oversight: the entire point is letting someone who does
# not have an account yet set their first password. What stands in for
# authentication here is the token itself — high-entropy, single-use,
# short-lived (iam.ENROLMENT_TOKEN_TTL_S) — checked by
# iam.consume_enrolment_token(), the same shape a password-reset email link
# uses in any ordinary web app. A link can carry real authority (an account
# can be created with a role), so iam.py refuses the web account's own link
# for an admin, at minting and again here, and refuses any account already
# holding a credential or an API key. A new admin made from the web gets its
# link under the approving admin's name, through create-user's grant.
# ---------------------------------------------------------------------------
@router.get("/enrol/{token}")
def check_enrolment(token: LinkToken, request: Request) -> dict:
    with _LinkGate(request):
        return _call("admin", "enrol-check", token)


class ConsumeEnrolmentRequest(BaseModel):
    new: ArgValue
    totp_secret: Optional[ArgValue] = None
    totp_code: Optional[ArgValue] = None


@router.post("/enrol/{token}")
def consume_enrolment(token: LinkToken, body: ConsumeEnrolmentRequest, request: Request) -> dict:
    args = ["admin", "enrol-consume", token, "--new", body.new]
    if body.totp_secret and body.totp_code:
        args += ["--totp-secret", body.totp_secret, "--totp-code", body.totp_code]
    with _LinkGate(request):
        return _call(*args)


# ---------------------------------------------------------------------------
# Password reset link consumption — the SAME "no auth on this route at all,
# on purpose" shape as /enrol/{token} above, for the opposite case: an
# already-enrolled account whose admin chose "send a one-time link" (see
# iam.mint_password_reset_link). The token itself is the credential, same
# entropy/single-use/short-TTL (iam.PASSWORD_RESET_TOKEN_TTL_S) reasoning.
# Resets ONLY the password — never 2FA/passkeys, which stay a separate,
# always-authenticated admin action (reset-mfa above).
# ---------------------------------------------------------------------------
@router.get("/password-reset/{token}")
def check_password_reset(token: LinkToken, request: Request) -> dict:
    with _LinkGate(request):
        return _call("admin", "password-reset-check", token)


class ConsumePasswordResetRequest(BaseModel):
    new_password: ArgValue


@router.post("/password-reset/{token}")
def consume_password_reset(token: LinkToken, body: ConsumePasswordResetRequest,
                           request: Request) -> dict:
    with _LinkGate(request):
        return _call("admin", "password-reset-consume", token, f"--new={body.new_password}")

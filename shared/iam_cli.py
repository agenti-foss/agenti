"""
iam_cli.py — the command line of `agenti admin ...` (iam.py's own argparse and dispatch).

Moved out of iam.py unchanged: the one `main()` that parses a verb, calls iam.py's
functions and prints the answer. iam.py keeps the schema, the credentials, the
grants and every rule; this file only turns a command line into calls to them.
The CLI still launches `iam._main()`, which hands over to `main()` here (the
launcher in shared/agenti and its tests are unchanged).
"""
from __future__ import annotations

import contextlib
import os
import re
import sys
import time
from typing import Iterable

import grant_actions as ga
from iam import (
    ACTION_GRANT_TTL_S,
    API_ACCOUNT,
    BUILTIN_ROLES,
    ENROLMENT_TOKEN_TTL_S,
    IAMError,
    KEYS_OPS,
    ORG_RESOURCE,
    PASSWORD_RESET_TOKEN_TTL_S,
    PERMISSIONS,
    PRINCIPAL_HISTORY_PATH,
    REENROL_REASON,
    SECOND_APPROVER_POLICY_KEY,
    TWO_FACTOR_POLICY_KEY,
    WEBAUTHN_ENABLED_KEY,
    WEB_GRANTABLE_ROLES,
    _principal_history,
    _qr_modules,
    _self_reauth,
    add_principal,
    bootstrap,
    change_own_password_with_grant,
    check,
    clear_setup_code,
    confirm_totp_enrolment,
    consume_action_grant,
    consume_enrolment_token,
    consume_password_reset_token,
    credential_state,
    context_text_sha256,
    dashboard_access,
    delete_outputs,
    drop_setup_links,
    engagement_approvers,
    enroll_totp,
    enrolment_token_principal,
    get_setting,
    issue_key,
    issue_setup_code,
    limit_value,
    list_outputs,
    list_passkeys,
    mint_action_grant,
    mint_enrolment_token,
    open_iam,
    open_runtime,
    outputs_limit_operator,
    outputs_limit_total,
    outputs_usage_operator,
    outputs_usage_total,
    passkey_commit,
    password_change_action,
    password_reset_token_principal,
    public_json,
    remove_own_passkey,
    reset_passkeys,
    reset_totp,
    note_setup_done,
    setup_code_file,
    _mark_reenrol,
    reenrol_required,
    require_unchanged,
    resolve_env_args,
    resolve_output_path,
    revoke_key,
    set_limit,
    set_principal_active,
    set_principal_password,
    set_principal_role,
    set_setting,
    set_webauthn_enabled,
    setup_first_admin,
    setup_needed,
    totp_generate_secret,
    totp_uri,
    totp_verify,
    two_factor_required,
    web_approve_agent_build,
    web_approve_api_key,
    web_approve_context_edit,
    web_approve_create_user,
    web_approve_engagement,
    web_approve_agent_scope,
    web_approve_exploit_action,
    web_approve_tool,
    web_approve_keys,
    web_approve_vault_enable,
    web_approve_vault_unlock,
    web_bind,
    web_delete_principal,
    web_disable_principal,
    web_enable_principal,
    web_enrolment_link,
    web_mint_password_reset_link,
    web_rename_principal,
    web_reset_principal_mfa,
    web_reset_principal_password,
)


# The identity verbs the web tier may reach (audit run 3, design item 7.2):
# the ones api_bridge.py forwards as `admin <verb>`, plus the ones the CLI runs
# itself on the API's behalf (grant spends, permission and policy reads).
# Called as the API account (SUDO_USER), anything else is refused HERE, at the
# store, whatever the bash CLI or the bridge let through. test_api_bridge
# keeps it in step with the bridge.
WEB_CALLABLE = frozenset("""
bindings create-user delete-user disable-user enable-user enrol-check enrol-consume list-users
mint-enrolment-link outputs-delete outputs-view passkey-commit passkey-list
password-reset-check password-reset-consume policy rename-user reset-user-mfa reset-user-password
self set-webauthn setup-first-admin user-history web-bind
approve-agent-build approve-api-key approve-context-edit approve-engagement approve-exploit-action
approve-keys approve-vault-enable approve-vault-unlock approve-agent-scope approve-tool
can user-exists dashboard-access engagement-policy outputs-path outputs-list outputs-usage user
""".split())
# Of those, the ones with sub-verbs: only these sub-verbs.
WEB_CALLABLE_SUB = {"user": frozenset({"list"})}


def refuse_off_list_from_api(cmd: str | None, sub: str | None) -> str:
    """'' when the call may proceed; else why not (the API account asked for a
    verb outside WEB_CALLABLE)."""
    if os.environ.get("SUDO_USER") != API_ACCOUNT:
        return ""
    if cmd not in WEB_CALLABLE:
        return f"'{cmd}' is not an identity verb the web tier may use"
    allowed = WEB_CALLABLE_SUB.get(cmd)
    if allowed is not None and sub not in allowed:
        return f"'{cmd} {sub}' is not an identity verb the web tier may use"
    return ""


def main() -> int:  # pragma: no cover - exercised via the CLI
    import argparse
    import getpass
    import json as _json

    from cli_text import JsonAwareArgumentParser as _JsonAwareArgumentParser
    from cli_text import inert

    # The parser is built for the ONE command asked for (the other 60-odd
    # subparsers cost most of an admin call's time on the Pi); anything less
    # certain (no command, an unknown one, top-level --help) builds them all.
    # The top-level usage still lists every command: argparse prints its
    # choices as {a,b,...}, and that exact string is given as the metavar.
    def _chosen_command(args):
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--json" or tok.startswith("--actor="):
                i += 1
            elif tok == "--actor":
                i += 2
            elif tok.startswith("-"):
                return None
            else:
                return tok
        return None

    def _build(selected):
        ap = _JsonAwareArgumentParser(allow_abbrev=False, 
            prog="agenti admin",
            description="Identity and access management for Agenti.\n\n"
                        "Users are WHO acts. Each user has one of two roles, operator\n"
                        "or admin (bind sets it). Nothing else grants access.",
            formatter_class=argparse.RawDescriptionHelpFormatter)
        ap.add_argument("--json", action="store_true", help="machine-readable output")
        ap.add_argument("--actor", default=os.environ.get("SUDO_USER", "root"),
                        help="who is making this change (recorded in the store)")
        sub = ap.add_subparsers(dest="cmd", required=True)

        def add(name, help_):
            return sub.add_parser(name, allow_abbrev=False, help=help_)
        names = []

        def _want(name):
            names.append(name)
            return selected is None or name == selected


        if _want("user"):
            p = add("user", "create and manage identities")
            ps = p.add_subparsers(dest="sub", required=True)
            q = ps.add_parser("add", allow_abbrev=False); q.add_argument("name")
            q.add_argument("--kind", choices=("user", "service"), default="user")
            ps.add_parser("list", allow_abbrev=False)
            for verb in ("disable", "enable", "set-password", "enroll-2fa", "reset-2fa",
                         "reset-passkeys"):
                q = ps.add_parser(verb, allow_abbrev=False); q.add_argument("name")
                if verb == "set-password":
                    # setup checks the password first, then hands it over here: on
                    # stdin, never in argv (sudo logs argv; /proc shows it).
                    q.add_argument("--password-stdin", action="store_true",
                                   help="read the password (one line) from standard input")

        if _want("bind"):
            q = add("bind", "set a user's role (operator or admin)")
            q.add_argument("subject_kind", choices=("user",), help="always 'user'")
            q.add_argument("subject", metavar="user")
            q.add_argument("--role", required=True, choices=WEB_GRANTABLE_ROLES)

        if _want("bindings"):
            q = add("bindings", "list users and their roles")
            q.add_argument("--user", dest="principal", metavar="USER")

        # ---- the bounded web grant --------------------------------------------
        if _want("web-bind"):
            q = add("web-bind", "set operator or admin on a user via an approval grant "
                    "that agenti-authd minted after the approving admin re-entered their "
                    "password and 2FA code.")
            q.add_argument("principal", metavar="user")
            q.add_argument("--role", required=True, choices=WEB_GRANTABLE_ROLES)
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        # ---- WebAuthn / passkeys: authd verifies, root commits. passkey-commit's
        # grant comes from authd's op_webauthn_register_finish (after real
        # cryptographic verification), bound to the exact verified fields.
        if _want("passkey-commit"):
            q = add("passkey-commit", "record a newly-verified passkey credential. Only "
                    "callable with a valid, unspent registration grant from agenti-authd "
                    "— the API's own claims about the credential are never trusted.")
            q.add_argument("principal", metavar="user")
            q.add_argument("--credential-id", required=True)
            q.add_argument("--alg", required=True)
            q.add_argument("--x", required=True, help="base64url public key x-coordinate")
            q.add_argument("--y", required=True, help="base64url public key y-coordinate")
            q.add_argument("--sign-count", type=int, required=True)
            q.add_argument("--name", default="", help="a friendly label ('iPhone', "
                           "'MacBook Pro') — not cryptographically verified, purely cosmetic")
            q.add_argument("--grant", required=True, help="the registration grant id from agenti-authd")

        if _want("passkey-list"):
            q = add("passkey-list", "list a user's registered passkeys (read-only "
                    "twin of the self-service list — see list-users' comment for "
                    "why this is its own top-level verb)")
            q.add_argument("principal", metavar="user")

        if _want("issue-key"):
            q = add("issue-key", "mint an API key (printed once, never recoverable)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
            q.add_argument("--expires-days", type=int)
        if _want("revoke-key"):
            q = add("revoke-key", "revoke a key by prefix"); q.add_argument("prefix")
        if _want("list-keys"):
            q = add("list-keys", "list keys and when they were last used")
            q.add_argument("--user", dest="principal", metavar="USER")

        # A read-only top-level twin of `user list`: refuse_iam_writes_from_api
        # matches the top-level verb, and `user` is refused to the API whatever
        # its sub-verb.
        if _want("list-users"):
            q = add("list-users", "list users (read-only twin of "
                "`user list`, callable by the API — see the comment above)")

        # ---- self-service: its own verb, NOT in shared/agenti's IAM_WRITE_VERBS,
        # so the web GUI can offer it. Every subcommand re-proves the CURRENT
        # credential (reauthenticate_self) before touching anything: the web tier
        # can invoke it, but cannot forge what only the person holds.
        if _want("self"):
            p = add("self", "change your OWN password or 2FA — requires proving the "
                    "current credential first; used by the web GUI's self-service "
                    "account page")
            ss = p.add_subparsers(dest="sub", required=True)

            q = ss.add_parser("password-start", allow_abbrev=False, help="prove it's you before choosing a "
                              "new password: writes NOTHING, returns a single-use grant "
                              f"(valid {ACTION_GRANT_TTL_S}s) that 'self password --grant' spends")
            q.add_argument("name")
            q.add_argument("--current", default="", help="your CURRENT password (or --reauth)")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — required if 2FA is enrolled")
            q.add_argument("--addr", default="")

            q = ss.add_parser("password", allow_abbrev=False, help="change your own password")
            q.add_argument("name")
            q.add_argument("--grant", default="", help="the grant 'self password-start' returned "
                           "(instead of --current/--totp/--reauth)")
            q.add_argument("--current", default="", help="your CURRENT password (or --reauth)")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--new", required=True)
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — "
                           "required if 2FA is enrolled")
            q.add_argument("--addr", default="", help="caller's source address, for "
                           "the same throttling a real login gets")

            q = ss.add_parser("mfa-start", allow_abbrev=False, help="begin enrolling/re-enrolling 2FA. "
                              "Writes NOTHING — returns a candidate secret; call "
                              "mfa-confirm with a code generated from it to actually "
                              "turn it on")
            q.add_argument("name")
            q.add_argument("--current", default="")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — "
                           "required if 2FA is ALREADY enrolled, so re-enrolling "
                           "needs proof of the OLD factor, not just the password")
            q.add_argument("--addr", default="")

            q = ss.add_parser("mfa-confirm", allow_abbrev=False, help="finish 2FA enrollment: consumes the "
                              "single-use grant mfa-start minted (proof the "
                              "re-authentication already happened there) and proves "
                              "the secret from mfa-start was actually captured "
                              "correctly before it takes effect")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the grant id mfa-start returned")
            q.add_argument("--secret", required=True, help="the secret mfa-start returned")
            q.add_argument("--code", required=True, help="a CURRENT code generated "
                           "from that secret")

            q = ss.add_parser("passkey-remove", allow_abbrev=False, help="remove one of your own registered "
                              "passkeys. Registering a NEW one is not here — that goes "
                              "through agenti-authd (a real cryptographic ceremony, not "
                              "a password-gated write) and lands via `passkey-commit`.")
            q.add_argument("name")
            q.add_argument("--current", default="")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — "
                           "required if 2FA is enrolled")
            q.add_argument("--credential-id", required=True)
            q.add_argument("--addr", default="")

        # ---- admin actions the web GUI may take: each its own top-level verb (not
        # a subcommand of the refused `user`), each either grant-gated from the
        # web (create-user, disable-user, the approve-* verbs) or granting nothing.
        if _want("approve-engagement"):
            q = add("approve-engagement", "consume a web grant to set or approve the engagement "
                    "(called by the CLI, never directly)")
            q.add_argument("change", choices=("set", "approve", "approve-pending", "reject-pending",
                                              "withdraw-pending"))
            q.add_argument("bound", help="the change's SHA-256 (set) or the reviewed digest (the others)")
            q.add_argument("--grant", required=True)

        if _want("create-user"):
            q = add("create-user", "create a new user account")
            q.add_argument("name")
            q.add_argument("--role", choices=WEB_GRANTABLE_ROLES, default="operator",
                           help="initial role (default: operator)")
            q.add_argument("--kind", choices=("user", "service"), default="user")
            q.add_argument("--no-link", action="store_true",
                           help="skip minting an enrollment link (e.g. for a service "
                                "user, which authenticates with a key, not a "
                                "password)")
            q.add_argument("--grant", help="from the web: the re-authenticated approval "
                                           "(op create-user) for exactly this name, kind and role")

        if _want("disable-user"):
            q = add("disable-user", "disable one user (fail-safe: only "
                    "removes authority)")
            q.add_argument("name")
            q.add_argument("--by", help="the account performing this (refuses disabling yourself)")
            q.add_argument("--grant", help="from the web (required there): the re-authenticated "
                                           "approval (op disable-principal) for exactly this account")

        if _want("mint-enrolment-link"):
            q = add("mint-enrolment-link", "issue a fresh one-time enrollment link "
                    "for an existing user with no password yet (e.g. a link "
                    "that expired before they used it)")
            q.add_argument("name")
            q.add_argument("--grant", help="from the web (required there): the re-authenticated "
                                           "approval (op enrolment-link) for exactly this account")

        # ---- rename/delete a user: grant-gated ONLY, with no grant-less root form
        # (a rename re-points an identity every record refers to; a delete is
        # irreversible).
        if _want("rename-user"):
            q = add("rename-user", "rename a user's real login name — "
                    "every binding, key, passkey and per-user setting moves "
                    "with it — on the strength of an approval grant agenti-authd "
                    "minted after the approving admin re-entered their password "
                    "and 2FA code")
            q.add_argument("old_name"); q.add_argument("new_name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("delete-user"):
            q = add("delete-user", "PERMANENTLY delete a user — every "
                    "credential, key and setting of theirs, genuinely gone. Audit "
                    "logs, run history, team chat and reports keep the name they "
                    "recorded; a tombstone is left so it can never be reissued. "
                    "Same grant requirement as rename-user above.")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("enable-user"):
            q = add("enable-user", "re-enable a disabled user — grant-gated "
                    "ONLY (enabling restores whatever access the account kept). Same "
                    "grant requirement as delete-user above. From a terminal "
                    "as root, `user enable <name>` still works directly.")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("user-history"):
            q = add("user-history", "read-only: every user rename/hard-"
                    "delete ever recorded, for the (deleted)/(now <new>) annotation")

        # ---- reset a DIFFERENT user's password or MFA: grant-gated ONLY, admin
        # only, two separate verbs (resetting one never touches the other).
        if _want("reset-user-password"):
            q = add("reset-user-password", "reset a DIFFERENT user's "
                    "password — either set an exact new value directly (--new), or "
                    "mint a one-time link for them to set their own (--link, valid "
                    f"{PASSWORD_RESET_TOKEN_TTL_S // 3600}h) — on the strength of an "
                    "approval grant agenti-authd minted after the approving admin "
                    "re-entered their own password and 2FA code. Admin only. "
                    "See reset-user-mfa "
                    "for the separate 2FA/passkey reset.")
            q.add_argument("name")
            q.add_argument("--new", help="set this exact password directly")
            q.add_argument("--link", action="store_true", help="mint a one-time "
                           "reset link instead — pass exactly one of --new/--link")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("reset-user-mfa"):
            q = add("reset-user-mfa", "clear a DIFFERENT user's 2FA "
                    "entirely — every TOTP secret and passkey — forcing them to "
                    "re-register at their next login if the require-2fa policy "
                    "applies to them. Deliberately separate from "
                    "reset-user-password above; same grant requirement, "
                    "global-admin only.")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("password-reset-check"):
            q = add("password-reset-check", "is this password reset token still "
                    "valid, and for whom? Mirrors enrol-check.")
            q.add_argument("token")

        if _want("password-reset-consume"):
            q = add("password-reset-consume", "set a new password using a one-time "
                    "reset token, then burn it — the target account's OWN action, "
                    "no existing credential required. Mirrors enrol-consume, but "
                    "for an already-enrolled account and password only.")
            q.add_argument("token")
            q.add_argument("--new", required=True, help="the new password")

        if _want("user-exists"):
            q = add("user-exists", "read-only: does this user exist? (what the CLI checks "
                    "before acting on a user's runs)")
            q.add_argument("name")

        if _want("dashboard-access"):
            q = add("dashboard-access", "read-only: may VIEWER open TARGET's dashboard "
                    "(see their runs, stop / mark complete, manage their kept files)?")
            q.add_argument("viewer"); q.add_argument("target")

        if _want("approve-context-edit"):
            q = add("approve-context-edit", "consume an edit-context approval grant for "
                    "exactly this change and return who approved it — does not write the "
                    "file itself (agenti admin context-web does, after this succeeds)")
            q.add_argument("change", choices=("set", "reset", "revert"))
            q.add_argument("kind", choices=("system-prompt", "skills", "platform-skills", "org"))
            q.add_argument("--agent", default=None)
            q.add_argument("--text-file", default=None, help="the new text (set only); its hash must match the grant")
            q.add_argument("--version", default=None, help="the version id (revert only)")
            q.add_argument("--grant", required=True)

        if _want("approve-agent-build"):
            q = add("approve-agent-build", "consume a build/update/remove-agent or edit-catalog approval "
                    "grant for exactly this agent or program (and this spec's SHA-256) and return "
                    "who approved it — agenti admin agent-build / catalog do the work")
            q.add_argument("change", choices=("build", "update", "remove", "catalog-add", "catalog-update", "catalog-remove"))
            q.add_argument("name")
            q.add_argument("--sha256", default=None)
            q.add_argument("--grant", required=True)

        if _want("approve-vault-enable"):
            q = add("approve-vault-enable", "consume a vault-enable approval grant for exactly this "
                    "container size and return who approved it — agenti vault enable does the work")
            q.add_argument("--size", required=True)
            q.add_argument("--grant", required=True)

        if _want("approve-vault-unlock"):
            q = add("approve-vault-unlock", "consume a vault-unlock approval grant and return who "
                    "approved it — agenti vault unlock does the work")
            q.add_argument("--grant", required=True)

        if _want("approve-keys"):
            q = add("approve-keys", "consume a keys-unlock or keys-seal approval grant and return who "
                    "approved it — agenti keys does the work")
            q.add_argument("--op", required=True, choices=KEYS_OPS)
            q.add_argument("--grant", required=True)

        if _want("approve-api-key"):
            q = add("approve-api-key", "consume a set-api-key approval grant for exactly this key "
                    "(its SHA-256) and return who approved it — agenti admin set-api-key does the work")
            q.add_argument("--sha256", required=True)
            q.add_argument("--grant", required=True)

        if _want("setup-code"):
            q = add("setup-code", "show the first-run setup code the GUI's setup page asks for "
                    "(made if there is none); refused once an admin can sign in")
            q.add_argument("--new", action="store_true", help="replace it with a fresh code")
            q.add_argument("--clear", action="store_true",
                           help="delete it (done by itself once an admin can sign in)")
            q.add_argument("--check", action="store_true",
                           help="only say whether setup is still needed; makes no code (the "
                                "package scripts use it, so no code reaches apt's log)")

        if _want("setup-first-admin"):
            q = add("setup-first-admin", "from the GUI's setup page: spend a setup-code grant to "
                    "create the first admin and return its one-time enrollment link")
            q.add_argument("name")
            q.add_argument("--grant", required=True)

        if _want("approve-exploit-action"):
            q = add("approve-exploit-action", "consume an action-approve/action-reject approval "
                    "grant for exactly this pending request "
                    "and return who approved it — agenti <agent> action-approve / action-reject do the work")
            q.add_argument("decision", choices=("approve", "reject"))
            q.add_argument("agent")
            q.add_argument("request_id")
            q.add_argument("options_hash")
            q.add_argument("--owner", required=True, help="the user whose run holds the request")
            q.add_argument("--grant", required=True)

        if _want("approve-agent-scope"):
            q = add("approve-agent-scope", "consume an agent-scope-set approval grant for exactly these "
                    "lists and return who approved it (decision 6) — agenti <agent> agent-scope set does the work")
            q.add_argument("--agent", required=True)
            q.add_argument("--scope-kind", required=True, choices=("cidr", "domain"))
            q.add_argument("--sha256", required=True)
            q.add_argument("--grant", required=True)

        if _want("approve-tool"):
            q = add("approve-tool", "consume a tool-approve grant: the run's owner allowing one offered "
                    "program for it (decision 6) — admin tool-approvals decide does the work")
            q.add_argument("--agent", required=True)
            q.add_argument("--owner", required=True)
            q.add_argument("--slot", required=True)
            q.add_argument("--id", required=True)
            q.add_argument("--grant", required=True)

        # ---- enrollment link consumption: no existing credential to prove, only
        # the link itself (single-use, short-lived, high-entropy; generic failures).
        if _want("enrol-check"):
            q = add("enrol-check", "is this enrollment token still valid, and for whom?")
            q.add_argument("token")

        if _want("enrol-consume"):
            q = add("enrol-consume", "set the initial password (and, optionally, "
                    "first 2FA factor) an enrollment token names, then burn it")
            q.add_argument("token")
            q.add_argument("--new", required=True, help="the new account's first password")
            q.add_argument("--totp-secret", help="enroll 2FA in the same step — the "
                           "secret shown to the user (see 'self mfa-start')")
            q.add_argument("--totp-code", help="a current code generated from --totp-secret")

        # ---- numeric limits ---------------------------------------------------
        # set-limit is not in shared/agenti's IAM_WRITE_VERBS: it changes a
        # numeric quota, never a permission.
        if _want("set-limit"):
            q = add("set-limit", "set a numeric limit: "
                    "outputs-bytes-total or outputs-bytes-per-operator (each a "
                    "platform default), optionally suffixed :<name> for one person's "
                    "override. The value 'default' removes the row — that person "
                    "follows the platform value again, or the platform falls back to the "
                    "built-in default")
            q.add_argument("key"); q.add_argument("value", type=limit_value,
                                                  help="a whole number, or 'default'")
        if _want("set-webauthn"):
            q = add("set-webauthn", "turn WebAuthn/passkey sign-in on or off, platform-wide. "
                    "A feature flag, not a permission grant — same carve-out reasoning as "
                    "set-limit, which is why this is API-reachable while set-policy is not. "
                    "Passkeys also need a real domain "
                    "(sudo agenti gui configure --hostname <domain>); this toggle does nothing without one.")
            q.add_argument("value", choices=("on", "off"))
        if _want("outputs-usage"):
            q = add("outputs-usage", "the permanent Outputs store's two-level quota: "
                    "the organization's total usage, and optionally one "
                    "operator's own share of it")
            q.add_argument("--user", dest="principal", metavar="USER", help="also show this operator's own usage/limit")
        if _want("outputs-view"):
            q = add("outputs-view", "one operator's promoted outputs together with the Outputs "
                    "quota (outputs-list and outputs-usage in one call; the Outputs page's read)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
        if _want("outputs-list"):
            q = add("outputs-list", "promoted outputs in the permanent store")
            q.add_argument("--user", dest="principal", metavar="USER", help="only this operator's own (default: everyone's)")
        if _want("outputs-delete"):
            q = add("outputs-delete", "delete one or more promoted outputs — the owner's, "
                    "or anyone's with iam:manage (CLAUDE.md decision 5: the Outputs page's "
                    "multi-select is one call, not N)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
            q.add_argument("name", nargs="+", help="one or more output names")
            q.add_argument("--by", required=True, help="the user asking")
        if _want("outputs-path"):
            q = add("outputs-path", "resolve ONE promoted output's real path, without "
                    "touching it — same ownership check as outputs-delete, read-only "
                    "(phase 7 of the generic-launcher arc: what a download route resolves "
                    "before shared/agenti cats the file)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
            q.add_argument("name"); q.add_argument("--by", required=True,
                                                   help="the user asking")

        if _want("can"):
            q = add("can", "explain an authorization decision")
            q.add_argument("principal", metavar="user"); q.add_argument("permission")
        if _want("bootstrap"):
            q = add("bootstrap", "first-run setup: roles, an admin user, its first key")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
        if _want("set-policy"):
            q = add("set-policy", "change a platform policy")
            q.add_argument("key"); q.add_argument("value", choices=("on", "off"))
        if _want("permissions"):
            add("permissions", "list the permission catalog")
        if _want("policy"):
            add("policy", "show current platform policies")
        if _want("engagement-policy"):
            add("engagement-policy", "the engagement-second-approver policy and who could approve "
                "(read-only; the root CLI asks before an engagement write)")
        if _want("authz-log"):
            q = add("authz-log", "recent authorization decisions, allows AND denies")
            q.add_argument("-n", type=int, default=50)
            q.add_argument("--user", dest="principal", metavar="USER")
            q.add_argument("--denied-only", action="store_true",
                           help="only refusals — the signal that a binding is wrong or "
                                "someone is probing")

        if selected is not None:
            if selected not in names:
                return _build(None)
            sub.metavar = "{" + ",".join(names) + "}"
        return ap

    ap = _build(_chosen_command(resolve_env_args(sys.argv[1:])))
    a = ap.parse_args(resolve_env_args(sys.argv[1:]))
    why = refuse_off_list_from_api(a.cmd, getattr(a, "sub", None))
    if why:
        msg = f"REFUSING: {why} (called as {API_ACCOUNT})."
        print(_json.dumps({"ok": False, "error": msg, "code": "not-web-callable"}) if a.json else msg,
              file=sys.stdout if a.json else sys.stderr)
        return 2

    writable = {}   # the iam.db connection, once a verb opened it for writing

    def emit(obj, lines: Iterable[str] = ()) -> int:
        # After every successful write: once an admin can sign in, first-run
        # setup is over for good and its code goes (audit run 3, F39). Every
        # path that can give an admin a credential is a root CLI write.
        if writable.get("conn") is not None and note_setup_done(writable["conn"]) \
                and setup_code_file().exists():
            with runtime_or_none() as rt:
                if rt is not None:
                    clear_setup_code(rt)
        if a.json:
            print(_json.dumps(public_json(obj)))
        else:
            for line in lines:
                print(line)
        return 0

    rt_hint = " It is created at install; recreate it with: sudo dpkg-reconfigure agenti"

    @contextlib.contextmanager
    def runtime_store(hint: str = ""):
        """runtime.db for one verb, closed afterwards; failing to open is an IAMError."""
        try:
            rt = open_runtime()
        except Exception as e:
            raise IAMError(f"cannot open the runtime store ({e}).{hint}")
        try:
            yield rt
        finally:
            rt.close()

    @contextlib.contextmanager
    def runtime_or_none():
        """runtime.db when it opens, else None (for verbs that work without it)."""
        try:
            rt = open_runtime()
        except Exception:
            rt = None
        try:
            yield rt
        finally:
            if rt is not None:
                rt.close()

    def approved(web_approve, *args) -> int:
        """Spend a web approval grant through one of the web_approve_* functions."""
        with runtime_store() as rt:
            approver = web_approve(conn, rt, *args, a.grant)
        return emit({"approved_by": approver}, [f"  ✓ approved by {approver}"])

    try:
        # Read-only verbs must not create the store as a side effect of being
        # asked a question, so they open read-only and fail with the bootstrap
        # hint if it isn't there yet.
        readonly = a.cmd in ("bindings", "list-keys", "list-users", "can",
                             "permissions", "policy", "authz-log", "enrol-check",
                             "outputs-usage", "outputs-list", "outputs-view", "outputs-delete",
                             "outputs-path", "engagement-policy",
                             "passkey-list", "user-history",
                             "password-reset-check",
                             "dashboard-access", "user-exists") or (
                                 a.cmd == "user" and a.sub == "list")
        if a.cmd == "permissions":
            return emit({"permissions": list(PERMISSIONS),
                         "builtin_roles": {k: list(v) for k, v in BUILTIN_ROLES.items()}},
                        ["permissions:"] + [f"  {p}" for p in PERMISSIONS])

        conn = open_iam(readonly=readonly)
        if not readonly:
            writable["conn"] = conn

        if a.cmd == "user":
            if a.sub == "add":
                add_principal(conn, a.name, a.kind, a.actor)
                return emit({"principal": a.name, "kind": a.kind, "created": True},
                            [f"  ✓ created {'service account' if a.kind == 'service' else 'user'} '{a.name}' (role: operator)"])
            if a.sub in ("disable", "enable"):
                with runtime_or_none() as rt:
                    n = set_principal_active(conn, a.name, a.sub == "enable",
                                             getattr(a, "by", None), runtime=rt)
                return emit({"principal": a.name, "active": a.sub == "enable", "sessions_revoked": n},
                            [f"  ✓ {a.sub}d user '{a.name}' — {n} session(s) ended"])
            if a.sub == "enroll-2fa":
                with runtime_or_none() as rt:
                    secret, codes = enroll_totp(conn, a.name, rt)
                uri = totp_uri(secret, a.name)
                if a.json:
                    print(_json.dumps(public_json({"principal": a.name, "secret": secret,
                                                  "otpauth_uri": uri, "recovery_codes": codes})))
                else:
                    print()
                    print("  ============================================================")
                    print(f"   2FA ENROLLMENT for '{a.name}' — shown once, save it now")
                    print()
                    print("   Scan this in an authenticator app, or type the secret:")
                    try:
                        import qr as _qr
                        for _line in _qr.to_text(_qr.encode(uri, "M")).split("\n"):
                            print(f"     {_line}")
                        print()
                    except Exception:
                        pass  # the URI and secret below are enough on their own
                    print(f"     {uri}")
                    print()
                    print(f"     secret: {secret}")
                    print()
                    print("   RECOVERY CODES — each works once, if the device is lost:")
                    for c in codes:
                        print(f"     {c}")
                    print()
                    print("   Any previous 2FA device and recovery codes for this")
                    print("   user have just been invalidated.")
                    print("  ============================================================")
                return 0
            if a.sub in ("reset-2fa", "reset-passkeys"):
                with runtime_or_none() as rt:
                    if a.sub == "reset-2fa":
                        reset_totp(conn, a.name, rt)
                        lines = [f"  ✓ 2FA cleared for '{a.name}'"]
                        doc = {"principal": a.name, "totp": False}
                    else:
                        n = reset_passkeys(conn, rt, a.name)
                        lines = [f"  ✓ {n} passkey(s) removed for '{a.name}'" + (" — signed out everywhere" if n else "")]
                        doc = {"principal": a.name, "passkeys_removed": n}
                    # Either reset can leave a 2FA-required account with no
                    # factor: it comes back only through the link (F11; the
                    # passkey reset missed this until the 0.1.5 cleanup).
                    link = _mark_reenrol(conn, rt, a.name, a.actor)
                if reenrol_required(conn, a.name):
                    lines += ["    2FA is required for this account, so its password alone no longer",
                              "    signs in: it sets 2FA up again with a one-time set-up link (which",
                              "    asks for its current password), or here:",
                              f"      sudo agenti admin user enroll-2fa {a.name}"]
                    lines += ([f"    ONE-TIME SET-UP LINK (shown once, valid {ENROLMENT_TOKEN_TTL_S // 3600}h, "
                               f"open enrol.html#token=<this> on the GUI): {link}"] if link else
                              [f"    issue the link: sudo agenti admin mint-enrolment-link {a.name}"])
                elif a.sub == "reset-2fa":
                    lines += ["    next sign-in is password-only (2FA is not required for it, or it still has a passkey)",
                              f"    re-enroll: sudo agenti admin user enroll-2fa {a.name}"]
                return emit({**doc, "enrolment_token": link}, lines)
            if a.sub == "set-password":
                # Checked BEFORE prompting, not after the password was typed twice.
                if conn.execute("SELECT 1 FROM principals WHERE name=?",
                                (a.name,)).fetchone() is None:
                    raise IAMError(f"no user named {a.name!r}. "
                                   f"Create it first: sudo agenti admin user add {a.name}")
                if a.password_stdin:
                    pw = sys.stdin.readline().rstrip("\n")
                    if not pw:
                        raise IAMError("empty password on standard input — nothing changed")
                else:
                    pw = getpass.getpass(f"password for '{a.name}': ")
                    if not pw:
                        raise IAMError("empty password — nothing changed")
                    if pw != getpass.getpass("confirm: "):
                        raise IAMError("passwords did not match — nothing changed")
                with runtime_or_none() as rt:
                    revoked = set_principal_password(conn, a.name, pw, runtime=rt)
                lines = [f"  ✓ password set for '{a.name}'"]
                if revoked:
                    lines.append(f"    {revoked} existing session(s) revoked — "
                                  f"they'll need to sign in again")
                return emit({"principal": a.name, "password_set": True,
                            "sessions_revoked": revoked}, lines)
            rows = list(conn.execute(
                "SELECT name, kind, active, created_at, created_by,"
                " password_hash IS NOT NULL AS has_password,"
                " totp_secret IS NOT NULL AS has_totp, role,"
                " EXISTS (SELECT 1 FROM passkeys k WHERE k.principal = principals.name) AS has_passkey"
                " FROM principals ORDER BY name"))
            return emit([dict(r) for r in rows],
                        ["users:"] + [
                            f"  {r['name']:<20} {r['kind']:<8} "
                            f"{'active' if r['active'] else 'DISABLED':<9}"
                            f"{' +password' if r['has_password'] else ''}"
                            f"{' +2fa' if r['has_totp'] else ''}" for r in rows])

        if a.cmd == "self":
            # Every subcommand needs runtime.db (reauthenticate_self checks
            # lockout state and TOTP replay, even for mfa-start).
            with runtime_store(rt_hint) as rt:
                before = credential_state(conn, a.name)
                if a.sub == "password-start":
                    _self_reauth(conn, rt, a)
                    gid = mint_action_grant(rt, a.name, password_change_action(a.name))
                    require_unchanged(conn, rt, a.name, before)
                    return emit({"principal": a.name, "grant": gid,
                                 "expires_in": ACTION_GRANT_TTL_S},
                                [f"  ✓ confirmed it's you. Within {ACTION_GRANT_TTL_S}s run:",
                                 f"    agenti admin self password {a.name} --grant={gid} --new=…"])

                if a.sub == "password":
                    if a.grant:
                        revoked = change_own_password_with_grant(conn, rt, a.name, a.grant, a.new)
                    else:
                        _self_reauth(conn, rt, a)
                        if a.current and a.current == a.new:
                            raise IAMError("the new password must be different from the current one")
                        revoked = set_principal_password(conn, a.name, a.new, runtime=rt)
                    return emit({"principal": a.name, "password_set": True,
                                "sessions_revoked": revoked},
                               [f"  ✓ password changed for '{a.name}'",
                                f"    {revoked} session(s) revoked, including this one — "
                                f"sign in again with the new password"])

                if a.sub == "mfa-start":
                    _self_reauth(conn, rt, a)
                    secret = totp_generate_secret()
                    _uri = totp_uri(secret, a.name)
                    # A single-use grant bound to THIS candidate secret, so
                    # mfa-confirm proves this re-authentication happened
                    # without asking for the code again (the same code would
                    # be refused as already used).
                    gid = mint_action_grant(rt, a.name, {"op": "mfa-confirm",
                                                         "principal": a.name, "secret": secret})
                    require_unchanged(conn, rt, a.name, before)
                    # The page gets the QR code to draw and the secret to copy.
                    return emit({"principal": a.name, "secret": secret,
                                "qr_modules": _qr_modules(_uri),
                                "grant": gid, "expires_in": ACTION_GRANT_TTL_S},
                               [f"  secret: {secret}",
                                f"  scan or enter this in your authenticator app, then "
                                f"confirm with a code it generates (within {ACTION_GRANT_TTL_S}s)"])

                if a.sub == "mfa-confirm":
                    if reenrol_required(conn, a.name):
                        raise IAMError(REENROL_REASON)
                    action = {"op": "mfa-confirm", "principal": a.name, "secret": a.secret}
                    approver = consume_action_grant(rt, a.grant, action)
                    if approver != a.name:
                        raise IAMError("this grant was not issued for this account")
                    if totp_verify(a.secret, a.code) is None:
                        raise IAMError("that code is not valid for the secret you were "
                                       "given — check your device's clock and try again "
                                       "(start over with mfa-start if the secret expired "
                                       "from your authenticator app's list)")
                    codes = confirm_totp_enrolment(conn, a.name, a.secret, rt)
                    lines = [f"  ✓ 2FA enabled for '{a.name}'", "",
                            "  RECOVERY CODES — each works once, if the device is lost:"]
                    lines += [f"    {c}" for c in codes]
                    lines.append("")
                    lines.append("  Save these now — they will not be shown again. Any "
                                 "previous 2FA device and codes were just invalidated.")
                    return emit({"principal": a.name, "totp": True, "recovery_codes": codes},
                               lines)

                if a.sub == "passkey-remove":
                    _self_reauth(conn, rt, a)
                    removed = remove_own_passkey(conn, rt, a.name, a.credential_id)
                    if not removed:
                        raise IAMError(f"no passkey {a.credential_id!r} registered to "
                                       f"'{a.name}' — nothing removed")
                    return emit({"principal": a.name, "credential_id": a.credential_id,
                                "removed": True, "signed_out": True},
                               [f"  ✓ passkey removed for '{a.name}' — signed out everywhere; "
                                f"sign in again"])

                raise IAMError(f"unhandled self subcommand {a.sub!r}")

        if a.cmd == "passkey-commit":
            with runtime_store() as rt:
                out = passkey_commit(conn, rt, a.principal, a.credential_id, a.alg, a.x, a.y,
                                     a.sign_count, a.name, a.grant)
            return emit(out, [f"  ✓ passkey '{out['name'] or out['credential_id'][:12]}' "
                              f"registered for '{out['principal']}' — signed out everywhere "
                              f"(sign in again with it)"])

        if a.cmd == "passkey-list":
            with runtime_or_none() as rt:
                rows = list_passkeys(conn, a.principal, rt)
            lines = [f"passkeys for '{a.principal}':"] + (
                [f"  {r['name'] or '(unnamed)'}  {r['credential_id'][:16]}…  "
                 f"registered {time.strftime('%Y-%m-%d', time.localtime(r['created_at']))}"
                 for r in rows] or ["  (none)"])
            return emit(rows, lines)

        if a.cmd == "list-users":
            rows = list(conn.execute(
                "SELECT name, kind, active, created_at, created_by,"
                " password_hash IS NOT NULL AS has_password,"
                " totp_secret IS NOT NULL AS has_totp FROM principals ORDER BY name"))
            data = []
            for r in rows:
                d = dict(r)
                d["totp_required"] = two_factor_required(conn, r["name"])[0]
                d["reenrol"] = reenrol_required(conn, r["name"])
                data.append(d)
            return emit(data,
                        ["users:"] + [
                            f"  {r['name']:<20} {r['kind']:<8} "
                            f"{'active' if r['active'] else 'DISABLED':<9}"
                            f"{' +password' if r['has_password'] else ''}"
                            f"{' +2fa' if r['has_totp'] else (' 2FA-REQUIRED' if r['totp_required'] and r['has_password'] else '')}"
                            f"{' (waiting for its set-up link)' if r['reenrol'] else ''}"
                            for r in data])

        if a.cmd == "engagement-policy":
            data = {"second_approver": get_setting(conn, SECOND_APPROVER_POLICY_KEY, "off"),
                    "approvers": engagement_approvers(conn)}
            return emit(data, [f"  {SECOND_APPROVER_POLICY_KEY} = {data['second_approver']}",
                               f"  could approve: {', '.join(data['approvers']) or '(nobody)'}"])

        if a.cmd == "approve-engagement":
            return approved(web_approve_engagement,
                            ga.engagement(f"engagement-{a.change}", a.bound, ORG_RESOURCE))

        if a.cmd == "create-user":
            role = a.role
            creator = a.actor
            if a.actor == API_ACCOUNT or a.grant:
                # From the web, an account is created only on a fresh,
                # single-use approval for exactly this name, kind and role;
                # a grant given at the console is checked and spent the same
                # way (as disable-user does), never silently ignored.
                if not a.grant:
                    raise IAMError("REFUSING: creating an account from the web needs a fresh "
                                   "re-authentication (an approval grant). Nothing was created.")
                with runtime_store() as rt:
                    creator = web_approve_create_user(
                        conn, rt, ga.create_user(a.name, a.kind, role, ORG_RESOURCE), a.grant)
            add_principal(conn, a.name, a.kind, creator, role=role)
            link = None
            if not a.no_link:
                with runtime_or_none() as rt:
                    if rt is not None:
                        link = mint_enrolment_token(rt, conn, a.name, creator)
            lines = [f"  ✓ created {a.kind} user '{a.name}' (role: {role})"]
            if link:
                lines += ["", f"  ONE-TIME ENROLLMENT LINK (shown once, valid "
                          f"{ENROLMENT_TOKEN_TTL_S // 3600}h): {link}"]
            return emit({"principal": a.name, "kind": a.kind, "role": role,
                         "created": True, "enrolment_token": link}, lines)

        if a.cmd == "disable-user":
            if a.actor == API_ACCOUNT or a.grant:
                # From the web, only on a fresh single-use approval naming
                # this account (operator decision 2026-11-08).
                if not a.grant:
                    raise IAMError("disabling an account from the web needs a fresh re-authentication "
                                   "(an approval grant): nothing was changed. Use Disable in "
                                   "Settings → Users, which asks for your password and 2FA code.")
                with runtime_store() as rt:
                    out = web_disable_principal(conn, rt, a.name, ORG_RESOURCE, a.grant)
                return emit(out, [f"  ✓ disabled '{a.name}' (approved by {out['approved_by']}) — "
                              f"{out['sessions_revoked']} session(s) ended"])
            with runtime_or_none() as rt:
                n = set_principal_active(conn, a.name, False, a.by, runtime=rt)
            return emit({"principal": a.name, "active": False, "sessions_revoked": n},
                        [f"  ✓ disabled '{a.name}' — {n} session(s) ended"])

        if a.cmd == "rename-user":
            with runtime_store() as rt:
                out = web_rename_principal(conn, rt, a.old_name, a.new_name, ORG_RESOURCE, a.grant)
            lines = [f"  ✓ renamed '{out['old']}' to '{out['new']}' (approved by {out['approved_by']})"]
            if out["user_key"].startswith("removed"):
                lines.append(f"  ! their own API key was {out['user_key']}")
            return emit(out, lines)

        if a.cmd == "delete-user":
            with runtime_store() as rt:
                out = web_delete_principal(conn, rt, a.name, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ permanently deleted '{out['name']}' "
                              f"(approved by {out['approved_by']})"])

        if a.cmd == "enable-user":
            with runtime_store() as rt:
                out = web_enable_principal(conn, rt, a.name, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ re-enabled '{out['principal']}' "
                              f"(approved by {out['approved_by']}); it starts with no sessions"])

        if a.cmd == "user-history":
            try:
                rows = _principal_history()
            except OSError as e:
                raise IAMError(f"cannot read the account history ({PRINCIPAL_HISTORY_PATH}): {e}")
            # Rows written before every event shared one shape used
            # "op"/"actor"; read either rather than fail the whole list.
            for r in rows:
                r.setdefault("event", r.get("op", "?"))
                r.setdefault("by", r.get("actor") or "?")
            lines = [f"  {r.get('ts', 0):.0f}  {r['event']:8s}  {r.get('name', '?')}"
                    + (f" -> {r['new_name']}" if r.get("new_name") else "")
                    + (f" = {r['role']}" if r.get("role") else "")
                    + f"  (by {r['by']})" for r in rows] or ["  (none)"]
            return emit(rows, lines)

        if a.cmd == "reset-user-password":
            if bool(a.new) == bool(a.link):
                raise IAMError("pass exactly one of --new <password> or --link")
            with runtime_store() as rt:
                if a.link:
                    out = web_mint_password_reset_link(conn, rt, a.name, ORG_RESOURCE, a.grant)
                    return emit(out, [f"  ✓ one-time reset link minted for '{out['principal']}' "
                                      f"(approved by {out['approved_by']}), valid "
                                      f"{PASSWORD_RESET_TOKEN_TTL_S // 3600}h:",
                                      f"    {out['reset_token']}"])
                out = web_reset_principal_password(conn, rt, a.name, ORG_RESOURCE, a.grant, a.new)
                return emit(out, [f"  ✓ password reset for '{out['principal']}' "
                                  f"(approved by {out['approved_by']}); "
                                  f"{out['sessions_revoked']} session(s) revoked"])

        if a.cmd == "reset-user-mfa":
            with runtime_store() as rt:
                out = web_reset_principal_mfa(conn, rt, a.name, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ MFA reset for '{out['principal']}' "
                              f"(approved by {out['approved_by']}); "
                              f"{out['passkeys_removed']} passkey(s) removed"]
                        + ([f"    ONE-TIME SET-UP LINK (shown once): {out['enrolment_token']}"]
                           if out.get("enrolment_token") else []))

        if a.cmd == "password-reset-check":
            with runtime_store() as rt:
                principal = password_reset_token_principal(conn, rt, a.token)
            if principal is None:
                # A failure, like enrol-check: the page relies on it.
                raise IAMError("this password reset link is invalid or has expired")
            return emit({"principal": principal, "valid": True}, [f"  valid, for '{principal}'"])

        if a.cmd == "password-reset-consume":
            with runtime_store() as rt:
                principal = consume_password_reset_token(conn, rt, a.token, a.new)
            return emit({"principal": principal, "password_reset": True},
                       [f"  ✓ password set for '{principal}'"])

        if a.cmd == "user-exists":
            exists = conn.execute("SELECT 1 FROM principals WHERE name=?",
                                  (a.name,)).fetchone() is not None
            return emit({"principal": a.name, "exists": exists},
                        [f"  {a.name}: {'exists' if exists else 'no such user'}"])

        if a.cmd == "dashboard-access":
            out = dashboard_access(conn, a.viewer, a.target)
            return emit(out, [f"  {'allowed' if out['allowed'] else 'refused'}: {out['reason']}"])

        if a.cmd == "approve-agent-build":
            if a.change in ("build", "update", "catalog-add", "catalog-update"):
                if not a.sha256 or not re.fullmatch(r"[0-9a-f]{64}", a.sha256):
                    raise IAMError("--sha256 (the spec's SHA-256) is required for a build")
                sha256 = a.sha256
            else:
                sha256 = None
            if a.change.startswith("catalog-"):
                action = ga.edit_catalog(a.name, a.change.split("-", 1)[1], ORG_RESOURCE, sha256)
            else:
                action = ga.agent_op(f"{a.change}-agent", a.name, ORG_RESOURCE, sha256)
            return approved(web_approve_agent_build, action)

        if a.cmd == "approve-keys":
            return approved(web_approve_keys, a.op)

        if a.cmd == "approve-vault-enable":
            return approved(web_approve_vault_enable, a.size)

        if a.cmd == "approve-vault-unlock":
            return approved(web_approve_vault_unlock)

        if a.cmd == "approve-api-key":
            return approved(web_approve_api_key, a.sha256)

        if a.cmd == "setup-code":
            with runtime_store() as rt:
                if a.check:
                    done = note_setup_done(conn)
                    if done:
                        clear_setup_code(rt)
                    return emit({"setup_needed": not done},
                                ["  setup is done" if done else "  setup is still needed"])
                if a.clear or not setup_needed(conn):
                    clear_setup_code(rt)
                    if a.clear:
                        return emit({"cleared": True}, ["  ✓ the setup code is gone"])
                    raise IAMError("setup is already done: an admin can sign in, so there is no "
                                   "setup code. Add people in the GUI: Settings → Users.")
                code = issue_setup_code(rt, renew=a.new)
            return emit({"setup_code": code}, [f"  setup code: {code}"])

        if a.cmd == "setup-first-admin":
            with runtime_store() as rt:
                link = setup_first_admin(conn, rt, a.name, a.grant)
                # One use: finishing an abandoned setup takes a new code (F39).
                clear_setup_code(rt)
            return emit({"principal": a.name, "role": "admin", "enrolment_token": link},
                        [f"  ✓ '{a.name}' is the first admin; finish with the enrollment link"])

        if a.cmd == "approve-agent-scope":
            return approved(web_approve_agent_scope, ga.agent_scope(a.agent, a.scope_kind, a.sha256, ORG_RESOURCE))

        if a.cmd == "approve-tool":
            return approved(web_approve_tool, ga.tool_approve(a.agent, a.owner, a.slot, a.id, ORG_RESOURCE))

        if a.cmd == "approve-exploit-action":
            action = ga.action_decision(f"action-{a.decision}", a.agent, a.request_id, a.options_hash,
                                        a.owner, ORG_RESOURCE)
            return approved(web_approve_exploit_action, action)

        if a.cmd == "approve-context-edit":
            sha256 = None
            if a.change == "set":
                try:
                    with open(a.text_file or "", encoding="utf-8") as fh:
                        sha256 = context_text_sha256(fh.read())
                except OSError as e:
                    raise IAMError(f"cannot read the new text: {e}")
            action = ga.edit_context(a.kind, a.change, ORG_RESOURCE, a.agent, sha256, a.version or "")
            return approved(web_approve_context_edit, action)

        if a.cmd == "mint-enrolment-link":
            if a.actor == API_ACCOUNT and not a.grant:
                raise IAMError("a set-up link from the web needs a fresh re-authentication (an approval "
                               "grant): none was made. Use New set-up link in Settings → Users, which "
                               "asks for your password and 2FA code.")
            with runtime_store() as rt:
                out = (web_enrolment_link(conn, rt, a.name, ORG_RESOURCE, a.grant) if a.grant else
                       {"principal": a.name, "enrolment_token": mint_enrolment_token(rt, conn, a.name, a.actor)})
            link = out["enrolment_token"]
            return emit(out,
                        [f"  ONE-TIME ENROLLMENT LINK (shown once, valid "
                         f"{ENROLMENT_TOKEN_TTL_S // 3600}h): {link}"])

        if a.cmd == "enrol-check":
            with runtime_store() as rt:
                principal = enrolment_token_principal(rt, a.token)
            if principal is None:
                raise IAMError("this enrollment link is invalid or has expired")
            # A candidate secret for the page to show — NOTHING is written;
            # enrol-consume proves a code from it before it becomes real,
            # the same two-step shape as `self mfa-start` / `mfa-confirm`.
            required, why = two_factor_required(conn, principal)
            # After an admin's 2FA reset the link sets up 2FA again and asks
            # for the current password; it never sets one (F11).
            reenrol = reenrol_required(conn, principal)
            if reenrol:
                required, why = True, "an admin reset this account's 2FA"
            secret = totp_generate_secret()
            uri = totp_uri(secret, principal)
            return emit({"principal": principal, "valid": True, "reenrol": reenrol,
                         "totp_required": required, "totp_reason": why,
                         "totp_secret": secret, "qr_modules": _qr_modules(uri)},
                        [f"  valid — for '{principal}'"
                         + (" (sets up 2FA again; keeps the password)" if reenrol else ""),
                         f"  2FA {'required' if required else 'optional'}: {why}"])

        if a.cmd == "enrol-consume":
            with runtime_store() as rt:
                reenrol = enrolment_token_principal(rt, a.token)
                reenrol = bool(reenrol) and reenrol_required(conn, reenrol)
                principal, codes = consume_enrolment_token(conn, rt, a.token, a.new,
                                                           a.totp_secret, a.totp_code)
                if not setup_needed(conn):
                    clear_setup_code(rt)
                    drop_setup_links(rt)
            return emit({"principal": principal, "enrolled": True, "reenrol": reenrol,
                         "totp_enrolled": bool(codes), "recovery_codes": codes},
                        [f"  ✓ 2FA is set up again for '{principal}' — sign in with your "
                         f"password and the new code" if reenrol else
                         f"  ✓ account '{principal}' is ready — sign in with "
                         f"the new password"] +
                        (["  RECOVERY CODES (shown once):"] + [f"    {c}" for c in codes]
                         if codes else []))

        if a.cmd == "set-limit":
            stored = set_limit(conn, a.key, a.value)
            shown = "default" if a.value is None else a.value
            return emit({"key": a.key, "value": a.value, "stored_as": stored},
                        [f"  ✓ {a.key} = {shown}"])

        if a.cmd == "set-webauthn":
            set_webauthn_enabled(conn, a.value == "on")
            return emit({"webauthn_enabled": a.value == "on"},
                        [f"  ✓ WebAuthn/passkey sign-in is now {a.value}"])

        if a.cmd in ("outputs-usage", "outputs-view"):
            data = {"total_used": outputs_usage_total(),
                    "total_limit": outputs_limit_total(conn)}
            lines = [f"  organization: {data['total_used']:,} / "
                    f"{data['total_limit']:,} bytes"]
            if a.principal:
                data["principal"] = a.principal
                data["operator_used"] = outputs_usage_operator(a.principal)
                data["operator_limit"] = outputs_limit_operator(conn, a.principal)
                lines.append(f"  operator {a.principal!r}: {data['operator_used']:,} / "
                            f"{data['operator_limit']:,} bytes")
            if a.cmd == "outputs-view":
                rows = list_outputs(principal=a.principal)
                return emit({"outputs": rows, **data}, lines + [f"  {len(rows)} kept output(s)"])
            return emit(data, lines)

        if a.cmd == "outputs-list":
            rows = list_outputs(principal=a.principal)
            body = [f"  {r['principal']:<16} {r['name']:<32} {r['bytes']:>12,} bytes" for r in rows]
            return emit(rows, ["promoted outputs:"] + (body or ["  (none)"]))

        if a.cmd == "outputs-delete":
            rows = delete_outputs(a.principal, a.name, a.by, conn=conn)
            lines = []
            for r in rows:
                if r.get("deleted"):
                    lines.append(f"  ✓ deleted output '{r['name']}' ({a.principal})")
                else:
                    lines.append(f"  ✗ {r['name']}: {r.get('error', 'unknown error')}")
            return emit(rows, lines)

        if a.cmd == "outputs-path":
            p = resolve_output_path(a.principal, a.name, a.by, conn=conn)
            return emit({"path": str(p)}, [f"  {p}"])

        if a.cmd == "bind":
            set_principal_role(conn, a.subject, a.role, a.actor)
            return emit({"subject_kind": "user", "subject": a.subject,
                         "role": a.role, "resource": ORG_RESOURCE, "effect": "allow"},
                        [f"  ✓ user '{a.subject}' is now {a.role} on {ORG_RESOURCE}",
                         f"    check it: sudo agenti admin can {a.subject} "
                         f"agent:start {ORG_RESOURCE}"])

        if a.cmd == "web-bind":
            with runtime_store() as rt:
                out = web_bind(conn, rt, a.principal, a.role, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ user '{out['principal']}' is now {out['role']} "
                              f"(approved by {out['approved_by']})"])

        if a.cmd == "bindings":
            if a.principal:
                rows = list(conn.execute(
                    "SELECT name, role FROM principals WHERE name=? AND active=1",
                    (a.principal,)))
            else:
                rows = list(conn.execute(
                    "SELECT name, role FROM principals WHERE active=1 ORDER BY name"))
            data = [{"subject_kind": "user", "subject": r["name"],
                     "role": r["role"], "resource": ORG_RESOURCE,
                     "effect": "allow"} for r in rows]
            return emit(data, ["users and roles:"] + [
                f"  {d['subject']:<28} role={d['role']}" for d in data])

        if a.cmd == "issue-key":
            full = issue_key(conn, a.principal, a.actor, expires_days=a.expires_days)
            exp = f"expires in {a.expires_days} day(s)" if a.expires_days else "no expiry"
            if a.json:
                print(_json.dumps(public_json({"principal": a.principal, "key": full,
                                               "prefix": full.split("_")[1],
                                               "expires_days": a.expires_days})))
            else:
                print()
                print("  ============================================================")
                print(f"   API KEY for '{a.principal}' — shown once, save it now ({exp}):")
                print()
                print(f"   {full}")
                print()
                print("   Use it as:  Authorization: Bearer <key>")
                print("  ============================================================")
            return 0

        if a.cmd == "revoke-key":
            revoke_key(conn, a.prefix)
            return emit({"prefix": a.prefix, "revoked": True},
                        [f"  ✓ revoked key {a.prefix} — it stops working on the next request"])

        if a.cmd == "list-keys":
            sql = "SELECT * FROM api_keys"
            args_: tuple = ()
            if a.principal:
                sql += " WHERE principal = ?"; args_ = (a.principal,)
            rows = list(conn.execute(sql + " ORDER BY created_at DESC", args_))
            usage: dict[str, float] = {}
            try:
                rt = open_runtime()
                usage = {r["prefix"]: r["last_used"] for r in rt.execute(
                    "SELECT prefix, last_used FROM key_usage")}
                rt.close()
            except Exception:
                pass  # last-used is a nicety; never fail a listing over it

            def state(r) -> str:
                if r["revoked_at"]:
                    return "REVOKED"
                if r["expires_at"] and r["expires_at"] < time.time():
                    return "EXPIRED"
                return "active"
            data = [{"prefix": r["prefix"], "principal": r["principal"],
                     "state": state(r), "created_at": r["created_at"],
                     "expires_at": r["expires_at"],
                     "last_used": usage.get(r["prefix"])} for r in rows]
            def when(v): return time.strftime("%Y-%m-%d", time.localtime(v)) if v else "never"
            return emit(data, ["keys:"] + [
                f"  {d['prefix']}  {d['principal']:<18} {d['state']:<8} "
                f"last used {when(d['last_used'])}" for d in data])

        if a.cmd == "can":
            # check() itself doesn't validate the resource SHAPE — it just
            # compares whatever string it is given; the only resource is the
            # organization, so there is nothing for the caller to type.
            d = check(conn, a.principal, a.permission, ORG_RESOURCE)
            lines = [f"  {'ALLOW' if d.allowed else 'DENY '}  {a.principal} "
                     f"{a.permission} on {ORG_RESOURCE}", f"  reason: {d.reason}"]
            if d.matched:
                lines.append("  matched:")
                lines += [f"    {m}" for m in d.matched]
            return emit(d.as_dict(), lines)

        if a.cmd == "bootstrap":
            full = bootstrap(conn, a.principal, a.actor)
            if a.json:
                print(_json.dumps(public_json({"principal": a.principal, "key": full,
                                               "prefix": full.split("_")[1], "bootstrapped": True})))
            else:
                print(f"  ✓ user '{a.principal}' created with role 'admin'")
                print()
                print("  ============================================================")
                print(f"   FIRST API KEY for '{a.principal}' — shown once, save it now:")
                print()
                print(f"   {full}")
                print()
                print("   Use it as:  Authorization: Bearer <key>")
                print("  ============================================================")
                print()
                print("  next:")
                print(f"    sudo agenti admin user set-password {a.principal}   (for GUI login)")
                print(f"    sudo agenti admin can {a.principal} agent:start")
            return 0

        if a.cmd == "set-policy":
            known = ("require-separate-approver", "update-check", SECOND_APPROVER_POLICY_KEY)
            # require-2fa, in its two shapes (see two_factor_required()):
            # organization-wide, or per account. Per account names a
            # principal that must exist, so a typo cannot create a dangling
            # exemption that springs to life when that name is created later.
            _m3 = re.match(rf"^{TWO_FACTOR_POLICY_KEY}:([a-z0-9][a-z0-9_-]{{0,63}})$", a.key)
            if _m3 and conn.execute("SELECT 1 FROM principals WHERE name=?",
                                    (_m3.group(1),)).fetchone() is None:
                raise IAMError(f"no user named {_m3.group(1)!r} — the per-account "
                               f"policy names an existing account")
            if a.key not in known and a.key != TWO_FACTOR_POLICY_KEY and not _m3:
                raise IAMError(f"unknown policy {a.key!r}. Known: {', '.join(known)}, "
                               f"{TWO_FACTOR_POLICY_KEY}, {TWO_FACTOR_POLICY_KEY}:<user>")
            set_setting(conn, a.key, a.value)
            extra = []
            if (a.key == TWO_FACTOR_POLICY_KEY or _m3) and a.value == "off":
                extra = ["    accounts this covers may now sign up and sign in with a",
                         "    password alone — an explicit weakening, recorded here"]
            if a.key == "update-check" and a.value == "on":
                extra = ["    an admin can now ask GitHub whether a newer release exists",
                         "    (sudo agenti admin update-check, or the Platform tab). It only",
                         "    reports: nothing is downloaded or installed, and no request is",
                         "    made until someone asks"]
            if a.key == "require-separate-approver" and a.value == "on":
                extra = ["    a run is now refused when the user who approved the engagement",
                         "    is the one starting it — real segregation of duties"]
            if a.key == SECOND_APPROVER_POLICY_KEY and a.value == "on":
                approvers = engagement_approvers(conn)
                extra = ["    an engagement change now waits until a DIFFERENT admin approves it;",
                         "    until then, runs must fit both the version in force and the change"]
                if len(approvers) < 2:
                    extra += [f"    ! only {len(approvers)} account can approve "
                              f"({', '.join(approvers) or 'nobody'}): nobody else could approve "
                              f"their changes.",
                              "      Add a second admin (Settings → Users), or turn this off again:",
                              f"      sudo agenti admin set-policy {SECOND_APPROVER_POLICY_KEY} off"]
            if a.key == SECOND_APPROVER_POLICY_KEY and a.value == "off":
                extra = ["    an engagement save is approved as it is saved, by whoever saves it.",
                         "    A change already waiting still restricts runs; its author may now",
                         "    approve it (Settings → Engagement)"]
            return emit({"policy": a.key, "value": a.value},
                        [f"  ✓ policy {a.key} = {a.value}"] + extra)

        if a.cmd == "authz-log":
            # The root-side reader of the authorization audit trail (runtime.db
            # is agenti-authd's own, unreadable to everyone else).
            sql = "SELECT * FROM authz_log"
            where, args_ = [], []
            if a.principal:
                where.append("principal = ?"); args_.append(a.principal)
            if a.denied_only:
                where.append("decision = 'deny'")
            if where:
                sql += " WHERE " + " AND ".join(where)
            with runtime_store(rt_hint) as rt:
                rows = list(rt.execute(sql + " ORDER BY id DESC LIMIT ?", (*args_, a.n)))
            data = [{"ts": r["ts"], "principal": r["principal"],
                     "permission": r["permission"], "resource": r["resource"],
                     "decision": r["decision"], "reason": r["reason"],
                     "via": r["via"], "attempts": r["attempts"]} for r in rows]
            return emit(data, ["authorization decisions (newest first):"] + [
                f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(d['ts']))} "
                f"{d['decision']:<5} {inert(d['principal']):<16} "
                f"{inert(d['permission']):<18} {inert(d['resource'])}"
                + (f"  ({d['attempts']} attempts in this minute)" if d["attempts"] > 1 else "")
                for d in data])

        if a.cmd == "policy":
            data = {k: get_setting(conn, k, "off") for k in
                    ("require-separate-approver", SECOND_APPROVER_POLICY_KEY,
                     WEBAUTHN_ENABLED_KEY, "update-check")}
            # require-2fa defaults ON — the one policy whose absence means the
            # strict answer — then every account override ever set.
            data[TWO_FACTOR_POLICY_KEY] = get_setting(conn, TWO_FACTOR_POLICY_KEY, "on")
            for r in conn.execute("SELECT key, value FROM settings WHERE key LIKE "
                                  "'require-2fa:%' ORDER BY key"):
                data[r["key"]] = r["value"]
            return emit(data, ["policies:"] + [f"  {k:<40} {v}" for k, v in data.items()])

        raise IAMError(f"unhandled command {a.cmd!r}")

    except IAMError as e:
        if a.json:
            print(_json.dumps({"error": str(e), **({"code": e.code} if e.code else {})}))
        else:
            print(f"\nerror: {e}", file=sys.stderr)
        return 1

#!/usr/bin/env python3
"""test_account_takeover.py — audit run 3's accounts and sign-in group.

Five ways to take over or keep using an account, each now closed:
  F11  after an admin's 2FA reset, the password alone could enrol the next
       factor, so whoever knew it bound theirs first. Now the reset marks the
       account and issues a one-time set-up link (current password + new
       authenticator in one step); the password alone neither signs in nor
       enrols, and authd approves nothing for a session confined to 2FA setup;
  F35  a new set-up link left the older one working;
  F36  registering a passkey kept password-only sessions alive (and lifted
       their 2FA confinement);
  F38  disabling an account kept its sessions, and re-enabling brought back
       the unused ones;
  (audit run 4's cases follow, each under its own heading)
  F33  an admin credential could demote another admin without a grant and
       then open their private dashboard; a disabled admin's was open too.

Throwaway stores in a temp folder, the real authd.Service and iam.py; no
root, no network.
"""
import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="takeover-test-"))
os.environ.update(AGENTI_STATE=str(_TMP / "state"), AGENTI_KEYS_RUN=str(_TMP / "keys-run"),
                  AGENTI_KEYS_TPM="0")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import authd  # noqa: E402
import iam  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  [ OK ] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t):
    print(f"\n=== {t} ===")


def refused(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except iam.IAMError as e:
        return str(e)
    return None


iam_path, rt_path = _TMP / "iam.db", _TMP / "runtime.db"
iam.PRINCIPAL_HISTORY_PATH = _TMP / "principal-history.jsonl"
conn = iam.open_iam(readonly=False, path=iam_path)
rt = iam.open_runtime(rt_path)
H = authd.Service(iam_path, rt_path).handle


def failures(name):
    row = rt.execute("SELECT failures FROM login_attempts WHERE principal=?", (name,)).fetchone()
    return row["failures"] if row else 0


def sessions(name):
    return rt.execute("SELECT COUNT(*) FROM sessions WHERE principal=?", (name,)).fetchone()[0]


def authenticates(sid):
    return H({"op": "authenticate", "session_id": sid}).get("principal")


iam.add_principal(conn, "adm", "user", "test", role="admin")
iam.add_principal(conn, "adm2", "user", "test", role="admin")
iam.add_principal(conn, "vic", "user", "test")
iam.set_principal_password(conn, "vic", "vic-password-1")
vic_secret, _ = iam.enroll_totp(conn, "vic", rt)

# ---------------------------------------------------------------------------
section("F11: a 2FA reset needs the one-time link, not the password alone")
out = iam.reset_principal_mfa(conn, rt, "vic", "adm")
link = out["enrolment_token"]
check("the reset issues a one-time set-up link", bool(link), True)
check("...and marks the account as waiting for it", iam.reenrol_required(conn, "vic"), True)
check("...recorded by the admin who reset it",
      conn.execute("SELECT marked_by FROM mfa_reenrol WHERE principal='vic'").fetchone()[0], "adm")

r = H({"op": "login", "principal": "vic", "password": "vic-password-1", "addr": "192.0.2.9"})
check("the password alone is no longer a sign-in (was a confined session)", (r["ok"], r["status"]),
      (False, 401))
check("...and the refusal says to use the set-up link", "set-up link" in r["error"], True)
check("...a correct password still costs nothing on the lockout", failures("vic"), 0)
check("password-only enrolment (self mfa-start's proof) is refused",
      "set-up link" in (refused(iam.reauthenticate_self, conn, rt, "vic", "vic-password-1", None) or ""),
      True)

new_secret = iam.totp_generate_secret()
code = iam.totp_code(new_secret)
why = refused(iam.consume_enrolment_token, conn, rt, link, "wrong-password", new_secret, code)
check("the link with a wrong password is refused", "not this account's current password" in (why or ""),
      True)
check("...it counts toward the lockout", failures("vic"), 1)
check("...and does not spend the link", iam.enrolment_token_principal(rt, link), "vic")
check("the link without an authenticator is refused",
      "authenticator" in (refused(iam.consume_enrolment_token, conn, rt, link, "vic-password-1") or ""),
      True)
principal, codes = iam.consume_enrolment_token(conn, rt, link, "vic-password-1", new_secret, code)
check("current password + a code from the new secret: 2FA set up again", (principal, len(codes)),
      ("vic", 10))
check("...the mark is gone", iam.reenrol_required(conn, "vic"), False)
check("...the password is unchanged (sign-in asks for the new code)",
      iam.verify_login(conn, rt, "vic", "vic-password-1").totp_required, True)
check("...the link worked once",
      "invalid or has expired" in (refused(iam.consume_enrolment_token, conn, rt, link, "vic-password-1",
                                           new_secret, iam.totp_code(new_secret)) or ""), True)

section("F11: reissuing the link, rename and delete")
iam.reset_principal_mfa(conn, rt, "vic", "adm")
again = iam.mint_enrolment_token(rt, conn, "vic", "adm")
check("an admin can issue a new set-up link for a waiting account", bool(again), True)
check("...a new link ends the reset's own one", rt.execute(
    "SELECT COUNT(*) FROM enrolment_tokens WHERE principal='vic' AND used_at IS NULL").fetchone()[0], 1)
iam.rename_principal(conn, rt, "vic", "vic2", "adm")
check("a rename keeps the account waiting for its link", iam.reenrol_required(conn, "vic2"), True)
check("...and the link still works under the new name", iam.enrolment_token_principal(rt, again), "vic2")
iam.delete_principal(conn, rt, "vic2", "adm")
check("a delete drops the mark", conn.execute(
    "SELECT COUNT(*) FROM mfa_reenrol WHERE principal IN ('vic','vic2')").fetchone()[0], 0)

section("F11: where 2FA is not required, a reset leaves a password-only account")
iam.add_principal(conn, "relaxed", "user", "test")
iam.set_principal_password(conn, "relaxed", "relaxed-password")
iam.enroll_totp(conn, "relaxed", rt)
iam.set_setting(conn, "require-2fa:relaxed", "off")
out = iam.reset_principal_mfa(conn, rt, "relaxed", "adm")
check("no mark and no link", (iam.reenrol_required(conn, "relaxed"), out["enrolment_token"]),
      (False, None))
check("...the password signs in, as the policy allows", iam.verify_login(conn, rt, "relaxed",
                                                                          "relaxed-password").ok, True)

section("F11: a console passkey reset needs the one-time link too (found in the 0.1.5 cleanup)")
import json  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
iam.add_principal(conn, "pk", "user", "test")
iam.set_principal_password(conn, "pk", "pk-password-1")
conn.execute("INSERT INTO passkeys(credential_id, principal, alg, pubkey_x, pubkey_y, name, created_at, created_by)"
             " VALUES ('Y3JlZC1waw', 'pk', '-7', 'eA', 'eQ', 'key', ?, 'pk')", (time.time(),))
conn.commit()
_env = dict(os.environ, AGENTI_IAM_DB=str(iam_path), AGENTI_RUNTIME_DB=str(rt_path),
            PYTHONPATH=str(Path(__file__).resolve().parent))
_p = subprocess.run([sys.executable, str(Path(__file__).resolve().parent / "iam.py"), "--json",
                     "--actor", "adm", "user", "reset-passkeys", "pk"],
                    capture_output=True, text=True, env=_env)
try:
    _out = json.loads(_p.stdout)
except ValueError:
    _out = {"raw": _p.stdout[-300:] + _p.stderr[-300:]}
check("the passkey-only account loses its passkey", _out.get("passkeys_removed", _out), 1)
check("...gets a one-time set-up link and is marked waiting for it",
      (bool(_out.get("enrolment_token")), iam.reenrol_required(conn, "pk")), (True, True))
r = H({"op": "login", "principal": "pk", "password": "pk-password-1", "addr": "192.0.2.9"})
check("...so the password alone neither signs in nor enrolls an authenticator", (r["ok"], r["status"]),
      (False, 401))

section("F11 defence in depth: a session confined to 2FA setup approves nothing")
iam.add_principal(conn, "fresh", "user", "test")
iam.set_principal_password(conn, "fresh", "fresh-password")     # set at a terminal, no factor yet
r = H({"op": "login", "principal": "fresh", "password": "fresh-password"})
check("an unmarked account with no factor still gets a confined session", r["mfa_setup_required"], True)
check("...and may still prove itself to enrol a factor",
      refused(iam.reauthenticate_self, conn, rt, "fresh", "fresh-password", None), None)
a = H({"op": "approve_action", "session_id": r["session_id"], "password": "fresh-password",
       "action": {"op": "action-approve", "agent": "exploit", "request_id": "a1b2c3d4",
                  "options_hash": "f" * 16, "owner": "fresh", "resource": iam.ORG_RESOURCE}})
check("...but authd mints it no approval grant", (a["status"], "two-factor" in a["error"]), (403, True))

# ---------------------------------------------------------------------------
section("F35: a new set-up link ends the older one")
iam.add_principal(conn, "dave", "user", "test")
l1 = iam.mint_enrolment_token(rt, conn, "dave", "adm")
l2 = iam.mint_enrolment_token(rt, conn, "dave", "adm")
check("the older link no longer resolves", iam.enrolment_token_principal(rt, l1), None)
s1 = iam.totp_generate_secret()
check("...and cannot be used", "invalid or has expired" in (
    refused(iam.consume_enrolment_token, conn, rt, l1, "dave-password", s1, iam.totp_code(s1)) or ""),
    True)
check("the new link enrols once", iam.consume_enrolment_token(
    conn, rt, l2, "dave-password", s1, iam.totp_code(s1))[0], "dave")

# ---------------------------------------------------------------------------
section("F38: disable ends every session; re-enable starts from none")
iam.add_principal(conn, "olly", "user", "test")
iam.set_principal_password(conn, "olly", "olly-password")
iam.set_setting(conn, "require-2fa:olly", "off")
sid = H({"op": "login", "principal": "olly", "password": "olly-password"})["session_id"]
check("a live session", authenticates(sid), "olly")
iam.add_principal(conn, "olly-b", "user", "test")
g = iam.mint_action_grant(rt, "adm", {"op": "disable-principal", "principal": "olly",
                                      "resource": iam.ORG_RESOURCE})
out = iam.web_disable_principal(conn, rt, "olly", iam.ORG_RESOURCE, g)
check("disabling from the web ends it at once (not only when next used)", (out["sessions_revoked"],
                                                                           sessions("olly")), (1, 0))
g = iam.mint_action_grant(rt, "adm", {"op": "enable-principal", "principal": "olly",
                                      "resource": iam.ORG_RESOURCE})
iam.web_enable_principal(conn, rt, "olly", iam.ORG_RESOURCE, g)
check("after re-enable the old session does not come back", authenticates(sid), None)
sid = H({"op": "login", "principal": "olly", "password": "olly-password"})["session_id"]
rt.execute("INSERT INTO sessions(id, principal, csrf, created_at, expires_at, last_seen)"
           " VALUES ('planted', 'olly', 'c', 0, 9e12, 0)")       # a row a failed revoke left behind
rt.commit()
iam.set_principal_active(conn, "olly", False, runtime=rt)
check("the console disable ends them too", sessions("olly"), 0)
iam.set_principal_active(conn, "olly", True, runtime=rt)
check("...and re-enable starts from none", (authenticates(sid), sessions("olly")), (None, 0))
l3 = iam.mint_enrolment_token(rt, conn, "olly-b", "adm")
iam.set_principal_active(conn, "olly-b", False, runtime=rt)
check("disabling ends the account's unused set-up links", iam.enrolment_token_principal(rt, l3), None)

# ---------------------------------------------------------------------------
section("F36: registering a passkey ends password-only sessions")
iam.add_principal(conn, "pia", "user", "test")
iam.set_principal_password(conn, "pia", "pia-password")
attacker = H({"op": "login", "principal": "pia", "password": "pia-password"})
check("a password-only session, confined to 2FA setup", attacker["mfa_setup_required"], True)
cred = ("cred-pia-1", "ES256", "x" * 43, "y" * 43, 0)
g = iam.mint_action_grant(rt, "pia", iam.webauthn_register_action("pia", *cred))
out = iam.passkey_commit(conn, rt, "pia", *cred, "laptop", g)
check("the passkey is registered and every session ended", (out["sessions_revoked"], sessions("pia")),
      (1, 0))
check("the session opened with the password alone is gone (was alive, unconfined)",
      authenticates(attacker["session_id"]), None)

# ---------------------------------------------------------------------------
section("audit run 4: credentials that change while they are being checked")
_real = iam.verify_login


def during(change):
    """The next password check passes, and `change` finishes before its result is used."""
    def once(*a, **kw):
        iam.verify_login = _real
        out = _real(*a, **kw)
        change()
        return out
    iam.verify_login = once


iam.add_principal(conn, "race", "user", "test")
iam.set_principal_password(conn, "race", "old-password-1")
iam.set_setting(conn, "require-2fa:race", "off")
LOGIN = {"op": "login", "principal": "race", "password": "old-password-1"}
during(lambda: iam.set_principal_password(conn, "race", "new-password-1", runtime=rt))
r = H(LOGIN)
check("a password changed during the sign-in: no session, and it says to sign in again",
      (r["ok"], r.get("status"), "sign in again" in r.get("error", ""), sessions("race")), (False, 401, True, 0))
iam.set_principal_password(conn, "race", "old-password-1", runtime=rt)
during(lambda: iam.set_principal_active(conn, "race", False, runtime=rt))
check("...the same for an account disabled meanwhile", (H(LOGIN)["ok"], sessions("race")), (False, 0))
iam.set_principal_active(conn, "race", True, runtime=rt)
sid = H(LOGIN)["session_id"]


def open_grants(name):
    return rt.execute("SELECT COUNT(*) FROM action_grants WHERE principal=? AND used_at IS NULL", (name,)).fetchone()[0]


during(lambda: iam.set_principal_password(conn, "race", "new-password-1", runtime=rt))
r = H({"op": "approve_action", "session_id": sid, "password": "old-password-1",
       "action": {"op": "action-approve", "agent": "exploit", "request_id": "a1b2c3d4",
                  "options_hash": "f" * 64, "owner": "race", "resource": iam.ORG_RESOURCE}})
check("...and no approval is left behind", (r["ok"], open_grants("race")), (False, 0))

iam.mint_action_grant(rt, "race", iam.password_change_action("race"))
iam.mint_webauthn_challenge(rt, purpose="register", principal="race")
iam.set_principal_password(conn, "race", "third-password-1", runtime=rt)
check("a password reset also ends open approvals and passkey ceremonies",
      (open_grants("race"), rt.execute("SELECT COUNT(*) FROM webauthn_challenges WHERE principal='race'").fetchone()[0]),
      (0, 0))

section("audit run 4: an account waiting for its set-up link takes no factor another way")
iam.set_setting(conn, "require-2fa:race", "on")
iam.enroll_totp(conn, "race", rt)
iam.reset_principal_mfa(conn, rt, "race", "adm")
cred = ("cred-race-1", "ES256", "x" * 43, "y" * 43, 0)
g = iam.mint_action_grant(rt, "race", iam.webauthn_register_action("race", *cred))
check("a passkey approved before the reset is refused",
      ("set-up link" in (refused(iam.passkey_commit, conn, rt, "race", *cred, "laptop", g) or ""),
       iam.has_passkey(conn, "race")), (True, False))

section("audit run 4: the last factor of an account that must have one stays")
pia2 = ("cred-pia-2", "ES256", "x" * 43, "y" * 43, 0)
check("removing the only passkey is refused",
      "only second factor" in (refused(iam.remove_own_passkey, conn, rt, "pia", "cred-pia-1") or ""), True)
g = iam.mint_action_grant(rt, "pia", iam.webauthn_register_action("pia", *pia2))
iam.passkey_commit(conn, rt, "pia", *pia2, "phone", g)
check("...allowed with a second passkey", iam.remove_own_passkey(conn, rt, "pia", "cred-pia-2"), True)
iam.enroll_totp(conn, "pia", rt)
check("...or with an authenticator app", iam.remove_own_passkey(conn, rt, "pia", "cred-pia-1"), True)
iam.reset_totp(conn, "pia", rt)
iam.set_setting(conn, "require-2fa:pia", "off")
g = iam.mint_action_grant(rt, "pia", iam.webauthn_register_action("pia", *cred))
iam.passkey_commit(conn, rt, "pia", *cred, "laptop", g)
check("...or when 2FA is not required", iam.remove_own_passkey(conn, rt, "pia", "cred-race-1"), True)

section("audit run 4: a set-up link from the web takes an approval")
iam.add_principal(conn, "newop", "user", "test")
check("no such approval, no link", "no such approval" in (
    refused(iam.web_enrolment_link, conn, rt, "newop", iam.ORG_RESOURCE, "nope") or ""), True)
g = iam.mint_action_grant(rt, "adm", iam.ga.principal_op("enrolment-link", "newop", iam.ORG_RESOURCE))
check("an approval for one account makes no link for another", "does not match" in (
    refused(iam.web_enrolment_link, conn, rt, "dave", iam.ORG_RESOURCE, g) or ""), True)
out = iam.web_enrolment_link(conn, rt, "newop", iam.ORG_RESOURCE, g)
check("...with it, the link is made in the admin's name",
      (iam.enrolment_token_principal(rt, out["enrolment_token"]), out["approved_by"]), ("newop", "adm"))
_iam_py = [sys.executable, iam.__file__]
_p = subprocess.run([*_iam_py, "--actor", iam.API_ACCOUNT, "mint-enrolment-link", "newop"],
                    capture_output=True, text=True, env=_env)
check("the web account's bare command is refused", (_p.returncode != 0, "fresh re-authentication" in _p.stderr + _p.stdout),
      (True, True))

section("audit run 4: a link made with the setup code ends with setup")
iam.add_principal(conn, "stray", "user", iam.SETUP_ACTOR, role="admin")
stray = iam.mint_enrolment_token(rt, conn, "stray", iam.SETUP_ACTOR)
iam.set_principal_password(conn, "adm", "adm-password-1")      # an admin can sign in: setup is done
s2 = iam.totp_generate_secret()
check("it no longer sets up an admin", "setup is already done" in (refused(
    iam.consume_enrolment_token, conn, rt, stray, "stray-password", s2, iam.totp_code(s2)) or ""), True)
iam.drop_setup_links(rt)
check("...and is deleted", iam.enrolment_token_principal(rt, stray), None)

section("audit run 4: a rename keeps both two-person rules")
org = _TMP / "org"
org.mkdir()
_real_org, iam.org_dir = iam.org_dir, lambda: org
iam.add_principal(conn, "ann", "user", "test")
(org / "engagement.json").write_text(json.dumps({"engagement_id": "e", "updated_by": "ann"}))
(org / "approval.json").write_text(json.dumps({"approved_by": "ann", "proposed_by": "bob", "digest": "d"}))
(org / "engagement-pending.json").write_text(json.dumps({"author": "ann", "authors": ["bob", "ann"], "digest": "p"}))
(org / "approval.json").chmod(0o640)
iam._rename_in_engagement("ann", "anna")
doc = {n: json.loads((org / f"{n}.json").read_text()) for n in ("engagement", "approval", "engagement-pending")}
check("the approver, the saver and the author follow the new name; nothing else changes", doc, {
    "engagement": {"engagement_id": "e", "updated_by": "anna"},
    "approval": {"approved_by": "anna", "proposed_by": "bob", "digest": "d"},
    "engagement-pending": {"author": "anna", "authors": ["bob", "anna"], "digest": "p"}})
check("...and the file keeps its mode", oct((org / "approval.json").stat().st_mode & 0o777), "0o640")
(org / "engagement-pending.json").write_text("{half")
check("a file that cannot be read refuses the rename and puts the others back",
      ("was not made" in (refused(iam._rename_in_engagement, "anna", "annie") or ""),
       json.loads((org / "approval.json").read_text())["approved_by"]), (True, "anna"))
check("...the account keeps its name too", (
    "was not made" in (refused(iam.rename_principal, conn, rt, "ann", "annie", "adm") or ""),
    conn.execute("SELECT COUNT(*) FROM principals WHERE name='ann'").fetchone()[0]), (True, 1))
iam.org_dir = _real_org

section("audit run 4: records and keys cut short")
hist = _TMP / "cut.jsonl"
hist.write_text('{"event": "renamed", "na')
iam._write_jsonl(hist, {"event": "deleted", "name": "gone"})
check("a record after half a line starts its own line", json.loads(hist.read_text().splitlines()[1])["name"], "gone")
key = _TMP / "caller.key"
key.write_bytes(b"")
check("an empty caller key is never used", "damaged" in (refused(iam.caller_key, False, key) or ""), True)
check("...authd replaces it with a whole one", (len(iam.caller_key(True, key)), len(iam.caller_key(False, key)),
                                                oct(key.stat().st_mode & 0o777)), (32, 32, "0o600"))

section("audit run 4: the authorization log prints one harmless line per row")
r = H({"op": "login", "principal": "x\n2026 allow adm\x1b[2J", "password": "pw"})
check("a name no account can have is refused like a wrong password", (r["status"], r["error"]), (401, "invalid credentials"))
check("...and leaves no row", rt.execute("SELECT COUNT(*) FROM authz_log WHERE principal LIKE 'x%'").fetchone()[0], 0)
iam.log_decision(rt, iam.Decision(False, "adm", "agent:x\nforged\x1b[2J", "org", "no"), "api")
_p = subprocess.run([*_iam_py, "authz-log", "-n", "1"], capture_output=True, text=True, env=_env)
check("a permission with a line break and an escape code prints as one line",
      (len(_p.stdout.splitlines()), "\x1b" in _p.stdout), (2, False))

section("F33: another admin's dashboard stays private")
check("an active admin's dashboard is private", iam.dashboard_access(conn, "adm", "adm2")["allowed"], False)
iam.set_principal_active(conn, "adm2", False, runtime=rt)
check("...and stays private while they are disabled (was open)",
      iam.dashboard_access(conn, "adm", "adm2")["allowed"], False)
iam.set_principal_active(conn, "adm2", True, runtime=rt)
check("there is no grant-free demotion (web_unbind is gone)", hasattr(iam, "web_unbind"), False)
check("demoting takes a grant naming the target: a missing one is refused",
      "no such approval grant" in (refused(iam.web_bind, conn, rt, "adm2", "operator", iam.ORG_RESOURCE,
                                           "not-a-grant") or ""), True)
check("...so the target is still an admin", iam.effective_role_name(conn, "adm2"), "admin")

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

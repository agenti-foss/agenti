#!/usr/bin/env python3
"""test_setup_and_links.py — audit run 3's setup code and links group.

  F07  the package's scripts printed the setup code into apt's term.log
       (group adm can read it), and the code never expired. Now they only
       say how to see it (setup-code --hint), and a code lasts 24 hours;
  F39  a stale setup code was accepted again once no admin could sign in
       (for example after the last one was demoted while an admin who never
       finished their link existed). Now setup is latched done the first time
       an admin can sign in, the code works once, and no change may leave no
       admin who can sign in;
  F10  iam.db was created world-readable and tightened a moment later. Now
       it is private from the first byte.
  (F05, link tokens in the access log, is in test_api_bridge.py.)

Throwaway stores in temp folders; the real iam.py, its CLI and authd.Service.
No root, no network.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_TMP = Path(tempfile.mkdtemp(prefix="setup-links-test-"))
os.environ.update(AGENTI_STATE=str(_TMP / "state"), AGENTI_ROOT=str(_TMP / "data"),
                  AGENTI_KEYS_RUN=str(_TMP / "keys-run"), AGENTI_KEYS_TPM="0")
(_TMP / "state" / "authd").mkdir(parents=True)
sys.path.insert(0, str(HERE))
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


def cli(*argv, stdin=""):
    """The root CLI (as shared/agenti launches it), on the temp stores."""
    r = subprocess.run([sys.executable, str(HERE / "iam.py"), "--json", "--actor", "test", *argv],
                       input=stdin, capture_output=True, text=True, env=os.environ)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"rc": r.returncode, "stderr": r.stderr[-300:]}


def refused(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except iam.IAMError as e:
        return str(e)
    return None


# ---------------------------------------------------------------------------
section("F10: a new user database is private from its first byte")
old = os.umask(0o022)
try:
    fresh = _TMP / "umask-test" / "iam.db"
    iam.open_iam(readonly=False, path=fresh).close()
    check("created under umask 022: no group or other bits (was 0644)", oct(fresh.stat().st_mode & 0o777),
          oct(0o600))
finally:
    os.umask(old)
conf = (HERE / "configure.sh").read_text()
state = conf[conf.index("configure_state() {"):conf.index("# Sessions, lockouts")]
check("configure.sh makes it root:agenti-authd 0640 before SQLite writes a byte",
      state.index('install -o root -g "$AUTHD_USER" -m 0640 /dev/null "$AGENTI_IAM_DB"')
      < state.index("iam.open_iam(readonly=False)"), True)
check("...and runs the schema step under umask 077", "( umask 077;" in state, True)

# ---------------------------------------------------------------------------
section("F07: the package's scripts never print the code; a code expires")
postinst = (HERE.parent / "packaging/debian/agenti/postinst").read_text()
check("postinst only points to the code (--hint), on install and on upgrade",
      (postinst.count("agenti setup-code --hint"), "setup-code --if-needed" in postinst), (2, False))
agenti_src = (HERE / "agenti").read_text()
hint = agenti_src[agenti_src.index("if [[ $hint -eq 1 ]]; then"):]
hint = hint[:hint.index("\n    fi\n")]
check("--hint asks only whether setup is needed, and prints no code",
      ("setup-code --check" in hint, "$code" in hint or "setup_code" in hint), (True, False))
check("--check makes no code", (cli("setup-code", "--check"), (_TMP / "state" / "setup-code").exists()),
      ({"setup_needed": True}, False))
code = cli("setup-code")["setup_code"]
check("the terminal's setup-code makes one", len(iam.normalize_setup_code(code)), 16)
check("asked again, the same code", cli("setup-code")["setup_code"], code)
rt = iam.open_runtime()
rt.execute("UPDATE setup_code SET created_at = created_at - ?", (iam.SETUP_CODE_TTL_S + 1,))
rt.commit()
check("a code older than 24 hours is refused, saying how to get a new one",
      "expired" in (refused(iam.check_setup_code, rt, code) or ""), True)
check("...and is gone", rt.execute("SELECT COUNT(*) FROM setup_code").fetchone()[0], 0)
rt.execute("INSERT INTO setup_code(id, code_hash, created_at, failures) VALUES (1,?,?,0)",
           (iam._hash_setup_code(code), 0))
rt.commit()
new = cli("setup-code")["setup_code"]
check("asking after it expired makes a new code", new != code, True)
rt.close()

# ---------------------------------------------------------------------------
section("F39: the code works once")
H = authd.Service(iam.IAM_DB_PATH, iam.RUNTIME_DB_PATH).handle
r = H({"op": "setup_begin", "code": new, "principal": "first"})
check("the setup page's code mints a grant", bool(r.get("grant")), True)
out = cli("setup-first-admin", "first", f"--grant={r['grant']}")
check("the first admin is made, with its set-up link", (out.get("role"), bool(out.get("enrolment_token"))),
      ("admin", True))
r = H({"op": "setup_begin", "code": new, "principal": "second"})
check("the same code a second time is refused (setup not finished yet)", (r["status"], "no setup code" in r["error"]),
      (403, True))

section("F39: once an admin can sign in, setup is over for good")
cli("user", "set-password", "first", "--password-stdin", stdin="first-admin-password\n")
conn = iam.open_iam(readonly=False)
check("an admin with a password latches setup done (any root CLI write does it)",
      iam.get_setting(conn, iam.SETUP_DONE_KEY), "1")
check("setup-code now refuses", "already done" in cli("setup-code").get("error", ""), True)
# The old way back in: the only admin who can sign in loses that while an
# admin who never used their link exists. Forced here behind the guards' backs.
cli("user", "add", "pending")
cli("bind", "user", "pending", "--role", "admin")
conn.execute("UPDATE principals SET password_hash=NULL WHERE name='first'")
conn.commit()
check("no admin can sign in now, yet setup stays done", iam.setup_needed(conn), False)
rt = iam.open_runtime()
rt.execute("INSERT INTO setup_code(id, code_hash, created_at, failures) VALUES (1,?,?,0)",
           (iam._hash_setup_code(new), __import__("time").time()))
rt.commit()
r = H({"op": "setup_begin", "code": new, "principal": "mallory"})
check("a stale code is refused: the setup page is closed (was a new admin)", r["status"], 409)
rt.close()

section("F39: no change may leave no admin who can sign in")
conn.execute("UPDATE principals SET password_hash=? WHERE name='first'", (iam.hash_password("pw-first-1"),))
conn.commit()
rt = iam.open_runtime()
for what, fn in (("demote", lambda: iam.set_principal_role(conn, "first", "operator", "test")),
                 ("disable", lambda: iam.set_principal_active(conn, "first", False, runtime=rt)),
                 ("delete", lambda: iam.delete_principal(conn, rt, "first", "test"))):
    check(f"{what} the only admin who can sign in, while an unfinished admin exists: refused",
          "only active admin who can sign in" in (refused(fn) or ""), True)
iam.set_principal_role(conn, "pending", "operator", "test")
check("the unfinished admin may still be demoted", iam.effective_role_name(conn, "pending"), "operator")

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

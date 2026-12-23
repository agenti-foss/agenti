#!/usr/bin/python3 -IS
"""
api_bridge.py — the ONLY thing the web tier (agenti-api) may run as root.

Until audit run 1 agenti-api's sudo rule allowed /usr/bin/agenti with any
arguments, and every verb had to remember to refuse it. Several did not
(`<agent> logs` passing options to journalctl, `export` to any folder, a
trailing --help reaching `vault`, set-key, account creation with the admin
role ...), and every password a user typed into an enrollment or reset link
was written by sudo into the system journal, because it was on the command
line (F10-F17, N05).

Now the sudo rule is `agenti-api ALL=(root) NOPASSWD: <this file> ""`: no
arguments at all, so sudo logs nothing but this file's name. The API writes
ONE line of JSON on standard input — {"argv": [...]} — followed, for the few
verbs that take one, by the request body (an attached file, an instruction
text). This program:

  * refuses anything that is not a verb the web tier actually uses
    (default-deny: an allow-list built from every call in shared/api/routes_*.py,
    test_api_bridge.py keeps them in step), and enforces the argument rules
    the risky verbs need (`logs` takes -n N only; no --help anywhere; no
    control characters; create-user cannot set a role; --author and --owner
    are names, --to an installed agent). Every rule reads the argv the CLI
    will dispatch, after its global flags are taken out (dispatched());
  * moves every secret value (passwords, codes, link tokens, grants) out of
    the argument list into environment variables of the root process, which
    only root can read; iam.py, the only program that consumes them, reads
    them back (`@env:AGENTI_ARG_<n>`). No secret appears in sudo's log or in
    /proc/<pid>/cmdline;
  * runs /usr/bin/agenti from / with a minimal environment, so nothing of
    the caller's (PATH, PYTHONPATH, its working directory) reaches root.

The CLI keeps its own refusals (refuse_iam_writes_from_api, console_only,
grant checks): this is a second, independent gate in front of them.
"""
from __future__ import annotations

import functools
import json
import os
import re
import sys
from pathlib import Path

AGENTI_BIN = "/usr/bin/agenti"
# Where an installed agent lives (the CLI's list_agents): a folder holding its
# own <name>-agent.py, shipped with the package or built in Settings. The
# bridge runs with sudo's clean environment, so these are the defaults.
SHIPPED_AGENTS = Path("/usr/lib/agenti/agents")
BUILT_AGENTS = Path("/var/lib/agenti/data/shared/agents")
MAX_INPUT_LINE = 1 << 20        # the argv line; a body follows on stdin
MAX_ARGS = 400
# Root's own deadline for one request (audit run 3, N01): the web tier's kill
# reaches only sudo, so the CLI runs under timeout(1), which ends its whole
# process group. The web tier asks for its own wait plus a little; never more
# than its longest request (turning the vault on).
TIMEOUT_BIN = "/usr/bin/timeout"
MAX_DEADLINE_S = 1800
DEFAULT_DEADLINE_S = 300

NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Every verb the web tier uses (shared/api/routes_*.py). Anything else is refused.
ADMIN_VERBS = frozenset("""
agent-build bindings catalog context-memory context-read context-web create-user delete-user
disable-user enable-user enrol-check enrol-consume list-users mint-enrolment-link
outputs-cat outputs-delete outputs-view passkey-commit passkey-list
password-reset-check password-reset-consume policy prices rename-user reset-user-mfa reset-user-password
self set-api-key set-webauthn setup-first-admin tool-approvals update-check
user-history web-bind
""".split())
AGENT_VERBS = frozenset("""
acknowledge action-approve action-reject action-pending agent-scope attach controls
engagement files findings history interrupt note pause promote-output rename report
reports resume say send send-list set-model snapshot start status stop tools tool-settings
""".split())
TEAM_VERBS = frozenset("""
acknowledge attach consensus files inbox note pause report resume
say show snapshot start status stop
""".split())
ENGAGEMENT_VERBS = frozenset({"show", "set", "approve",
                              "approve-pending", "reject-pending", "withdraw-pending"})

# Options whose value is a secret: moved to the environment. Positional link
# tokens of these admin verbs are secrets too.
SECRET_OPTIONS = frozenset({"--new", "--current", "--totp", "--reauth", "--secret", "--code",
                            "--totp-secret", "--totp-code", "--grant"})
TOKEN_VERBS = frozenset({"enrol-check", "enrol-consume", "password-reset-check", "password-reset-consume"})


class Refused(Exception):
    pass


def read_request(fd: int = 0) -> tuple[list[str], str, int]:
    """(argv, caller assertion or "", deadline in seconds) from the first line of stdin, read one
    byte at a time so the rest of stdin (a body some verbs take) is left
    untouched for agenti."""
    buf = bytearray()
    while len(buf) <= MAX_INPUT_LINE:
        b = os.read(fd, 1)
        if not b or b == b"\n":
            break
        buf += b
    else:
        raise Refused("the request line is too long")
    try:
        req = json.loads(buf.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refused("the request is not one line of JSON")
    argv = req.get("argv") if isinstance(req, dict) else None
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise Refused('the request must be {"argv": ["verb", ...]}')
    if len(argv) > MAX_ARGS:
        raise Refused("too many arguments")
    caller = req.get("caller", "")
    if not isinstance(caller, str) or len(caller) > 2048:
        raise Refused("the caller assertion is malformed")
    deadline = req.get("deadline", DEFAULT_DEADLINE_S)
    if isinstance(deadline, bool) or not isinstance(deadline, int) or not 1 <= deadline <= MAX_DEADLINE_S:
        raise Refused(f"the deadline must be whole seconds from 1 to {MAX_DEADLINE_S}")
    return argv, caller, deadline


def dispatched(argv: list[str]) -> list[str]:
    """`argv` as the CLI will dispatch it: its global-flag loop takes --json,
    --owner X and --copy X (also as --owner=X, --copy=X) out from ANYWHERE
    before it reads a single verb, so every rule below must look at what is
    left, never at fixed positions of the raw list (audit run 3, F25:
    `enum history --owner bob hide ...` passed the history-hide rule). The
    owner and copy values must be names, as resolve_slot requires."""
    out, i = [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--json":
            i += 1
            continue
        name, eq, val = a.partition("=")
        if name in ("--owner", "--copy"):
            if not eq:
                _need(i + 1 < len(argv), a)
                val = argv[i + 1]
                i += 1
            _need(NAME.fullmatch(val), f"{name} {val}")
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def check(argv: list[str]) -> None:
    """Raise Refused unless `argv` is a call the web tier makes."""
    for a in argv:
        if any(ord(c) < 32 or ord(c) == 127 for c in a):
            raise Refused("an argument contains a control character")
        if a in ("--help", "-h"):
            raise Refused("--help is not available to the web tier")
    argv = dispatched(argv)
    _need(argv, "an empty command")
    # An author is a user's name, never a path or "agent:<x>" (F08), and
    # --to names an installed agent (F04): root builds file names from both.
    for value in _flag_values(argv, ("--author",)):
        _need(NAME.fullmatch(value), f"--author {value}")
    for value in _flag_values(argv, ("--to",)):
        _need(NAME.fullmatch(value) and _is_agent(value), f"--to {value}")
    first = argv[0]
    if first in ("agents",):
        return
    if first == "models":
        i = 1
        while i < len(argv):
            option = argv[i]
            if option in ("--status", "--all"):
                i += 1
                continue
            _need(option in ("--provider", "--agent") and i + 1 < len(argv), "models options")
            value = argv[i + 1]
            _need(value in ("anthropic", "openai", "local") if option == "--provider" else bool(NAME.fullmatch(value)), "models option value")
            if option == "--agent":
                _need(_is_agent(value), "models requires an installed agent")
            i += 2
        return
    if first == "dashboard":
        return
    if first == "vault":
        # Only turning it on, with its grant (decision 6); the passphrase is the
        # request body on stdin. Everything else about the vault is terminal-only.
        rest = argv[2:]
        _need(len(argv) > 1 and argv[1] == "enable"
              and all(a.startswith(("--size=", "--grant=")) for a in rest)
              and any(a.startswith("--grant=") for a in rest), f"vault {argv[1:2]}")
        return
    if first == "keys":
        # Unlocking the API keys or sealing them with a first passphrase, each
        # with its grant; the passphrase is the request body on stdin. Status
        # comes with the dashboard; lock, passphrase changes and reset are
        # terminal-only, and no verb ever returns a key.
        rest = argv[2:]
        _need(len(argv) > 1 and argv[1] in ("unlock", "seal")
              and all(a.startswith("--grant=") for a in rest)
              and len(rest) == 1, f"keys {argv[1:2]}")
        return
    if first == "engagement":
        # The sub-verb is the first word after the flags are gone (the CLI
        # reads it there); history and digest are console-only.
        _need(len(argv) > 1 and argv[1] in ENGAGEMENT_VERBS, f"engagement {argv[1:2]}")
        return
    if first == "team":
        _need(len(argv) > 1, "team")
        if argv[1] in ("list", "create"):
            return
        _need(NAME.match(argv[1]) and len(argv) > 2 and argv[2] in TEAM_VERBS, f"team {argv[1:3]}")
        return
    if first == "admin":
        _need(len(argv) > 1 and argv[1] in ADMIN_VERBS, f"admin {argv[1:2]}")
        if argv[1] == "create-user":
            # A role on creation only together with the re-authenticated grant
            # that names it (F15; operator decision 2026-10-22). iam.py checks
            # the grant covers exactly this name, kind and role.
            has_role = any(a == "--role" or a.startswith("--role=") for a in argv)
            has_grant = any(a == "--grant" or a.startswith("--grant=") for a in argv)
            _need(has_grant or not has_role, "create-user --role without an approval grant")
        if argv[1] == "prices":
            # Show, or check now; the policy that allows the download is root's.
            _need(argv[2:] in ([], ["--update"]), f"admin prices {argv[2:3]}")
        return
    # Default-deny: the first word must NAME AN INSTALLED AGENT. Matching the
    # name's shape was not enough: the CLI's own top-level words ('new' ...)
    # have that shape too and reached root before any gate (audit run 2).
    _need(_is_agent(first) and len(argv) > 1 and argv[1] in AGENT_VERBS, f"{first} {argv[1:2]}")
    # Task History is read from the web, never edited: no `history hide`.
    _need(not (argv[1] == "history" and "hide" in argv[2:3]), f"{first} history hide")


# ---------------------------------------------------------------------------
# Who is asking (audit run 3, design item 7.3). authd signs it; root verifies
# it here, and every identity in the command must be that caller (or someone
# the caller may act for). The web tier no longer chooses whose name root
# writes into a record or whose run it touches.
# ---------------------------------------------------------------------------
LIBDIR = Path("/usr/lib/agenti")
# The only commands the web tier sends with nobody signed in: first-run setup
# and the one-time links (each carries its own single-use secret).
CALLERLESS = frozenset({"setup-first-admin", "enrol-check", "enrol-consume",
                        "password-reset-check", "password-reset-consume"})
# Flags naming who acts: always the caller.
ACTOR_FLAGS = ("--by", "--author")
# Flags naming whose things are touched: the caller, or someone down the
# dashboard ladder (iam.dashboard_access); admin reads by iam:read.
SUBJECT_FLAGS = ("--owner", "--user")
# admin verbs whose principal positional (index into the dispatched argv) is
# the caller's own: the self-service flows.
SELF_POSITIONAL = {"self": 3, "passkey-commit": 2, "passkey-list": 2}
IAM_READ_SUBJECT_VERBS = frozenset({"bindings", "outputs-view"})


def _flag_values(argv: list[str], names: tuple[str, ...]) -> list[str]:
    out = []
    for i, a in enumerate(argv):
        name, eq, val = a.partition("=")
        if name in names:
            out.append(val if eq else (argv[i + 1] if i + 1 < len(argv) else ""))
    return out


def callerless(argv: list[str]) -> bool:
    d = dispatched(argv)
    return len(d) > 1 and d[0] == "admin" and d[1] in CALLERLESS


def check_identities(argv: list[str], caller: str, may_act_for, may_read_iam) -> None:
    """Raise Refused unless every identity in `argv` is `caller`, or one the
    caller may act for. `may_act_for(target)` is iam.dashboard_access's
    answer, `may_read_iam()` whether the caller holds iam:read."""
    for value in _flag_values(argv, ACTOR_FLAGS):
        _need(value == caller, f"an actor other than the caller ({value!r})")
    d = dispatched(argv)
    admin_read = len(d) > 1 and d[0] == "admin" and d[1] in IAM_READ_SUBJECT_VERBS
    for value in _flag_values(argv, SUBJECT_FLAGS):
        if value == caller:
            continue
        _need(may_act_for(value) or (admin_read and may_read_iam()),
              f"another user's things ({value!r}) without the right to act for them")
    if len(d) > 1 and d[0] == "admin" and d[1] in SELF_POSITIONAL:
        pos = SELF_POSITIONAL[d[1]]
        _need(len(d) > pos and d[pos] == caller, f"{d[1]} for someone other than the caller")


def verified_caller(token: str) -> str:
    """The principal authd vouched for; raises Refused otherwise."""
    if str(LIBDIR) not in sys.path:
        sys.path.insert(0, str(LIBDIR))
    import iam
    try:
        return iam.verify_caller_assertion(iam.caller_key(), token)["p"]
    except iam.IAMError as e:
        raise Refused(f"who is asking could not be established ({e})")


def _is_agent(name: str) -> bool:
    return bool(NAME.match(name)) and any(
        (base / name / f"{name}-agent.py").is_file() for base in (SHIPPED_AGENTS, BUILT_AGENTS))


def _need(ok, what) -> None:
    if not ok:
        raise Refused(f"'{what}' is not something the web tier may run")


def hide_secrets(argv: list[str]) -> tuple[list[str], dict[str, str]]:
    """Replace every secret value with @env:AGENTI_ARG_<n>; return the new
    argv and the variables to set."""
    out, env, n = [], {}, 0

    def stash(value: str) -> str:
        nonlocal n
        n += 1
        env[f"AGENTI_ARG_{n}"] = value
        return f"@env:AGENTI_ARG_{n}"

    token_slot = None
    if len(argv) > 2 and argv[0] == "admin" and argv[1] in TOKEN_VERBS:
        token_slot = 2
    i = 0
    while i < len(argv):
        a = argv[i]
        name, eq, val = a.partition("=")
        if i == token_slot and not a.startswith("-"):
            out.append(stash(a))
        elif a.startswith("--") and eq and name in SECRET_OPTIONS:
            out.append(f"{name}={stash(val)}")
        elif a in SECRET_OPTIONS and i + 1 < len(argv):
            out += [a, stash(argv[i + 1])]
            i += 1
        else:
            out.append(a)
        i += 1
    return out, env


def _refuse(message: str) -> int:
    print(json.dumps({"error": f"REFUSING: {message}."}))
    return 2


def main() -> int:
    if os.geteuid() != 0:
        return _refuse("this runs only through sudo")
    caller = ""
    try:
        argv, token, deadline = read_request()
        check(argv)
        if token or not callerless(argv):
            caller = verified_caller(token)
            import iam
            # Opened only when an identity in argv is not the caller's own.
            conn = functools.cache(lambda: iam.open_iam(readonly=True))
            try:
                check_identities(
                    argv, caller,
                    lambda t: bool(iam.dashboard_access(conn(), caller, t).get("allowed")),
                    lambda: iam.check(conn(), caller, "iam:read", iam.ORG_RESOURCE).allowed)
            finally:
                if conn.cache_info().currsize:
                    conn().close()
    except Refused as e:
        return _refuse(str(e))
    argv, secret_env = hide_secrets(argv)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    # Who is asking, exactly as sudo set it: the CLI's invoking_user() and
    # every refusal for the web tier key on SUDO_USER.
    for k in ("SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"):
        if k in os.environ:
            env[k] = os.environ[k]
    env.update(secret_env)
    if caller:
        env["AGENTI_CALLER"] = caller      # verified above; the CLI may rely on it
    os.chdir("/")
    os.execve(TIMEOUT_BIN, [TIMEOUT_BIN, "--kill-after=5", str(deadline), AGENTI_BIN, *argv], env)
    return 0                                       # not reached


if __name__ == "__main__":
    sys.exit(main())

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

# Every command the web tier uses (shared/api/routes_*.py), and what root asks
# of the caller before it runs: (permission, whose things). The routes check
# the same, but the web tier is what may be hacked, so root does not take its
# word (audit run 4). Anything without a row is refused. "Whose things":
#   ""        names nobody
#   "own"     must name the caller (--owner or --user)
#   "ladder"  the caller, or someone whose dashboard they may open
#   "any"     may name anyone: the permission is the check
# A sub-verb that needs more than its verb has a row of its own.
READ, START, STOP, CHAT, NOTE = "agent:read", "agent:start", "agent:stop", "agent:chat", "agent:note"
AGENT_COMMANDS = {
    "status": (READ, "ladder"), "reports": (READ, "ladder"), "report": (READ, "ladder"),
    "findings": (READ, "ladder"), "history": (READ, "ladder"), "snapshot": (READ, "ladder"),
    "files": (READ, "ladder"), "files remove": (START, "own"),
    "engagement": (READ, ""), "tools": (READ, ""),
    "start": (START, "own"), "attach": (START, "own"), "send": (START, "own"), "send-list": (START, "own"),
    "rename": (START, "own"),
    "stop": (STOP, "ladder"), "stop-subagent": (STOP, "ladder"), "interrupt": (STOP, "ladder"),
    "acknowledge": (NOTE, "ladder"),
    "pause": ("agent:pause", "own"), "resume": ("agent:resume", "own"),
    "say": (CHAT, "own"), "note": (NOTE, "own"), "set-model": (CHAT, "own"),
    "action-pending": (CHAT, "own"), "action-approve": (CHAT, "own"), "action-reject": (CHAT, "own"),
    "promote-output": ("output:promote", "own"),
    "controls": ("iam:read", ""), "agent-scope": ("iam:read", ""), "tool-settings": ("iam:read", ""),
    "agent-scope set": ("iam:manage", ""), "tool-settings set": ("iam:manage", ""),
}
TEAM_COMMANDS = {
    "list": (READ, "ladder"), "create": ("team:manage", "own"),
    "show": (READ, "ladder"), "status": (READ, "ladder"), "files": (READ, "ladder"), "inbox": (READ, "ladder"),
    "consensus": (READ, "ladder"), "report": (READ, "ladder"), "snapshot": (READ, "ladder"),
    "files remove": (START, "own"), "start": (START, "own"), "attach": (START, "own"),
    "stop": (STOP, "ladder"), "acknowledge": (STOP, "ladder"),
    "pause": ("agent:pause", "own"), "resume": ("agent:resume", "own"),
    "say": (CHAT, "own"), "note": (NOTE, "own"),
}
ENGAGEMENT_COMMANDS = {
    "show": (READ, ""), "set": ("engagement:manage", ""), "withdraw-pending": ("engagement:manage", ""),
    "approve": ("engagement:approve", ""), "approve-pending": ("engagement:approve", ""),
    "reject-pending": ("engagement:approve", ""),
}
ADMIN_COMMANDS = {
    # Nobody is signed in: each carries its own single-use secret (CALLERLESS).
    **{v: ("", "") for v in ("setup-first-admin", "enrol-check", "enrol-consume",
                             "password-reset-check", "password-reset-consume")},
    # The caller's own credentials (SELF_POSITIONAL).
    **{v: ("", "") for v in ("self", "passkey-commit", "passkey-list")},
    **{v: ("iam:read", "") for v in ("context-read", "list-users", "policy", "update-check", "user-history")},
    "bindings": ("iam:read", "any"),
    **{v: ("iam:manage", "") for v in (
        "agent-build", "catalog", "context-web", "create-user", "delete-user", "disable-user", "enable-user",
        "mint-enrolment-link", "rename-user", "reset-user-mfa", "reset-user-password", "set-api-key",
        "set-webauthn", "web-bind")},
    "context-read memory": (READ, "ladder"), "context-memory": (START, "own"), "tool-approvals": (CHAT, "own"),
    "outputs-view": (READ, "ladder"), "outputs-cat": (READ, "ladder"), "outputs-delete": ("output:delete", "ladder"),
}
TOP_COMMANDS = {"agents": ("", ""), "dashboard": ("", "ladder"), "models": (READ, "own"),
                "vault": ("iam:manage", ""), "keys": ("iam:manage", "")}
AGENT_VERBS, TEAM_VERBS, ENGAGEMENT_VERBS, ADMIN_VERBS = (
    frozenset(k for k in t if " " not in k)
    for t in (AGENT_COMMANDS, {k: v for k, v in TEAM_COMMANDS.items() if k not in ("list", "create")},
              ENGAGEMENT_COMMANDS, ADMIN_COMMANDS))
# Root's shortest deadline. A web tier that asks for less could cut a command
# short halfway (audit run 4): a narrower scope saved, the runs it rules out
# still going. Anything an admin changes gets the full default.
MIN_DEADLINE_S = 30

# Options whose value is a secret: moved to the environment. Positional link
# tokens of these admin verbs are secrets too.
SECRET_OPTIONS = frozenset({"--new", "--current", "--totp", "--reauth", "--secret", "--code",
                            "--totp-secret", "--totp-code", "--grant"})
# Free text a person wrote, private like the secrets: any local account can
# read a command line. It goes to the CLI in the environment and is put back
# there (`@txt:AGENTI_TXT_<n>`), never into root's arguments (audit run 4).
TEXT_OPTIONS = frozenset({"--role", "--reason", "--in", "--out", "--target"})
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
        # Only turning it on (decision 6) and unlocking it (user, 2026-12-22),
        # each with its grant; the passphrase is the request body on stdin.
        # Everything else about the vault is terminal-only.
        rest = argv[2:]
        takes = {"enable": ("--size=", "--grant="), "unlock": ("--grant=",)}
        _need(len(argv) > 1 and argv[1] in takes
              and all(a.startswith(takes[argv[1]]) for a in rest)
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
# dashboard ladder (iam.dashboard_access), as the command's row says.
SUBJECT_FLAGS = ("--owner", "--user")
# admin verbs whose principal positional (index into the dispatched argv) is
# the caller's own: the self-service flows.
SELF_POSITIONAL = {"self": 3, "passkey-commit": 2, "passkey-list": 2}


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


def row_for(argv: list[str]) -> tuple[str, str]:
    """(permission, whose things) for a command check() let through."""
    d = [*dispatched(argv), "", "", "", ""]
    table, verb, sub = {
        "engagement": (ENGAGEMENT_COMMANDS, d[1], d[2]),
        "admin": (ADMIN_COMMANDS, d[1], d[3] if d[1] == "context-read" else d[2]),
        "team": (TEAM_COMMANDS, *((d[1], "") if d[1] in ("list", "create") else (d[2], d[3]))),
    }.get(d[0], (TOP_COMMANDS, d[0], "") if d[0] in TOP_COMMANDS else (AGENT_COMMANDS, d[1], d[2]))
    row = table.get(f"{verb} {sub}") or table.get(verb)
    _need(row, f"{d[0]} {verb}")
    return row


def check_caller(argv: list[str], caller: str, may_act_for, may) -> None:
    """Raise Refused unless `caller` may run this: holds the permission its
    row asks for (`may(permission)`, iam.check), and every identity in it is
    the caller's own or one the row lets them name (`may_act_for(target)`,
    iam.dashboard_access)."""
    permission, whose = row_for(argv)
    _need(not permission or may(permission), f"a command that needs {permission}")
    for value in _flag_values(argv, ACTOR_FLAGS):
        _need(value == caller, f"an actor other than the caller ({value!r})")
    d = dispatched(argv)
    subjects = _flag_values(argv, SUBJECT_FLAGS)
    # Left out, root would answer for everybody: every user's waiting exploit
    # requests, options and all (audit run 4).
    _need(subjects or whose not in ("own", "ladder"), "a command about somebody's runs that names nobody")
    for value in subjects:
        _need(value == caller or whose == "any" or (whose == "ladder" and may_act_for(value)),
              f"another user's things ({value!r}) without the right to act for them")
    if len(d) > 1 and d[0] == "admin" and d[1] in SELF_POSITIONAL:
        pos = SELF_POSITIONAL[d[1]]
        _need(len(d) > pos and d[pos] == caller, f"{d[1]} for someone other than the caller")


def verified_caller(token: str) -> tuple[str, bool]:
    """(the principal authd vouched for, is this `agenti verify`'s own probe);
    raises Refused otherwise. Only authd and root hold the key; root's probe
    has no account, and holds every permission so that what it meets is the
    CLI's own refusal."""
    if str(LIBDIR) not in sys.path:
        sys.path.insert(0, str(LIBDIR))
    import iam
    try:
        said = iam.verify_caller_assertion(iam.caller_key(), token)
        return said["p"], said.get("via") == "verify"
    except iam.IAMError as e:
        raise Refused(f"who is asking could not be established ({e})")


def shortest_deadline(argv: list[str]) -> int:
    return DEFAULT_DEADLINE_S if row_for(argv)[0] in ("iam:manage", "engagement:manage", "engagement:approve") \
        else MIN_DEADLINE_S


def _is_agent(name: str) -> bool:
    return bool(NAME.match(name)) and any(
        (base / name / f"{name}-agent.py").is_file() for base in (SHIPPED_AGENTS, BUILT_AGENTS))


def _need(ok, what) -> None:
    if not ok:
        raise Refused(f"'{what}' is not something the web tier may run")


def hide_text(argv: list[str]) -> tuple[list[str], dict[str, str]]:
    """The same for TEXT_OPTIONS' values, as `@txt:AGENTI_TXT_<n>`, for the
    CLI itself to put back."""
    out, env = [], {}
    for i, a in enumerate(argv):
        if a.startswith("@txt:"):
            raise Refused("an argument is not a value")
        name, eq, val = a.partition("=")
        lead, value = ("", a) if i and argv[i - 1] in TEXT_OPTIONS else (f"{name}=", val)
        if lead and not (eq and name in TEXT_OPTIONS):
            out.append(a)
            continue
        key = f"AGENTI_TXT_{len(env) + 1}"
        env[key] = value
        out.append(f"{lead}@txt:{key}")
    return out, env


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
            caller, probe = verified_caller(token)
            import iam
            conn = functools.cache(lambda: iam.open_iam(readonly=True))
            try:
                check_caller(
                    argv, caller,
                    lambda t: bool(iam.dashboard_access(conn(), caller, t).get("allowed")),
                    lambda p: probe or iam.check(conn(), caller, p, iam.ORG_RESOURCE).allowed)
            finally:
                if conn.cache_info().currsize:
                    conn().close()
        deadline = max(deadline, shortest_deadline(argv))
        argv, text_env = hide_text(argv)
    except Refused as e:
        return _refuse(str(e))
    argv, secret_env = hide_secrets(argv)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    # Who is asking, exactly as sudo set it: the CLI's invoking_user() and
    # every refusal for the web tier key on SUDO_USER.
    for k in ("SUDO_USER", "SUDO_UID", "SUDO_GID", "SUDO_COMMAND"):
        if k in os.environ:
            env[k] = os.environ[k]
    env.update(text_env)
    env.update(secret_env)
    if caller:
        env["AGENTI_CALLER"] = caller      # verified above; the CLI may rely on it
    os.chdir("/")
    os.execve(TIMEOUT_BIN, [TIMEOUT_BIN, "--kill-after=5", str(deadline), AGENTI_BIN, *argv], env)
    return 0                                       # not reached


if __name__ == "__main__":
    sys.exit(main())

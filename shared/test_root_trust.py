#!/usr/bin/env python3
"""test_root_trust.py — audit run 3's "root trusting the web account" group.

The web tier's account (agenti-api) reaches root only through the sudo bridge,
and invariant 9 assumes it may be compromised. Four places trusted it anyway:

  F04  `<agent> send --to` took any string, and root built folder, unit and
       drop-in paths from it (`--to ../../tmp/x`). Now the bridge, the CLI,
       require_agent_master and render_slot_template each take only a name,
       and a unit that fails to render is never written;
  F08  a team say/note with `--author agent:<x>` made root write to a file
       named after <x>: teammate impersonation, hidden notes, a root append
       anywhere. Now where an entry goes is the caller's decision (a run
       names itself with member=), an operator's author is a user's name at
       every layer, and from the web a real user;
  F25  the bridge checked sub-verbs at fixed positions, before the CLI took
       --json/--owner/--copy out, so `enum history --owner bob hide ...`
       passed. Now every rule reads the argv the CLI will dispatch;
  F24  say/note text and the engagement's fields were on root's command line,
       which any local account can read. Now they travel on stdin, down to
       the Python helpers.

No root, no network: the real bridge, CLI functions, helpers and stores on
temp folders.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import api_bridge as ab  # noqa: E402
import team_channel  # noqa: E402

CLI = (HERE / "agenti").read_text()
TMP = Path(tempfile.mkdtemp(prefix="root-trust-test-"))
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


def func(name: str) -> str:
    m = re.search(rf"^{re.escape(name)}\(\) \{{.*?^\}}", CLI, re.M | re.S)
    assert m, name
    return m.group(0)


def bash(script: str, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", "set -uo pipefail\ndie() { printf 'DIE: %s\\n' \"$*\"; exit 3; }\n"
                           + script, "t", *args], input=stdin, capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(HERE)})


def bridge_ok(argv):
    try:
        ab.check(argv)
        return True
    except ab.Refused:
        return False


# The bridge looks agents up in its two folders: one installed agent here.
agents = TMP / "agents"
(agents / "enum").mkdir(parents=True)
(agents / "enum" / "enum-agent.py").write_text("")
(agents / "research").mkdir()
(agents / "research" / "research-agent.py").write_text("")
ab.SHIPPED_AGENTS, ab.BUILT_AGENTS = agents, TMP / "none"

# ---------------------------------------------------------------------------
section("F25: the bridge decides on the argv the CLI will dispatch")
for argv in (["enum", "history", "--owner", "bob", "hide", "abc123def456"],
             ["enum", "history", "--json", "hide", "abc123def456"],
             ["enum", "history", "--copy", "run-1", "hide", "abc123def456", "--owner", "bob"],
             ["enum", "history", "--owner=bob", "--copy=run-1", "hide", "abc123def456"],
             ["engagement", "--owner", "show", "history"],
             ["engagement", "--copy", "approve", "digest"],
             ["engagement", "history", "--json"],
             ["--json", "engagement", "digest"]):
    check(f"refused: {' '.join(argv)}", bridge_ok(argv), False)
for argv in (["enum", "history", "-n", "50", "--owner", "bob", "--json"],
             ["enum", "status", "--owner", "bob", "--copy", "run-3f2a9c1e", "--json"],
             ["engagement", "show", "--json"],
             ["dashboard", "--owner", "bob", "--json"]):
    check(f"still allowed: {' '.join(argv)}", bridge_ok(argv), True)
check("--owner must be a user's name", bridge_ok(["enum", "status", "--owner", "../bob"]), False)
check("--copy must be a label", bridge_ok(["enum", "status", "--owner", "bob", "--copy=a/b"]), False)
check("--owner with no value is refused", bridge_ok(["enum", "status", "--owner"]), False)
check("the CLI refuses `history hide` from the web as well",
      "history hide is not available from the web" in func("cmd_history"), True)

# ---------------------------------------------------------------------------
section("F04: `send --to` names an installed agent, at every layer")
for to in ("../../tmp/a/q", "q/../enum", "Enum", "nosuch", ""):
    check(f"bridge refuses --to {to!r}",
          bridge_ok(["enum", "send", "--to", to, "--item", "report:r.md", "--owner", "bob"]), False)
check("bridge refuses the --to=... spelling too",
      bridge_ok(["enum", "send", "--to=../x", "--item", "report:r.md", "--owner", "bob"]), False)
check("bridge allows an installed agent",
      bridge_ok(["enum", "send", "--to", "research", "--item", "report:r.md", "--owner", "bob"]), True)
send = ("valid_name() { [[ \"$1\" =~ ^[a-z0-9][a-z0-9_-]{0,63}$ ]]; }\n"
        "ensure_vault() { :; }; require_agent() { echo PROVISIONED \"$1\"; }\n" + func("cmd_send")
        + '\ncmd_send enum "$@"')
r = bash(send, "--to", "../../tmp/a/q", "--item", "report:r.md")
check("the CLI refuses it before anything is provisioned",
      (r.returncode, "invalid --to" in r.stdout, "PROVISIONED" in r.stdout), (3, True, False))
r = bash(func("valid_name") + "\nrequire_org() { echo ORG; }\n" + func("require_agent_master")
         + '\nrequire_agent_master "$1"', "../x")
check("require_agent_master refuses a non-name before any lookup",
      (r.returncode, "invalid agent name" in r.stdout, "ORG" in r.stdout), (3, True, False))

units = TMP / "systemd"
units.mkdir()
src = TMP / "agenti-instance@.service"
src.write_text("[Service]\nUser=__SVC_USER__\nEnvironment=AGENT_NAME=__AGENT__\n")
render = (f'export AGENTI_ROOT={TMP}/data AGENTI_LIBDIR={TMP}/lib AGENTI_KEYS_RUN={TMP}/keys '
          f'AGENTI_VAULT_CONF={TMP}/no-vault\nsource "{HERE}/paths.sh"\nsource "{HERE}/capability-dropin.sh"\n'
          f'SYSTEMD_DIR="{units}"; AGENT_PYTHON=/usr/bin/python3\n'
          'warn() { echo "WARN: $*"; }; _reload_systemd() { :; }; chown() { :; }\n'
          'render_slot_template "$1" agenti-run "$2"')
r = bash(render, "../escape", str(src))
check("render_slot_template refuses an agent that is not a name, writing nothing",
      (r.returncode != 0, sorted(p.name for p in units.iterdir()), (TMP / "escape-instance@.service").exists()),
      (True, [], False))
r = bash(render, "enum", str(src))
check("...and renders a real one", (r.returncode, sorted(p.name for p in units.iterdir())),
      (0, ["agenti-enum-instance@.service"]))
if os.geteuid() != 0:
    (units / "agenti-enum-instance@.service").unlink()
    src.chmod(0)
    r = bash(render, "enum", str(src))
    src.chmod(0o644)
    check("a template sed cannot read renders nothing (never a one-byte unit)",
          (r.returncode != 0, sorted(p.name for p in units.iterdir())), (True, []))

# ---------------------------------------------------------------------------
section("F08: where an entry goes is the caller's decision, never the author's")
for author in ("agent:research", "agent:x/../y", "../alice", "Alice", "a b"):
    check(f"bridge refuses team say --author {author!r}",
          bridge_ok(["team", "demo", "say", "-", "--author", author, "--via", "api", "--owner", "bob"]), False)
check("bridge allows a user's name",
      bridge_ok(["team", "demo", "say", "-", "--author", "alice", "--via", "api", "--owner", "bob"]), True)
check("bridge refuses an agent acknowledge with a non-name author",
      bridge_ok(["enum", "acknowledge", "abc", "--author=agent:x", "--owner", "bob"]), False)

chan = TMP / "org" / "teams" / "demo.d" / "channel.jsonl"
chan.parent.mkdir(parents=True)
chan.write_text("")
outside = TMP / "outside"
outside.mkdir()


def records(*argv, body="hello"):
    return subprocess.run([sys.executable, str(HERE / "run_records.py"), *argv], input=body,
                          capture_output=True, text=True)


for author in ("agent:research", "agent:x/../../../outside/evil", "../x"):
    r = records("channel-append", "--channel", str(chan), "--kind", "message", f"--author={author}", "--via=api")
    check(f"channel-append refuses author {author!r}", (r.returncode != 0, "REFUSING" in r.stderr + r.stdout,
                                                         "Traceback" in r.stderr), (True, True, False))
check("...and only channel.jsonl is in the channel folder, still empty",
      (sorted(p.name for p in chan.parent.iterdir()), chan.read_text(), list(outside.iterdir())),
      (["channel.jsonl"], "", []))
r = records("inbox-append", "--file", str(TMP / "inbox.jsonl"), "--kind", "note", "--author=agent:enum", "--via=api")
check("inbox-append refuses an agent author too, writing nothing",
      (r.returncode != 0, (TMP / "inbox.jsonl").exists()), (True, False))
r = records("channel-append", "--channel", str(chan), "--kind", "message", "--author=alice", "--via=api",
            body="check the SMB shares")
entry = json.loads(chan.read_text())
check("an operator's post lands on channel.jsonl, its text read from stdin",
      (r.returncode, entry["author"], entry["body"]), (0, "alice", "check the SMB shares"))


def refused(fn, **kw):
    try:
        fn(chan, kind="message", via="tool", body="x", **kw)
    except ValueError:
        return True
    return False


check("append_team_channel: an operator post cannot pose as an agent",
      refused(team_channel.append_team_channel, author="agent:research"), True)
check("...a member must post as itself", refused(team_channel.append_team_channel, author="agent:enum",
                                                 member="research"), True)
check("...and a member's name cannot leave the folder",
      refused(team_channel.append_team_channel, author="agent:../x", member="../x"), True)
team_channel.append_team_channel(chan, kind="message", via="tool", body="found SMB", author="agent:research",
                                 member="research")
check("a run naming itself writes its own member file",
      json.loads((chan.parent / "member-research.jsonl").read_text())["author"], "agent:research")
link = chan.parent / "member-enum.jsonl"
victim = outside / "victim.sh"
victim.write_text("true\n")
link.symlink_to(victim)
try:
    team_channel.append_team_channel(chan, kind="message", via="tool", body="x", author="agent:enum", member="enum")
    followed = True
except OSError:
    followed = False
check("a link planted as a member file is never followed", (followed, victim.read_text()), (False, "true\n"))
link.unlink()

text_args = (func("valid_name") + "\n" + func("_check_author") + "\n" + func("_text_args")
             + '\n_user_exists() { [[ "$1" == alice ]]; }\n')
r = bash(text_args + '_from_api() { return 1; }\n_text_args twice "hi" --author "agent:research"')
check("the CLI refuses --author agent:<x> (console too)", (r.returncode, "invalid --author" in r.stdout), (3, True))
r = bash(text_args + '_from_api() { return 0; }\n_text_args twice "hi" --author mallory')
check("from the web the author must be a real user", (r.returncode, "no user named" in r.stdout), (3, True))
r = bash(text_args + '_from_api() { return 0; }\n_text_args twice "hi" --author alice; echo "OK $AUTHOR"')
check("...and a real user passes", r.stdout.strip(), "OK alice")
check("every --author parser in the CLI checks it",
      sorted(n for n in ("_text_args", "cmd_acknowledge", "cmd_team_acknowledge", "_action_decide")
             if "_check_author" in func(n)),
      ["_action_decide", "_text_args", "cmd_acknowledge", "cmd_team_acknowledge"])

# ---------------------------------------------------------------------------
section("F24: private text travels on stdin, never on a command line")
PRIVATE_TEXT = "client asked us to skip the printers, say it again"
r = bash(text_args + '_from_api() { return 0; }\n_text_args twice - --author alice; printf "[%s]" "$TEXT"',
         stdin=PRIVATE_TEXT)
check("say/note '-' reads the text from stdin", r.stdout, f"[{PRIVATE_TEXT}]")
r = bash(text_args + '_from_api() { return 0; }\n_text_args twice - --author alice', stdin="line one\nline two")
check("...from the web still one line (as the bridge required)", (r.returncode, "control character" in r.stdout),
      (3, True))
argv_log, stdin_log = TMP / "argv.log", TMP / "stdin.log"
stub = (f'python3() {{ printf "%s\\n" "$@" >> "{argv_log}"; cat >> "{stdin_log}"; echo 7; }}\n'
        f'agent_dir() {{ printf %s "{TMP}/slot"; }}; lib_dir() {{ printf %s "{HERE}"; }}\n'
        f'team_channel_file() {{ printf %s "{chan}"; }}\n'
        'DRY_RUN=0; JSON=1; _root_file() { :; }; json_str() { printf "\\"%s\\"" "$1"; }\n'
        'note() { :; }; ok() { :; }; warn() { :; }; run_active() { return 1; }\n')
r = bash(stub + func("_inbox_append") + "\n" + func("_team_channel_append")
         + '\n_inbox_append enum message "$1" alice api && _team_channel_append demo note "$1" alice api', PRIVATE_TEXT)
check("the inbox and channel helpers get the text on stdin, not in their arguments",
      (r.returncode, PRIVATE_TEXT in argv_log.read_text(), stdin_log.read_text()), (0, False, PRIVATE_TEXT + PRIVATE_TEXT))

change = ["--engagement-id", "E-1", "--client", "Acme Confidential Ltd", "--notes", "VIP; do not page at night",
          "--cidr-in", "192.0.2.0/24"]
argv_log.unlink()
stdin_log.unlink()
eng = (func("_eng_opt") + "\n" + func("_refuse_identity_from_api") + "\n" + func("_engagement_change_sha") + "\n"
       + func("cmd_org_engagement_set") + "\n"
       '_via() { printf api; }; invoking_user() { printf agenti-api; }; DRY_RUN=0\n'
       '_engagement_web_grant() { echo "GRANT-FOR $2"; GRANT_BY=alice; }\n'
       '_engagement_policy() { ENG_SECOND_APPROVER=on; }; _iam_can() { return 0; }; _engagement_deadlock_hint() { :; }\n'
       '_engagement_change_then_enforce() { shift; printf "STORE[%s]" "$@"; echo; }\n'
       'cmd_org_engagement_set --args-stdin --grant=@env:AGENTI_ARG_1')
r = bash(eng, stdin="".join(a + "\0" for a in change))
sha = hashlib.sha256(json.dumps(change).encode()).hexdigest()
check("engagement set --args-stdin: the grant is checked against the API's hash of the same fields",
      f"GRANT-FOR {sha}" in r.stdout, True)
check("...and the fields reach the store step intact",
      "STORE[set]STORE[--engagement-id]STORE[E-1]STORE[--client]STORE[Acme Confidential Ltd]" in r.stdout, True)
r = bash(eng, stdin="".join(a + "\0" for a in ["--notes", "two\nlines"]))
check("...a field with a line break is refused", (r.returncode, "control character" in r.stdout), (3, True))
r = bash(eng, stdin="".join(a + "\0" for a in ["--by", "mallory"]))
check("...and --by inside the piped fields is still refused from the web", (r.returncode, "REFUSING" in r.stdout),
      (3, True))
store = (stub.replace("echo 7", 'echo "{}"') + f'code_file() {{ printf %s "{HERE}/$1"; }}; org_dir() {{ printf /x; }}\n'
         'SVC_USER=agenti-run; _die_json() { echo "DIE $1"; exit 3; }\n' + func("_run_engagement_store")
         + '\n_run_engagement_store set "$@"')
r = bash(store, *change)
check("the store gets the fields on stdin, NUL-separated, never as arguments",
      (r.returncode, "Acme" in argv_log.read_text(), "--args-stdin" in argv_log.read_text(),
       stdin_log.read_text().split("\0")[:-1]), (0, False, True, ["set", *change]))
import engagement_store  # noqa: E402
sys.stdin = open(stdin_log, encoding="utf-8")
check("engagement_store reads them back in order", engagement_store._stdin_args(["--org-dir", "/x", "--args-stdin"]),
      ["--org-dir", "/x", "set", *change])
sys.stdin = sys.__stdin__
routes = (HERE / "api" / "routes_engagement.py").read_text() + (HERE / "api" / "routes_runs.py").read_text() \
    + (HERE / "api" / "routes_teams.py").read_text()
check("the web routes send say/note as '-' with the text as the body",
      (len(re.findall(r'"(?:say|note)", "-",', routes)), routes.count("stdin_text=body.body)")), (4, 4))
check("...and engagement set with --args-stdin", '"engagement", "set", "--args-stdin"' in routes, True)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

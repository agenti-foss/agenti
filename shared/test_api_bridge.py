#!/usr/bin/env python3
"""test_api_bridge.py — the web tier's only way to root (shared/api_bridge.py)
and the API side that talks to it (shared/api/cli_bridge.py).

    python3 shared/test_api_bridge.py

No root, no sudo. What each section pins down:
  * every verb shared/api/routes_*.py calls is on the bridge's list, read from
    those files themselves, so the API and the bridge cannot drift apart;
  * everything else is refused: verbs the web tier never uses (export,
    set-key, vault, set-limit, bind ...), --help anywhere, control characters,
    journalctl options on `logs`, a role on create-user (audit run 1, fix 2);
  * every secret (passwords, codes, link tokens, grants) leaves the argument
    list for the environment, and iam.py puts it back (N05);
  * the request line is read without consuming the body that follows it, and
    cli_bridge sends the command on stdin, never as sudo arguments.
"""
import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tests" / "api"))
import with_fastapi  # noqa: E402

with_fastapi.use(__file__)     # without it the live half says so, below
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "api"))
import api_bridge as ab  # noqa: E402
import iam  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


_agents = Path(tempfile.mkdtemp(prefix="agenti-bridge-agents-"))
for _a in ("enum", "research"):
    (_agents / _a).mkdir()
    (_agents / _a / f"{_a}-agent.py").write_text("")
(_agents / "half-removed").mkdir()
ab.SHIPPED_AGENTS = _agents
ab.BUILT_AGENTS = _agents / "none"


def allowed(argv):
    try:
        ab.check(argv)
        return True
    except ab.Refused:
        return False


section("every verb the API calls is on the bridge's list (read from main.py and routes_*.py)")
# The web tier is main.py plus routes_*.py: every route module is read, not just one file.
_ROUTE_FILES = [HERE / "api" / "main.py", *sorted((HERE / "api").glob("routes_*.py"))]
tree = ast.Module(body=[n for f in _ROUTE_FILES for n in ast.parse(f.read_text()).body], type_ignores=[])
CALLS = {"_call", "_call_text", "_call_bytes", "run_agenti", "run_agenti_text", "run_agenti_bytes"}
seen = set()


def shape(args) -> list[str]:
    """The literal verb words of one call, with stand-ins for the names."""
    words = []
    for a in args[:3]:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            words.append(a.value)
        elif isinstance(a, ast.Name) and a.id in ("agent", "scope_agent"):
            words.append("enum")
        elif isinstance(a, ast.Name) and a.id in ("team", "name"):
            words.append("myteam")
        elif isinstance(a, ast.JoinedStr):
            words.append("action-approve")                     # f"action-{body.decision}"
        else:
            break
    return words


for node in ast.walk(tree):
    if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], (ast.Constant, ast.Name)):
        words = shape(node.elts)
    elif isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", None)) in CALLS | {"_call_stdin", "_attach"}:
        words = shape(node.args[1:] if getattr(node.func, "id", "") in ("_call_stdin", "_attach") else node.args)
    elif (isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "to_thread" and node.args
          and getattr(node.args[0], "id", None) in CALLS):
        words = shape(node.args[1:])            # asyncio.to_thread(run_agenti, agent, "snapshot", ...)
    else:
        continue
    if not words or words[0] not in ("admin", "team", "engagement", "dashboard", "agents", "models", "enum"):
        continue
    if words[0] == "enum" and len(words) < 2:
        continue
    seen.add(tuple(words[:1] if words[0] == "models" else words[:3] if words[0] == "team" else words[:2]))
# A shape cut off after --owner/--copy gets a stand-in value, as the route sends one.
missing = sorted(w for w in seen
                 if not allowed(list(w) + (["alice"] if w[-1] in ("--owner", "--copy") else []) + ["--json"]))
check(f"all {len(seen)} verb shapes the API uses pass the bridge", missing, [])
# ...and the other way round: every verb root allows is one the API uses, so
# removing a route also narrows root's gate. (One f-string, action-{decision},
# stands for both action-approve and action-reject.)
_used = {"agent": {w[1] for w in seen if w[0] == "enum"} | {"action-reject"},
         "team": {w[2] for w in seen if w[0] == "team" and len(w) > 2},
         "admin": {w[1] for w in seen if w[0] == "admin" and len(w) > 1}}
check("every verb the bridge allows is one the API uses (no stale root verbs)",
      {k: sorted(v - _used[k]) for k, v in (("agent", ab.AGENT_VERBS), ("team", ab.TEAM_VERBS), ("admin", ab.ADMIN_VERBS))},
      {"agent": [], "team": [], "admin": []})
check("model views accept the provider and owner's installed agent",
      allowed(["models", "--provider", "openai", "--owner", "alice", "--agent", "enum", "--status", "--json"]), True)
check("model views cannot replace the trusted data root",
      allowed(["models", "--root", "/tmp/other"]), False)
check("model views cannot choose an arbitrary provider",
      allowed(["models", "--provider", "other"]), False)
check("...and --all, the whole list for Settings → Engagement's checkboxes",
      allowed(["models", "--provider", "openai", "--owner", "alice", "--all", "--json"]), True)

section("everything else is refused")
for argv in (["enum", "export"], ["enum", "set-key"], ["enum", "purge"], ["vault", "lock"],
             ["vault", "lock", "--help"], ["enum", "status", "--help"], ["admin", "set-limit", "runs", "1"],
             ["admin", "bind", "user", "x", "--role", "admin"], ["admin", "issue-key"], ["admin", "user", "add", "x"],
             ["admin", "set-policy", "require-2fa", "off"], ["setup"], ["verify"], ["gui", "configure"],
             ["new", "x"], ["enum", "logs", "--vacuum-time=1s"], ["enum", "logs", "-n", "5", "+", "_COMM=sudo"],
             ["enum", "logs", "-f"], ["admin", "create-user", "x", "--kind", "user", "--role", "admin"],
             ["admin", "create-user", "x", "--role=admin"], ["../x", "status"], ["Enum", "status"],
             ["enum", "say", "line\nsecond"], ["engagement", "import"], ["team", "x", "purge"], ["docs", "list"], ["docs", "search", "--query=x"], [],):
    check(f"refused: {argv}", allowed(argv) if argv else False, False)
check("the pending-change decisions reach root (each carries its own grant)",
      [allowed(["engagement", v, "--expect-digest=" + "a" * 64, "--grant=G", "--json"])
       for v in ("approve-pending", "reject-pending", "withdraw-pending")], [True, True, True])
check("...while the console-only engagement verbs stay refused",
      [allowed(["engagement", v]) for v in ("import", "history", "digest")], [False, False, False])
check("create-user with a role passes only together with its approval grant",
      (allowed(["admin", "create-user", "x", "--kind", "user", "--role", "admin", "--grant=G"]),
       allowed(["admin", "create-user", "x", "--kind", "user", "--role", "admin"])), (True, False))
check("vault unlock reaches root only with its grant and nothing else (user, 2026-12-22)",
      (allowed(["vault", "unlock", "--grant=G", "--json"]), allowed(["vault", "unlock", "--grant=G", "--size=8G"]),
       allowed(["vault", "unlock", "--grant=G", "--passphrase-stdin"]), allowed(["vault", "lock", "--grant=G"]),
       allowed(["vault", "passphrase", "--grant=G"])),
      (True, False, False, False, False))
check("decision 6: 'vault enable' reaches root only with its grant; no grant, no unlock; never disable",
      (allowed(["vault", "enable", "--size=8G", "--grant=G", "--json"]),
       allowed(["vault", "enable", "--size=8G"]),
       allowed(["vault", "unlock"]), allowed(["vault", "disable", "--grant=G"]),
       allowed(["vault", "enable", "--size=8G", "--grant=G", "--passphrase-stdin"])),
      (True, False, False, False, False))
check("API keys: only unlock and seal, each with exactly one grant, reach root; nothing returns a key",
      (allowed(["keys", "unlock", "--grant=G"]), allowed(["keys", "seal", "--grant=G", "--json"]),
       allowed(["keys", "unlock"]), allowed(["keys", "unlock", "--grant=G", "--grant=H"]),
       allowed(["keys", "lock", "--grant=G"]), allowed(["keys", "reset", "--grant=G"]),
       allowed(["keys", "passphrase", "--grant=G"]), allowed(["keys", "status"]),
       allowed(["keys", "unlock", "--grant=G", "--passphrase-stdin"])),
      (True, True, False, False, False, False, False, False, False))
check("logs no longer reaches root's journalctl from the web at all", allowed(["enum", "logs", "-n", "50", "--json"]), False)
check("Task History is never edited from the web (no history hide)", allowed(["enum", "history", "hide", "abc123def456", "--json"]), False)
check("...while reading it still is", allowed(["enum", "history", "-n", "50", "--json"]), True)

section("audit run 2: only an installed agent's name opens the agent verbs")
for argv in (["new", "start", "--dir=/etc/x"], ["new", "status"], ["gui", "status"], ["setup", "show"],
             ["verify", "status"], ["help", "show"], ["outputs", "status"],
             ["half-removed", "status"], ["nosuchagent", "status"]):
    check(f"refused: {argv}", allowed(argv), False)
check("an installed agent still passes", allowed(["research", "status", "--json"]), True)

section("secrets leave the command line (N05)")
argv, env = ab.hide_secrets(["admin", "enrol-consume", "TOKEN123", "--new", "pw1", "--totp-secret", "S", "--totp-code", "123456", "--json"])
flat = " ".join(argv)
check("no password, code, secret or token is left in the arguments",
      any(x in flat for x in ("TOKEN123", "pw1", " S ", "123456")), False)
check("they are in the environment instead", sorted(env.values()), sorted(["TOKEN123", "pw1", "S", "123456"]))
argv2, env2 = ab.hide_secrets(["admin", "reset-user-password", "bob", "--new=pw2", "--grant=G1", "--json"])
check("--opt=value secrets are moved too", (any("pw2" in a or "G1" in a for a in argv2), sorted(env2.values())),
      (False, ["G1", "pw2"]))
check("non-secret values are untouched", ab.hide_secrets(["enum", "say", "--new", "x"])[0][:2], ["enum", "say"])
os.environ.update(env)
check("iam.py puts every value back", iam.resolve_env_args(argv),
      ["admin", "enrol-consume", "TOKEN123", "--new", "pw1", "--totp-secret", "S", "--totp-code", "123456", "--json"])
check("iam.py reads only AGENTI_ARG_<n>, never another variable", iam.resolve_env_args(["--new=@env:HOME"]), ["--new=@env:HOME"])

section("the request line is read without touching the body")
r, w = os.pipe()
os.write(w, b'{"argv": ["enum", "attach", "-"]}\nBODY-BYTES')
os.close(w)
check("the argv comes from the first line", ab.read_request(r)[0], ["enum", "attach", "-"])
check("the body is still there for agenti", os.read(r, 100), b"BODY-BYTES")

def _deadline(line: bytes):
    r, w = os.pipe(); os.write(w, line); os.close(w)
    try:
        return ab.read_request(r)[2]
    except ab.Refused:
        return "refused"


check("root's deadline (N01): the web tier's figure, whole seconds",
      (_deadline(b'{"argv": ["agents"], "deadline": 35}\n'), _deadline(b'{"argv": ["agents"]}\n')),
      (35, ab.DEFAULT_DEADLINE_S))
check("...never zero, longer than the longest web request, a string or a flag",
      [_deadline(b'{"argv": ["agents"], "deadline": %s}\n' % v) for v in (b"0", b"1801", b'"30"', b"true", b"2.5")],
      ["refused"] * 5)
for bad in (b"not json\n", b'{"argv": "enum"}\n', b'{"argv": []}\n', b'["enum"]\n'):
    r, w = os.pipe(); os.write(w, bad); os.close(w)
    try:
        ab.read_request(r)[0]
        check(f"a malformed request is refused: {bad!r}", "accepted", "refused")
    except ab.Refused:
        check(f"a malformed request is refused: {bad!r}", True, True)

section("cli_bridge sends the command on stdin, never as sudo arguments")
import cli_bridge  # noqa: E402
fake = Path(tempfile.mkdtemp()) / "fake_bridge.py"
fake.write_text("import sys,json\nline=sys.stdin.buffer.readline()\nbody=sys.stdin.buffer.read()\n"
                "print(json.dumps({'argv_given': sys.argv[1:], 'request': json.loads(line), 'body': body.decode()}))\n")
seen_cmd = []
_real = subprocess.Popen


def fake_popen(cmd, **kw):
    seen_cmd.append(cmd)
    return _real([sys.executable, str(fake)], **kw)


cli_bridge.subprocess.Popen = fake_popen
try:
    out = cli_bridge.run_agenti("admin", "enrol-consume", "TOK", "--new", "pw")
    check("sudo is given the bridge and nothing else", seen_cmd[-1], ["sudo", "-n", cli_bridge.API_BRIDGE])
    check("the bridge itself got no arguments", out["argv_given"], [])
    check("the command arrived as one JSON line, with root's deadline just past this side's wait",
          out["request"], {"argv": ["admin", "enrol-consume", "TOK", "--new", "pw", "--json"],
                           "deadline": int(cli_bridge.DEFAULT_TIMEOUT_S) + 5})
    out = cli_bridge.run_agenti("enum", "attach", "-", stdin_file=io.BytesIO(b"file-bytes"))
    check("a body follows the line", out["body"], "file-bytes")
    # N01: killing sudo does not end what it started; a child still holding the
    # pipes kept the web tier waiting as long as it lived.
    fake.write_text("import subprocess,sys,time\nsys.stdin.buffer.readline()\n"
                    "subprocess.Popen([sys.executable,'-c','import time; time.sleep(20)'])\ntime.sleep(20)\n")
    cli_bridge.subprocess.Popen, cli_bridge.KILL_GRACE_S = fake_popen, 1.0
    _t0 = time.monotonic()
    try:
        cli_bridge.run_agenti("agents", timeout=0.5)
        check("a command past its time ends in 504", False, True)
    except cli_bridge.AgentiError as e:
        check("a command past its time ends in 504, and a leftover child holding the pipes "
              "does not keep the web tier waiting", (e.status_code, time.monotonic() - _t0 < 10), (504, True))
finally:
    cli_bridge.subprocess.Popen = _real

section("the bridge runs the CLI under root's own deadline (N01)")
_src = (HERE / "api_bridge.py").read_text()
check("timeout(1) ends the CLI's whole process group, then kills it",
      'os.execve(TIMEOUT_BIN, [TIMEOUT_BIN, "--kill-after=5", str(deadline), AGENTI_BIN, *argv], env)' in _src, True)

section("the API and the CLI hash an engagement change the same way (F13)")
import hashlib  # noqa: E402
import re  # noqa: E402
_cli = (HERE / "agenti").read_text()
_m = re.search(r"^_engagement_change_sha\(\) \{.*?^\}$", _cli, re.S | re.M)
check("the CLI's hashing helper is found", bool(_m), True)
_change = ["--engagement-id", "E-1", "--client", "Ünïcode Ltd", "--cidr-in", "192.0.2.0/24 (lab)", "--notes", ""]
_cli_sha = subprocess.run(["bash", "-c", _m.group(0) + '\n_engagement_change_sha "$@"', "_", *_change],
                          capture_output=True, text=True).stdout.strip()
check("same arguments, same SHA-256 (non-ASCII and empty values included)",
      _cli_sha, hashlib.sha256(json.dumps(_change).encode()).hexdigest())

section("the bridge refuses to run except through sudo")
proc = subprocess.run([sys.executable, str(HERE / "api_bridge.py")], input=b'{"argv":["agents"]}\n',
                      capture_output=True)
check("run as a normal user it refuses", (proc.returncode, b"REFUSING" in proc.stdout),
      (2 if os.geteuid() != 0 else proc.returncode, os.geteuid() != 0))

section("audit run 2: root's raw output never reaches the browser")
_secret = "root:$y$planted-shadow-line"
for _rc, _out in ((1, _secret), (1, '{"not_error": "' + _secret + '"}'), (1, "")):
    try:
        cli_bridge._fail_text(_rc, _out, _secret)
        check("a failure raises", False, True)
    except cli_bridge.AgentiError as e:
        check(f"failure output {_out[:12]!r}...: the message names a reference, not the bytes",
              (_secret in str(e), "ref " in str(e)), (False, True))
try:
    cli_bridge._fail_text(1, '{"error": "REFUSING: plain reason"}', "")
except cli_bridge.AgentiError as e:
    check("the CLI's own JSON error still reaches the user as written", str(e), "REFUSING: plain reason")
_real_run = cli_bridge._run
cli_bridge._run = lambda *a, **k: subprocess.CompletedProcess(a, 0, _secret + "\n", "")
try:
    cli_bridge._run_agenti_uncached("enum", "status")
    check("non-JSON success output raises", False, True)
except cli_bridge.AgentiError as e:
    check("non-JSON success output: a reference, not the bytes", (_secret in str(e), e.status_code), (False, 502))
finally:
    cli_bridge._run = _real_run

section("audit run 2: link tokens never reach the access log")
import logging as _lg
_main_src = (HERE / "api" / "main.py").read_text()
_common_src = (HERE / "api" / "routes_common.py").read_text()
_src = "\n".join(f.read_text() for f in _ROUTE_FILES + [HERE / "api" / "routes_common.py"])
_snip = _main_src[_main_src.index("_LINK_PATH = re.compile"):_main_src.index('logging.getLogger("uvicorn.access").addFilter')]
_ns = {"re": __import__("re"), "logging": _lg}
exec(_snip, _ns)
_f = _ns["_RedactLinkTokens"]()
for path, want in (("/enrol/AbC-123_xyz", "/enrol/<token>"), ("/password-reset/T0k3n?x=1", "/password-reset/<token>?x=1"),
                   ("/agents/enum/status", "/agents/enum/status"),
                   # audit run 3, F05: the pages' own URLs, from links sent before the "#" form
                   ("/enrol.html?token=AbC-123_xyz", "/enrol.html?token=<token>"),
                   ("/enrol.html?setup=1&token=AbC", "/enrol.html?setup=1&token=<token>"),
                   ("/reset-password.html?token=T0k3n&x=1", "/reset-password.html?token=<token>&x=1")):
    _rec = _lg.LogRecord("uvicorn.access", _lg.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                         ("10.0.0.1:5", "GET", path, "1.1", 200), None)
    _f.filter(_rec)
    check(f"access log line for {path}", _rec.getMessage(), f'10.0.0.1:5 - "GET {want} HTTP/1.1" 200')
check("the filter is installed on uvicorn's access logger", 'logging.getLogger("uvicorn.access").addFilter(_RedactLinkTokens())' in _main_src, True)
check("a crash report names the path with its token blanked",
      "redact_link_tokens(request.url.path)" in _main_src, True)
_gui = HERE / "gui" / "js"
_link_js = "\n".join((_gui / f).read_text() for f in ("settings-users.js", "setup.js"))
check("the GUI hands out links with the token after '#' (never sent to the server)",
      ("?token=" in _link_js, _link_js.count("Agenti.linkUrl(") >= 4), (False, True))
check("no route takes a link token in its path (audit run 4: a proxy's log keeps paths)",
      [ln for ln in _src.splitlines() if "@router." in ln and "{token}" in ln], [])
check("the link pages read it from there", all("Agenti.linkToken()" in (_gui / f).read_text()
                                               for f in ("enrol.js", "reset-password.js")), True)

section("a refused field is never repeated back (found 2026-11-06: a password on screen)")
_snip = _common_src[_common_src.index("def _no_leading_dash"):_common_src.index("ArgValue = Annotated")]
_ns = {}
exec(_snip, _ns)
try:
    _ns["_no_leading_dash"]("-Secret-Passw0rd")
    check("a leading '-' is refused", False, True)
except ValueError as e:
    check("a leading '-' is refused, without the value in the message", "Secret" in str(e), False)
check("422s keep only loc/msg/type (FastAPI's default echoes the input)",
      '@app.exception_handler(RequestValidationError)' in _main_src
      and '("loc", "msg", "type")' in _main_src, True)
try:   # the real thing
    import fastapi  # noqa: F401
    import main as _main  # noqa: E402
    _code, _text = with_fastapi.post_json(
        _main.app, "/enrol", {"token": "abcdefghijklmnopqrstuvwxyz012345", "new": "-Secret-Passw0rd"})
    check("a live 422 does not contain the password", (_code, "Secret" in _text), (422, False))
except ImportError:
    print("  [SKIP] the live 422: FastAPI is not installed here")

section("the link brake: per address, no shared bucket behind a proxy, bounded memory")
import collections as _co, threading as _th, time as _tm  # noqa: E401,E402
_lg_src = _common_src[_common_src.index("LINK_WINDOW_S, LINK_MAX_PER_ADDR"):_common_src.index("# ---- re-authenticating with a passkey")]


class _HTTPExc(Exception):
    def __init__(self, status_code, detail):
        self.status_code = status_code


_lg = {"deque": _co.deque, "threading": _th, "time": _tm, "HTTPException": _HTTPExc,
       "Request": object, "_client_addr": lambda r: r}
exec(_lg_src, _lg)


def _hit(addr):
    try:
        with _lg["_LinkGate"](addr):
            return 200
    except _HTTPExc as e:
        return e.status_code


check("one address is stopped after its allowance",
      [_hit("10.0.0.9") for _ in range(_lg["LINK_MAX_PER_ADDR"] + 1)][-1], 429)
check("...another address is not affected", _hit("10.0.0.10"), 200)
check("no client address (a proxy that sent none) never shares one bucket",
      {_hit("") for _ in range(_lg["LINK_MAX_PER_ADDR"] + 5)}, {200})
_lg["LINK_ADDRS_MAX"] = 3
for _a in ("a1", "a2", "a3", "a4"):
    _hit(_a)
check("the table stays bounded, forgetting the least recent address (not every window)",
      (len(_lg["_link_hits"]), "10.0.0.9" in _lg["_link_hits"], "a4" in _lg["_link_hits"]), (3, False, True))

section("every passphrase field refuses line breaks before an approval is spent")
_pp = {}
exec(_common_src[_common_src.index("def _no_control"):_common_src.index("# A key or vault passphrase")], _pp)
for _v, _ok in (("a long passphrase", True), ("two\nlines here!", False), ("tab\there pass", False)):
    try:
        _pp["_no_control"](_v)
        _got = True
    except ValueError:
        _got = False
    check(f"_no_control({_v!r}): {'kept' if _ok else 'refused'}", _got, _ok)
check("all four passphrase fields use a Passphrase type, which refuses line breaks (none a bare str)",
      (_src.count("passphrase: Passphrase") + _src.count("passphrase: Optional[Passphrase]")
       + _src.count("passphrase: ExistingPassphrase"),
       "passphrase: Annotated[str" in _src or "passphrase: Optional[Annotated[str" in _src), (4, False))

section("names: reserved words only in a command position, never for a user")
for _kind, _name, _ok in (("agent", "admin", False), ("team", "engagement", False),
                          ("user", "admin", True), ("user", "team", True), ("copy", "docs", True),
                          ("user", "-x", False)):
    try:
        cli_bridge.validate_name(_name, _kind)
        _got = True
    except ValueError:
        _got = False
    check(f"a {_kind} named {_name!r}: {'accepted' if _ok else 'refused'}", _got, _ok)

section("engagement capabilities: names only, checked before an approval is spent")
import re as _re  # noqa: E402
import engagement_context as _ecx  # noqa: E402
_cap = _re.search(r'CapabilityName = Annotated\[str, Field\(pattern=r"\^([^"]+)\$"\)\]', _src)
check("the API's capability pattern is the record's own rule", _cap and _cap.group(1), _ecx.CAPABILITY_RE.pattern)
check("the engagement form takes list[CapabilityName], with no exploitation_enabled alias",
      ("enabled_capabilities: list[CapabilityName]" in _src, "exploitation_enabled: bool" in _src), (True, False))

section("grant ids may start with '-' (base64url): their own type, always --grant=<id>")
import re as _re  # noqa: E402
_gid = _re.search(r'GrantId = Annotated\[str, Field\(pattern=r"([^"]+)"\)\]', _src)
check("a GrantId type exists", bool(_gid), True)
if _gid:
    check("...it accepts an id that starts with '-'", bool(_re.fullmatch(_gid.group(1), "-" + "A" * 31)), True)
    check("...and refuses anything else", bool(_re.fullmatch(_gid.group(1), "--grant x")), False)
check("no request model types a grant as ArgValue (a leading '-' would be a 422)",
      _re.search(r"^\s+grant: (Optional\[)?ArgValue", _src, _re.M), None)
check("the grant is never passed as two arguments", '"--grant", ' in _src, False)

section("first-run setup: the setup page answers any direct browser, never a proxy")
_auth_src = (HERE / "api" / "routes_auth.py").read_text()
_snip = _auth_src[_auth_src.index("_FORWARDING_HEADERS = ("):_auth_src.index("class SetupAdminRequest")]


class _Hdrs(dict):
    def get(self, k, d=None):
        return super().get(k.lower(), d)


class _Req:
    def __init__(self, peer, headers):
        self.client = type("C", (), {"host": peer})()
        self.headers = _Hdrs({k.lower(): v for k, v in headers.items()})


for header_cfg in ("", "CF-Connecting-IP"):
    _ns = {"CLIENT_IP_HEADER": header_cfg, "BEHIND_PROXY": False, "Request": object}
    exec(_snip, _ns)
    reachable = _ns["_setup_reachable"]
    for label, peer, hdrs, want in (
            ("the box's own browser", "127.0.0.1", {"host": "127.0.0.1:8420"}, True),
            ("...as localhost, with its own Origin", "127.0.0.1",
             {"host": "localhost:8420", "origin": "https://localhost:8420"}, True),
            ("...over IPv6", "::1", {"host": "[::1]:8420"}, True),
            ("an ssh -L tunnel (loopback, no proxy header)", "127.0.0.1", {"host": "127.0.0.1:18420"}, True),
            ("another computer on the network", "198.51.100.20", {"host": "198.51.100.5:8420"}, True),
            ("...posting the form from the page itself", "198.51.100.20",
             {"host": "198.51.100.5:8420", "origin": "https://198.51.100.5:8420"}, True),
            ("a page on another site posting the form", "198.51.100.20",
             {"host": "198.51.100.5:8420", "origin": "https://evil.example"}, False),
            ("an Origin but no Host", "198.51.100.20", {"origin": "https://198.51.100.5:8420"}, False),
            ("a tunnel or proxy on the box (says so in a header)", "127.0.0.1",
             {"host": "127.0.0.1:8420", "x-forwarded-for": "203.0.113.9"}, False),
            ("Cloudflare Tunnel", "127.0.0.1", {"host": "agenti.example.com", "cf-connecting-ip": "203.0.113.9"}, False),
            ("a proxy elsewhere on the network", "198.51.100.30",
             {"host": "198.51.100.5:8420", "x-real-ip": "203.0.113.9"}, False),
            ("a Forwarded header", "127.0.0.1", {"host": "127.0.0.1", "forwarded": "for=203.0.113.9"}, False)):
        check(f"[{header_cfg or 'direct'}] {label}", reachable(_Req(peer, hdrs)), want)

_ns = {"CLIENT_IP_HEADER": "cf-connecting-ip", "BEHIND_PROXY": True, "Request": object}
exec(_snip, _ns)
check("proxy mode refuses the setup page even with no forwarding header",
      _ns["_setup_reachable"](_Req("127.0.0.1", {"host": "127.0.0.1:8420"})), False)

print("\n=== audit run 3, design item 7.2: iam_cli's own allow-list of web-callable verbs ===")
import iam_cli as _ic  # noqa: E402
_iam_verbs = set(subprocess.run([sys.executable, str(HERE / "iam.py"), "--help"], capture_output=True, text=True)
                 .stdout.split("{", 1)[1].split("}", 1)[0].split(","))
check("every identity verb the bridge forwards as `admin <verb>` is web-callable",
      sorted((ab.ADMIN_VERBS & _iam_verbs) - _ic.WEB_CALLABLE), [])
check("...and no verb the web tier must never reach is",
      sorted(_ic.WEB_CALLABLE & {"bind", "set-policy", "issue-key", "revoke-key", "list-keys", "bootstrap",
                                 "set-limit", "authz-log", "setup-code", "permissions", "web-unbind"}), [])
check("...every listed verb exists", sorted(_ic.WEB_CALLABLE - _iam_verbs), [])
_env = {**os.environ, "SUDO_USER": "agenti-api", "AGENTI_STATE": tempfile.mkdtemp(), "AGENTI_ROOT": tempfile.mkdtemp()}
for _args, _label in ((["--json", "set-policy", "require-2fa", "off"], "set-policy"),
                      (["--json", "user", "set-password", "bob"], "user set-password"),
                      (["--json", "bind", "user", "bob", "--role", "admin"], "bind")):
    _r = subprocess.run([sys.executable, str(HERE / "iam.py"), *_args], capture_output=True, text=True, env=_env)
    check(f"called as agenti-api, iam_cli refuses {_label} at the store itself",
          (_r.returncode, "not-web-callable" in _r.stdout), (2, True))

print("\n=== audit run 3, design item 7.3: root takes WHO from authd's assertion, never from argv ===")
import iam as _iam  # noqa: E402
_iam.CALLER_KEY_PATH = Path(tempfile.mkdtemp()) / "caller.key"
_key = _iam.caller_key(create=True)
_tok = _iam.mint_caller_assertion(_key, "alice", "session")
check("a valid assertion names its principal", ab.verified_caller(_tok), ("alice", False))
for _bad, _why in ((_iam.mint_caller_assertion(b"x" * 32, "admin", "session"), "not minted by authd"),
                   (_iam.mint_caller_assertion(_key, "alice", "session", now=0), "expired"),
                   ("", "missing"), ("garbage.garbage", "malformed")):
    try:
        ab.verified_caller(_bad); _r = "accepted"
    except ab.Refused:
        _r = "refused"
    check(f"an assertion that is {_why} is refused", _r, "refused")


def _ids(argv, caller="alice", ladder=("bob",), role="admin"):
    try:
        ab.check_caller(argv, caller, lambda t: t in ladder, lambda p: p in _iam.BUILTIN_ROLES[role])
        return "ok"
    except ab.Refused:
        return "refused"


check("the caller as actor and owner: fine",
      _ids(["enum", "say", "-", "--author", "alice", "--owner", "alice"]), "ok")
check("an actor other than the caller is refused (F58: a forged --by/--author)",
      [_ids(["enum", "tool-settings", "set", "--enable", "curl", "--by", "root"]),
       _ids(["team", "t", "say", "-", "--author=bob"])], ["refused", "refused"])
check("another user's run: only down the dashboard ladder",
      [_ids(["enum", "stop", "--owner", "bob"]), _ids(["enum", "stop", "--owner=carol"])], ["ok", "refused"])
check("an admin read of another user's bindings needs iam:read",
      [_ids(["admin", "bindings", "--user", "carol"]),
       _ids(["admin", "bindings", "--user", "carol"], role="operator")], ["ok", "refused"])
check("self-service verbs act only for the caller",
      [_ids(["admin", "self", "password-start", "alice"]), _ids(["admin", "self", "password-start", "carol"]),
       _ids(["admin", "passkey-list", "carol"])], ["ok", "refused", "refused"])
check("only setup and the one-time links may come with nobody signed in",
      [ab.callerless(["admin", "enrol-consume", "tok"]), ab.callerless(["admin", "setup-first-admin", "x"]),
       ab.callerless(["enum", "status", "--owner", "alice"]), ab.callerless(["admin", "list-users"])],
      [True, True, False, False])

print("\n=== audit run 4: a GUI on every IPv4 address answers IPv6 only from this machine ===")
import socket as _sk  # noqa: E402
import serve as _serve  # noqa: E402


def _listener(fam, addr):
    s = _sk.socket(fam)
    if fam == _sk.AF_INET6:
        s.setsockopt(_sk.IPPROTO_IPV6, _sk.IPV6_V6ONLY, 1)
    s.bind((addr, 0))
    s.listen()
    return s


try:
    _pair = _serve.guarded([_listener(_sk.AF_INET, "0.0.0.0"), _listener(_sk.AF_INET6, "::")])
    _c = _sk.create_connection(("::1", _pair[1].getsockname()[1]), timeout=3)
    check("::1 is answered", _pair[1].accept()[1][0], "::1")
    _real = _sk.socket.accept
    _far = _sk.socketpair()
    _sk.socket.accept = lambda self: (_far[0], ("2001:db8::7", 5, 0, 0))
    try:
        _pair[1].accept(); _r = "answered"
    except BlockingIOError:
        _r = "closed"
    finally:
        _sk.socket.accept = _real
    check("any other address is closed at once, so the browser falls back to IPv4", (_r, _far[1].recv(1)), ("closed", b""))
    check("a loopback pair and a chosen :: are left as they are",
          [type(s) is _sk.socket for s in _serve.guarded([_listener(_sk.AF_INET, "127.0.0.1"), _listener(_sk.AF_INET6, "::")])], [True, True])
except OSError as e:
    print(f"  [skip] no IPv6 here ({e})")

print("\n=== audit run 4: half a character costs nobody their dashboard; live feeds stay open ===")
import fsutil as _fs  # noqa: E402
check("half an emoji becomes the replacement character, a whole one stays, NaN becomes null",
      _fs.loads(r'{"a": ["x\ud83d", "\ud83d\ude00"], "\uDC00": NaN, "p": "C:\\udir"}'),
      {"a": ["x\ufffd", "\U0001f600"], "\ufffd": None, "p": "C:\\udir"})
check("...so every row can be written out again", _fs.parse_jsonl(r'{"t": "\ud83d"}')[0]["t"].encode(), "\ufffd".encode())
try:
    import asyncio as _aio
    import routes_common as _rcm

    async def _yes(request):
        return type("C", (), {"principal": "alice"})()
    _old, _rcm._STREAM_AUTH = _rcm._STREAM_AUTH, _yes
    _al, _bo = (type("C", (), {"principal": p})() for p in ("alice", "bob"))
    check("an open feed's own re-check passes for the person who opened it, and only for them",
          [_aio.run(_rcm._stream_still_allowed(None, c, None)) for c in (_al, _bo)],
          ["", "you are signed in as someone else now"])
    _rcm._STREAM_AUTH = _old
except ImportError:
    print("  [SKIP] an open feed's own re-check: FastAPI is not installed here")

print("\n=== audit run 4: root checks what the caller may do, not only who they are ===")
_golden = json.loads((HERE.parent / "tests" / "api" / "routes.golden.json").read_text())["routes"]
_drift = []
for _route, _g in _golden.items():
    _asked = [c[2]["permission"] for c in _g["calls"] if c[0] == "authd" and c[1] == "authorize"]
    for _c in _g["calls"]:
        if _c[0] != "agenti":
            continue
        _perm, _whose = ab.row_for(_c[1])
        if ([_perm] if _perm else []) != _asked and _c[1][:2] != ["engagement", "show"]:    # some decisions look first
            _drift.append((_route, _asked, _perm))
        if _whose in ("own", "ladder") and not ab._flag_values(_c[1], ab.SUBJECT_FLAGS):
            _drift.append((_route, "names nobody"))
check("the bridge asks for the permission the route asks for, for every recorded route", _drift, [])
_operator = [["enum", "tool-settings", "set", "--enable", "curl"], ["enum", "agent-scope", "set", "--in", "10.0.0.1"],
             ["admin", "set-webauthn", "off"], ["admin", "mint-enrolment-link", "carol"], ["admin", "list-users"],
             ["admin", "bindings"], ["engagement", "set", "--args-stdin"], ["vault", "unlock"], ["admin", "policy"]]
check("an operator's session gets no admin command, whatever the web tier says",
      [_ids(c, role="operator") for c in _operator], ["refused"] * len(_operator))
check("...an admin's does", [_ids(c) for c in _operator], ["ok"] * len(_operator))
check("an admin may stop an operator's run, but not start, steer or feed one as them",
      [_ids([*c, "--owner", "bob"]) for c in (["enum", "stop"], ["enum", "files"], ["enum", "start"], ["enum", "say", "-"],
                                              ["enum", "files", "remove", "x"], ["team", "t", "start"])],
      ["ok", "ok", "refused", "refused", "refused", "refused"])
check("a command about runs must say whose: action-pending with no user is refused",
      [_ids(["exploit", "action-pending"]), _ids(["exploit", "action-pending", "--user", "alice"]),
       _ids(["exploit", "action-pending", "--user", "bob"]), _ids(["dashboard"])], ["refused", "ok", "refused", "refused"])
check("root's shortest deadline: a change always gets the whole default",
      [ab.shortest_deadline(c) for c in (["engagement", "set"], ["enum", "agent-scope", "set"], ["enum", "status"])],
      [300, 300, 30])
_argv, _tenv = ab.hide_text(["team", "t", "start", "--role", "enum=look at the VPN", "--reason=no: client asked", "--json"])
check("free text goes to root in the environment, not on its command line",
      (_argv, _tenv), (["team", "t", "start", "--role", "@txt:AGENTI_TXT_1", "--reason=@txt:AGENTI_TXT_2", "--json"],
                       {"AGENTI_TXT_1": "enum=look at the VPN", "AGENTI_TXT_2": "no: client asked"}))
try:
    ab.hide_text(["enum", "say", "@txt:AGENTI_TXT_1"]); _r = "accepted"
except ab.Refused:
    _r = "refused"
check("...and nobody can send the placeholder itself", _r, "refused")

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""test_api_routes.py — every web route called once, and what it asked for, pinned.

    python3 shared/test_api_routes.py            compare with tests/api/routes.golden.json
    python3 shared/test_api_routes.py --update   write it (after an INTENDED change)

The web tier is a thin layer over the CLI (CLAUDE.md, standing rule 1): a route
checks the caller, then shells to `agenti … --json` through cli_bridge. So what a
route DOES is: which argv (and stdin) it hands the bridge, which questions it asks
agenti-authd, and what it answers. This test calls every route in shared/api/routes_*.py
through the real FastAPI app (an in-process ASGI call, no server, no httpx) with:
  - authd stubbed: a signed-in admin, every permission allowed, grants approved;
  - the bridge stubbed: argv/stdin recorded, a small canned answer returned;
and compares, route by route, the status, the answer, the argv list and the authd
operations with the golden file, plus the route table itself (paths, methods,
order). A refactor of the web routes (routers, helpers) must leave it identical; a
behaviour change shows up here as a diff to read and then --update.

It needs FastAPI and pydantic, which only the API runtime has: when this Python
lacks them it re-runs itself under $AGENTI_API_PYTHON (CI sets it to a venv built
from packaging/runtime/api.lock) or ~/.local/agenti-tools/api-venv. With neither,
it is SKIPPED loudly on a laptop and FAILS on CI.
"""
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GOLDEN = HERE.parent / "tests" / "api" / "routes.golden.json"

try:
    import fastapi  # noqa: F401
except ImportError:
    for py in (os.environ.get("AGENTI_API_PYTHON", ""), str(Path.home() / ".local/agenti-tools/api-venv/bin/python")):
        if py and Path(py).is_file() and os.environ.get("_AGENTI_ROUTES_REEXEC") != "1":
            os.environ["_AGENTI_ROUTES_REEXEC"] = "1"
            os.execv(py, [py, __file__, *sys.argv[1:]])
    if os.environ.get("CI") == "true":
        print("FAIL: FastAPI is not installed; set AGENTI_API_PYTHON to a venv built from packaging/runtime/api.lock")
        sys.exit(1)
    print("SKIP: FastAPI is not installed (python3 -m venv ~/.local/agenti-tools/api-venv && "
          "~/.local/agenti-tools/api-venv/bin/pip install --require-hashes --no-deps -r packaging/runtime/api.lock)")
    sys.exit(0)

import warnings  # noqa: E402

warnings.filterwarnings("ignore", message='Field name "copy"')
# Every default path points at a folder that does not exist (ci.sh does the same),
# so nothing here can read or touch a real install.
for k in ("AGENTI_LIBDIR", "AGENTI_STATE", "AGENTI_ETC", "AGENTI_RUNTIME"):
    os.environ.setdefault(k, "/nonexistent/agenti-routes")
os.environ.setdefault("AGENTI_ROOT", "/nonexistent/agenti-routes/data")
sys.path.insert(0, str(HERE / "api"))
sys.path.insert(0, str(HERE))

import cli_bridge  # noqa: E402
import help_docs  # noqa: E402
import main  # noqa: E402
import rbac  # noqa: E402
from fastapi.routing import APIRoute  # noqa: E402


def api_routes(routes=None):
    """Every API route, in registration order (the app holds one router per area)."""
    for r in main.app.routes if routes is None else routes:
        if isinstance(r, APIRoute):
            yield r
        elif getattr(r, "original_router", None) is not None:       # an included router (FastAPI keeps it whole)
            yield from api_routes(r.original_router.routes)
        elif getattr(r, "routes", None):
            yield from api_routes(r.routes)


def patch_everywhere(name: str, value):
    """Replace a name in every web module that imported it (each area imports its own)."""
    for mod in [main, *(m for n, m in sys.modules.items() if n.startswith("routes_"))]:
        if hasattr(mod, name):
            setattr(mod, name, value)

# The help routes read pages in-process (no bridge call): two small fixture pages
# keep their answers short and independent of docs/help.
help_docs.INSTALLED_DIR = HERE.parent / "tests" / "api" / "help"

CSRF = "csrf-route-test"
ME = "alice"
calls: list = []          # what the route under test asked for, in order


# ---- authd: a signed-in admin; every question answered yes --------------------
def fake_authd(op: str, **fields) -> dict:
    shown = {k: ("<secret>" if k in ("password", "totp", "key", "new", "current", "reauth", "credential",
                                      "recovery_code", "passphrase", "token", "session_id") else v)
             for k, v in sorted(fields.items())}
    calls.append(["authd", op, shown])
    if op == "authenticate":
        return {"principal": ME, "csrf": CSRF, "totp_enrolled": True, "assertion": f"assert:{ME}"}
    if op == "authenticate_key":
        return {"principal": ME, "assertion": f"assert:{ME}"}
    if op == "authorize":
        return {"allowed": True, "reason": "test"}
    if op == "permissions":
        return {"principal": ME, "role": "admin", "permissions": ["*"]}
    # Approvals, sessions, passkeys, setup, access: a plausible "yes" with a grant.
    return {"ok": True, "allowed": True, "grant": "g" * 43, "principal": ME, "user": ME, "csrf": CSRF,
            "session_id": "s" * 43, "approved_by": ME, "expires": 4102444800,
            "credential_id": "Y3JlZGVudGlhbC0x", "alg": -7, "x": "eA", "y": "eQ", "sign_count": 0,
            "pending": False, "totp_required": False, "must_change_password": False, "name": "Test key"}


rbac.authd_call = fake_authd
patch_everywhere("authd_call", fake_authd)


# ---- the bridge: argv recorded, a small canned answer ---------------------------
# Verbs whose answer is a JSON list (the rest answer an object).
LIST_VERBS = ("admin bindings", "admin user-history", "admin list-users", "action-pending",
              "admin passkey-list", " inbox", " history", " findings",
              "admin keys", "admin list-keys")
PENDING_ROW = {"request_id": "0123456789abcdef", "options_hash": "a" * 64, "module": "exploit/x",
               "options": {}, "reason": "test", "slot": "alice.run-0123abcd"}


def canned(argv: list) -> str:
    """Enough shape for a route to finish: most routes pass the CLI's JSON
    through; a few index into it."""
    verb = " ".join(a for a in argv[:4] if not a.startswith("-"))
    if "action-pending" in verb:
        return json.dumps([PENDING_ROW])
    if "context-read" not in verb and any(v.strip() in verb.split() or verb.startswith(v) for v in LIST_VERBS):
        return "[]"
    if "snapshot" in argv:              # a live feed's one-call poll: the same parts as the separate verbs
        part = json.loads(canned([a for a in argv if a != "snapshot"] + ["show"]))
        if argv[0] == "team":
            return json.dumps({"show": part, "status": part, "consensus": part, "inbox": []})
        return json.dumps({"status": part, "findings": []})
    if verb == "engagement show":       # a change waiting, made by another admin
        return json.dumps({"pending": {"digest": "a" * 64, "author": "bob"}, "second_approver": "on"})
    return json.dumps({"spec": {"name": "webcheck"}, "entry": {"name": "nmap"}, "sha256": "a" * 64,
                       "digest": "a" * 64, "history": [], "text": "", "ok": True, "agents": [], "teams": [], "slots": [], "rows": [], "results": [],
                       "outputs": [], "models": [], "report_markdown": "# r", "state": "inactive",
                       "live": {}, "csrf": CSRF, "user": ME, "principal": ME})


def fake_bridge(args: tuple, *, timeout: float, text: bool, stdin_text=None, stdin_file=None):
    stdin = stdin_text if stdin_text is not None else (stdin_file.read().decode("utf-8", "replace")
                                                       if stdin_file is not None else None)
    calls.append(["agenti", list(args), stdin])
    out = canned(list(args))
    return subprocess.CompletedProcess(["agenti"], 0, out if text else out.encode(), "" if text else b"")


cli_bridge._bridge = fake_bridge
cli_bridge._read_cache.clear()


# ---- sample requests --------------------------------------------------------------
PATH_VALUES = {
    "agent": "enum", "subagent": "sub-1", "team": "alpha", "name": "bob", "principal": "bob", "fname": "notes.txt",
    "page": "installing", "built_name": "webcheck", "scope_agent": "enum", "program": "nmap",
    "ctx_kind": "system-prompt", "request_id": "0123456789abcdef", "proposal_id": "0123456789abcdef" * 4,
    "approval_id": "0123456789abcdef" * 4, "credential_id": "Y3JlZGVudGlhbC0x", "token": "t" * 32,
}
GRANT = "g" * 43
# Bodies the schema walk below cannot guess (strict validators), by model name.
BODY_OVERRIDES = {
    "StartRequest": {"target": "10.0.0.5", "model": "anthropic:claude-haiku-4-5", "copy": "run-0123abcd"},
    "TeamStartRequest": {"model": "anthropic:claude-haiku-4-5"},
    "SetModelRequest": {"model": "anthropic:claude-haiku-4-5"},
    "CreateTeamRequest": {"name": "alpha", "agents": ["enum", "research"]},
    "CreatePrincipalRequest": {"name": "bob", "role": "operator", "grant": GRANT},
    "ApiKeyRequest": {"provider": "anthropic", "key": "sk-ant-" + "a" * 40, "grant": GRANT},
    "LoginRequest": {"user": ME, "password": "correct horse battery"},
    "PromoteOutputBody": {"file": "report-1.md", "copy": "run-0123abcd"},
    "MemoryRequest": {"text": "Prefer quiet scans."},
    "ContextEditRequest": {"change": "set", "text": "Be brief.", "agent": "enum",
                           "password": "correct horse battery", "totp": "123456"},
    "ResetPasswordRequest": {"mode": "link", "password": "correct horse battery", "totp": "123456"},
    "SendBody": {"to": "research", "items": ["report:report-1.md"], "copy": "run-0123abcd"},
    "DeleteOutputsBody": {"names": ["report-1.md"]},
    "EngagementApproveRequest": {"digest": "a" * 64, "password": "correct horse battery", "totp": "123456"},
}
STR_SAMPLES = {"digest": "a" * 64, "grant": GRANT, "reauth": GRANT, "sha256": "a" * 64, "model": "anthropic:claude-haiku-4-5",
               "copy": "run-0123abcd", "role": "operator", "user": "bob", "name": "bob", "new_name": "carol",
               "password": "correct horse battery", "new": "Correct-Horse-Battery-9", "current": "correct horse battery",
               "totp": "123456", "code": "123456", "decision": "approve", "options_hash": "a" * 64, "provider": "anthropic",
               "passphrase": "a long test passphrase", "body": "hello", "text": "hello", "reason": "test",
               "target": "10.0.0.5", "run_id": "run-0123abcd", "kind": "recon", "title": "Web check",
               "description": "A test agent.", "prompt": "Check the web servers.", "secret": "S" * 32}


def sample(schema: dict, defs: dict, key: str = ""):
    if "$ref" in schema:
        return sample(defs[schema["$ref"].split("/")[-1]], defs)
    for alt in ("anyOf", "oneOf"):
        if alt in schema:
            opts = [s for s in schema[alt] if s.get("type") != "null"]
            return sample(opts[0], defs, key) if opts else None
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    t = schema.get("type")
    if t == "object" or "properties" in schema:
        req = set(schema.get("required", []))
        return {k: sample(v, defs, k) for k, v in schema.get("properties", {}).items() if k in req}
    if t == "array":
        return [sample(schema.get("items", {}), defs, key)]
    if t == "integer":
        return max(1, schema.get("minimum", 1))
    if t == "number":
        return 1.0
    if t == "boolean":
        return True
    s = STR_SAMPLES.get(key, "x")
    lo = schema.get("minLength", 0)
    return s if len(s) >= lo else s + "x" * (lo - len(s))


UPLOADS = {"/agents/{agent}/files", "/teams/{team}/files"}     # the body is the file itself


def body_for(route: APIRoute):
    if route.path in UPLOADS:
        return b"a small attached file\n"
    if route.body_field is None:
        return None
    model = route.body_field.field_info.annotation
    name = getattr(model, "__name__", "")
    if name in BODY_OVERRIDES:
        return BODY_OVERRIDES[name]
    schema = model.model_json_schema()
    return sample(schema, schema.get("$defs", {}))


# ---- an in-process ASGI call --------------------------------------------------------
async def asgi(method: str, path: str, body, leave_when=None):
    """One request through the app. `leave_when`: a stream's client leaves only
    once this returns true (by default after its first round)."""
    raw = body if isinstance(body, bytes) else b"" if body is None else json.dumps(body).encode()
    headers = [(b"host", b"127.0.0.1:8420"), (b"cookie", b"agenti_session=" + b"s" * 43),
               (b"x-agenti-csrf", CSRF.encode()), (b"content-type", b"application/json"),
               (b"content-length", str(len(raw)).encode())]
    path_only, _, query = path.partition("?")
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
             "scheme": "http", "path": path_only, "raw_path": path_only.encode(), "query_string": query.encode(),
             "root_path": "", "headers": headers, "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8420)}
    sent = {"status": None, "body": b""}
    messages = [{"type": "http.request", "body": raw, "more_body": False}]

    async def receive():
        if messages:
            return messages.pop(0)
        # A stream asking again: tell it the client left, once its first round has come (its
        # ping ends one). Not after a fixed time: a busy machine was slower than that.
        done = leave_when or (lambda: b": ping" in sent["body"])
        for _ in range(400):
            if done():
                break
            await asyncio.sleep(0.01)
        return {"type": "http.disconnect"}

    async def send(msg):
        if msg["type"] == "http.response.start":
            sent["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            sent["body"] += msg.get("body", b"")
            if len(sent["body"]) > 4000:          # a stream: its first events are enough
                raise asyncio.CancelledError

    try:
        await asyncio.wait_for(main.app(scope, receive, send), timeout=5)
    except (asyncio.CancelledError, asyncio.TimeoutError):
        pass
    except Exception as e:     # the 500 was sent; Starlette re-raises the cause
        sent["body"] = json.dumps({"exception": f"{type(e).__name__}: {e}"}).encode()
    return sent["status"], sent["body"]


def answer_of(raw: bytes):
    if raw.startswith(b"PK"):          # a Word file: its metadata carries a timestamp, the body does not
        import hashlib
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            return {"docx_body_sha256": hashlib.sha256(z.read("word/document.xml")).hexdigest()}
    try:
        return json.loads(raw)
    except ValueError:
        text = raw.decode("utf-8", "replace")
        return text[:300]


# Query strings a route needs to get past its own checks.
QUERIES = {"/admin/context/{ctx_kind}": "agent=enum", "/docs/search": "q=passkey",
           "/agents/{agent}/files": "name=notes.txt", "/teams/{team}/files": "name=notes.txt"}


def fill(path: str) -> str:
    q = QUERIES.get(path, "")
    for k, v in PATH_VALUES.items():
        path = path.replace("{" + k + "}", v)
    return f"{path}?{q}" if q else path


def record() -> dict:
    routes = list(api_routes())
    out = {"route_table": [[r.path, sorted(r.methods), r.name] for r in routes], "routes": {}}
    for r in routes:
        for method in sorted(r.methods):
            calls.clear()
            cli_bridge._read_cache.clear()
            path = fill(r.path)
            status, raw = asyncio.run(asgi(method, path, body_for(r)))
            got = list(calls)
            if r.path.endswith("/stream"):  # a stream's reads run concurrently: their order is not fixed
                got.sort(key=lambda c: json.dumps(c, sort_keys=True, default=str))
            out["routes"][f"{method} {r.path}"] = {"status": status, "answer": answer_of(raw), "calls": got}
    return out


def help_checks() -> int:
    """The help routes answer in-process: no CLI call, and a bad page or search is a clean 400."""
    bad = 0
    for path, status, needle in (("/docs/installing", 200, "First run"),
                                 ("/docs/nope", 400, "no help page called"),
                                 ("/docs/signing", 400, "did you mean:  agenti docs signing-in"),
                                 ("/docs/search?q=passkey", 200, "signing-in"),
                                 ("/docs/search?q=" + "x" * 201, 422, ""),
                                 ("/docs", 200, "signing-in")):
        calls.clear()
        got, raw = asyncio.run(asgi("GET", path, None))
        text = raw.decode("utf-8", "replace")
        if got != status or needle not in text or any(c[0] == "agenti" for c in calls):
            bad += 1
            print(f"FAIL: GET {path}: status {got} (want {status}), calls {calls}, body {text[:200]}")
    return bad


def stream_checks() -> int:
    """The run feed asks only for findings newer than the last one it sent, and asks
    for the whole ledger again when a new run replaced it."""
    asked: list = []
    run = lambda rid, *ts: {"status": {"state": "active", "live": {"run_id": rid}}, "findings": [{"ts": t} for t in ts]}
    script = [run("A", 10.0, 20.0),          # call 1, first tick: everything
              run("A", 30.0),                # call 2: only what is newer than 20.0
              run("B"),                      # call 3: a new run: this since-answer is thrown away...
              run("B", 5.0, 6.0),            # call 4: ...and its whole ledger is read (older times, all new)
              run("B")]                      # call 5: since=6.0, nothing newer

    def fake_run(*args, **kw):
        asked.append([a for a in args if a.startswith("--since")])
        if len(asked) > len(script):
            raise cli_bridge.AgentiError("script over", 400)
        return script[len(asked) - 1]

    import routes_runs
    old = (routes_runs.run_agenti, routes_runs.STREAM_POLL_S)
    routes_runs.run_agenti, routes_runs.STREAM_POLL_S = fake_run, 0.01
    try:
        # The client leaves once every scripted answer was asked for, however
        # slow the machine (a fixed wait raced the polls on a loaded box).
        _status, raw = asyncio.run(asgi("GET", "/agents/enum/stream?copy=run-0123abcd", None,
                                        leave_when=lambda: len(asked) >= len(script)))
    finally:
        routes_runs.run_agenti, routes_runs.STREAM_POLL_S = old
    text = raw.decode("utf-8", "replace")
    sent = [json.loads(line[6:])["ts"] for line in text.splitlines() if line.startswith("data: {\"ts\"")]
    want_asked = [[], ["--since=20.0"], ["--since=30.0"], [], ["--since=6.0"]]
    bad = 0
    if sent != [10.0, 20.0, 30.0, 5.0, 6.0] or asked[:5] != want_asked or "event: reset" not in text:
        bad = 1
        print(f"FAIL: the run feed's --since use: sent {sent}, asked {asked[:6]}")
    return bad


def code_checks() -> int:
    """A refusal's stable code (the CLI's "code", authd's "code") reaches the browser as
    X-Agenti-Code, so a page reacts to the code and never to the words."""
    bad = 0
    real_bridge, real_authd = cli_bridge._bridge, rbac.authd_call

    def refusing(out):
        return lambda args, **kw: subprocess.CompletedProcess(["agenti"], 1, json.dumps(out), "")

    async def headers_of(method, path, body):
        sent = {}

        async def send(msg):
            if msg["type"] == "http.response.start":
                sent["status"], sent["headers"] = msg["status"], {k.decode(): v.decode() for k, v in msg["headers"]}
        raw = json.dumps(body).encode() if body is not None else b""
        hdrs = [(b"host", b"127.0.0.1:8420"), (b"cookie", b"agenti_session=" + b"s" * 43),
                (b"x-agenti-csrf", CSRF.encode()), (b"content-type", b"application/json"),
                (b"content-length", str(len(raw)).encode())]
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "http",
                 "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "", "headers": hdrs,
                 "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8420)}
        msgs = [{"type": "http.request", "body": raw, "more_body": False}]

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}
        await main.app(scope, receive, send)
        return sent
    try:
        cli_bridge._bridge = refusing({"error": "team 'alpha' already exists — it's yours.", "code": "exists"})
        got = asyncio.run(headers_of("POST", "/teams", {"name": "alpha", "agents": ["enum"]}))
        if (got.get("status"), got["headers"].get("x-agenti-code")) != (400, "exists"):
            bad += 1
            print(f"FAIL: a CLI refusal's code did not reach X-Agenti-Code: {got}")
        cli_bridge._bridge = refusing({"error": "nothing special"})
        got = asyncio.run(headers_of("POST", "/teams", {"name": "alpha", "agents": ["enum"]}))
        if "x-agenti-code" in got["headers"]:
            bad += 1
            print(f"FAIL: a refusal with no code carried an X-Agenti-Code header: {got}")

        def spent(op, **fields):
            if op == "authenticate":
                return fake_authd(op, **fields)
            raise rbac.AuthdError(401, "that code has already been used", code="totp-reused")
        patch_everywhere("authd_call", spent)
        rbac.authd_call = spent
        got = asyncio.run(headers_of("POST", "/auth/login", {"user": ME, "password": "correct horse battery"}))
        if got.get("headers", {}).get("x-agenti-code") != "totp-reused":
            bad += 1
            print(f"FAIL: authd's code did not reach X-Agenti-Code: {got}")
        # Allowing a program: no grant is minted for a request that is not pending
        # in a run going now (it used to be minted, then refused by the root verb).
        patch_everywhere("authd_call", fake_authd)
        rbac.authd_call = fake_authd
        url, slot = "/agents/enum/tool-approvals/" + "0123456789abcdef" * 4, "alice.run-0123abcd"
        for rows, want_status, why in (
                ([], 404, "a request whose run has ended"),
                ([{"id": "0123456789abcdef" * 4, "slot": slot, "program": "curl", "offered": False}], 409,
                 "a program no longer offered"),
                ([{"id": "0123456789abcdef" * 4, "slot": slot, "program": "curl", "offered": True}], 200,
                 "a request still waiting")):
            cli_bridge._bridge = (lambda rows: lambda args, **kw: subprocess.CompletedProcess(
                ["agenti"], 0, json.dumps({"ok": True, "requests": rows} if "pending" in args else {"ok": True}), ""))(rows)
            del calls[:]
            got = asyncio.run(headers_of("POST", url, {"slot": slot, "decision": "approve",
                                                       "password": "correct horse battery", "totp": "123456"}))
            minted = any(c[0] == "authd" and c[1] not in ("authenticate", "authorize", "permissions") for c in calls)
            if (got.get("status"), minted) != (want_status, want_status == 200):
                bad += 1
                print(f"FAIL: allowing a program, {why}: status {got.get('status')}, grant minted {minted}")
    finally:
        cli_bridge._bridge = real_bridge
        rbac.authd_call = real_authd
        patch_everywhere("authd_call", fake_authd)
    return bad


def main_() -> int:
    got = json.loads(json.dumps(record(), sort_keys=True, default=str))
    if "--update" in sys.argv:
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n")
        print(f"wrote {GOLDEN} ({len(got['routes'])} route calls)")
        return 0
    if not GOLDEN.exists():
        print(f"FAIL: no {GOLDEN}; run with --update once")
        return 1
    want = json.loads(GOLDEN.read_text())
    bad = 0
    if got["route_table"] != want["route_table"]:
        bad += 1
        print("FAIL: the route table changed (paths, methods, order or endpoint names)")
        g, w = {tuple(x[:2]) if False else json.dumps(x) for x in got["route_table"]}, {json.dumps(x) for x in want["route_table"]}
        for x in sorted(w - g):
            print(f"   - {x}")
        for x in sorted(g - w):
            print(f"   + {x}")
    for key in sorted(set(want["routes"]) | set(got["routes"])):
        a, b = want["routes"].get(key), got["routes"].get(key)
        if a != b:
            bad += 1
            print(f"FAIL: {key}")
            for part in ("status", "calls", "answer"):
                if (a or {}).get(part) != (b or {}).get(part):
                    print(f"   {part}: was {json.dumps((a or {}).get(part))[:400]}")
                    print(f"   {' ' * len(part)}  now {json.dumps((b or {}).get(part))[:400]}")
    bad += help_checks() + stream_checks() + code_checks()
    n = len(got["routes"])
    print(f"{n} route calls checked, {bad} differ" if bad else f"ok   all {n} route calls and the route table match {GOLDEN.name}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main_())

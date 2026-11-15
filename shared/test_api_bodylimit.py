#!/usr/bin/env python3
"""test_api_bodylimit.py — an oversized request body is refused before it is read.

Audit run 3, N02 (confirmed live): FastAPI read and parsed a whole JSON body
before the sign-in check, with no size limit, so an unauthenticated 1 GiB POST to
/auth/login grew the API to 7 GB. api/bodylimit.py now refuses any non-upload
body over 1 MiB with a 413 before the app sees it. This test drives the real app
(an in-process ASGI call) and the middleware alone, and checks:
  - a declared oversized body: 413, nothing read, agenti-authd never asked;
  - a chunked oversized body: 413 once the count passes the limit, memory bounded;
  - a normal sign-in still reaches agenti-authd, with the body intact;
  - a stream still sees its client leave after the body was replayed;
  - the two file uploads pass through (their own 100 MB streaming cap applies);
  - sign-in fields over their caps are a 422, not a 500 from authd;
  - the API's unit has a memory and task ceiling.

Needs FastAPI (the API runtime), like test_api_routes.py: re-runs itself under
$AGENTI_API_PYTHON or ~/.local/agenti-tools/api-venv; SKIPS loudly without it,
FAILS on CI.
"""
import asyncio
import json
import os
import sys
import tracemalloc
from pathlib import Path

HERE = Path(__file__).resolve().parent

try:
    import fastapi  # noqa: F401
except ImportError:
    for py in (os.environ.get("AGENTI_API_PYTHON", ""), str(Path.home() / ".local/agenti-tools/api-venv/bin/python")):
        if py and Path(py).is_file() and os.environ.get("_AGENTI_BODYLIMIT_REEXEC") != "1":
            os.environ["_AGENTI_BODYLIMIT_REEXEC"] = "1"
            os.execv(py, [py, __file__, *sys.argv[1:]])
    if os.environ.get("CI") == "true":
        print("FAIL: FastAPI is not installed; set AGENTI_API_PYTHON to a venv built from packaging/runtime/api.lock")
        sys.exit(1)
    print("SKIP: FastAPI is not installed (see test_api_routes.py for the venv command)")
    sys.exit(0)

for k in ("AGENTI_LIBDIR", "AGENTI_STATE", "AGENTI_ETC", "AGENTI_RUNTIME"):
    os.environ.setdefault(k, "/nonexistent/agenti-bodylimit")
os.environ.setdefault("AGENTI_ROOT", "/nonexistent/agenti-bodylimit/data")
sys.path.insert(0, str(HERE / "api"))
sys.path.insert(0, str(HERE))

import bodylimit  # noqa: E402
import main  # noqa: E402
import routes_auth  # noqa: E402

LIMIT = bodylimit.JSON_MAX_BYTES
failures = 0


def check(name, got, want):
    global failures
    if got == want:
        print(f"  ok  {name}")
    else:
        failures += 1
        print(f"FAIL  {name}\n      got:  {got!r}\n      want: {want!r}")


authd_calls = []


def fake_authd(op, **fields):
    authd_calls.append((op, fields))
    return {"pending": True, "session_id": "s" * 43, "principal": fields.get("principal", ""),
            "totp_required": True, "must_change_password": False}


routes_auth._authd = fake_authd


def scope_for(method, path, length=None):
    headers = [(b"host", b"127.0.0.1:8420"), (b"content-type", b"application/json")]
    if length is not None:
        headers.append((b"content-length", str(length).encode()))
    return {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
            "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
            "root_path": "", "headers": headers, "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8420)}


async def drive(app, scope, chunks):
    """Send `chunks` (an iterator of bytes) as the body; count what the app pulled."""
    pulled = {"n": 0, "bytes": 0}
    it = iter(chunks)
    pending = [next(it, None)]
    out = {"status": None, "body": b""}

    async def receive():
        cur = pending[0]
        if cur is None:
            return {"type": "http.disconnect"}
        nxt = next(it, None)
        pending[0] = nxt
        pulled["n"] += 1
        pulled["bytes"] += len(cur)
        return {"type": "http.request", "body": cur, "more_body": nxt is not None}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"] = msg["status"]
        elif msg["type"] == "http.response.body":
            out["body"] += msg.get("body", b"")
    try:
        await asyncio.wait_for(app(scope, receive, send), timeout=10)
    except Exception as e:      # Starlette re-raises after sending a 500
        out["exception"] = f"{type(e).__name__}: {e}"
    return out, pulled


def login_body(password="pw", user="alice"):
    return json.dumps({"user": user, "password": password}).encode()


print("an oversized body is refused before it is read")
authd_calls.clear()
big = 2 * LIMIT
out, pulled = asyncio.run(drive(main.app, scope_for("POST", "/auth/login", big),
                                (b"A" * 65536 for _ in range(big // 65536))))
check("declared 2 MiB sign-in: 413", out["status"], 413)
check("declared 2 MiB sign-in: no body message read", pulled["n"], 0)
check("declared 2 MiB sign-in: agenti-authd never asked", authd_calls, [])
check("the refusal says what the limit is and that nothing changed",
      "1024 KB limit" in out["body"].decode() and "Nothing was read or changed" in out["body"].decode(), True)
out, pulled = asyncio.run(drive(main.app, scope_for("POST", "/admin/api-key", "12x"), [b"{}"]))
check("an unparseable Content-Length: 413, nothing read", (out["status"], pulled["n"]), (413, 0))

tracemalloc.start()
out, pulled = asyncio.run(drive(main.app, scope_for("POST", "/auth/login"),
                                (b"A" * 65536 for _ in range(64 * 1024 * 1024 // 65536))))   # 64 MiB, chunked
peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
check("chunked 64 MiB sign-in (no Content-Length): 413", out["status"], 413)
check("chunked: reading stopped just past the limit", LIMIT < pulled["bytes"] <= LIMIT + 65536, True)
check("chunked: peak memory stays under 4 MiB (was ~3x the body)", peak < 4 * 1024 * 1024, True)
check("chunked: agenti-authd never asked", authd_calls, [])

print("ordinary requests are untouched")
body = login_body()
out, pulled = asyncio.run(drive(main.app, scope_for("POST", "/auth/login", len(body)), [body[:10], body[10:]]))
check("a normal sign-in (two chunks) reaches agenti-authd with its fields", (out["status"], authd_calls[-1:]),
      (200, [("login", {"principal": "alice", "password": "pw", "addr": "127.0.0.1"})]))
at_limit = b"A" * LIMIT


async def echo_app(scope, receive, send):
    """A stand-in app: reads the whole body, then waits for the client to leave."""
    got = b""
    while True:
        m = await receive()
        got += m.get("body", b"")
        if not m.get("more_body"):
            break
    left = await receive()
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": json.dumps([len(got), left["type"]]).encode()})

out, _ = asyncio.run(drive(bodylimit.BodyLimit(echo_app), scope_for("POST", "/x", len(at_limit)), [at_limit]))
check("a body of exactly the limit is passed on whole, then the client's disconnect",
      json.loads(out["body"]), [LIMIT, "http.disconnect"])
out, _ = asyncio.run(drive(bodylimit.BodyLimit(echo_app), scope_for("POST", "/x"), [at_limit[:LIMIT // 2], at_limit[LIMIT // 2:] + b"A"]))
check("one byte over the limit (chunked): 413", out["status"], 413)
out, _ = asyncio.run(drive(bodylimit.BodyLimit(echo_app), scope_for("GET", "/stream"), [b""]))
check("a GET stream still learns its client left", json.loads(out["body"]), [0, "http.disconnect"])

print("file uploads keep their own streaming cap")
for path in ("/agents/enum/files", "/teams/alpha/files"):
    check(f"POST {path} is not limited here", bodylimit.is_upload("POST", path), True)
check("other methods on an upload path are limited", bodylimit.is_upload("PUT", "/agents/enum/files"), False)
check("a deeper path is not an upload", bodylimit.is_upload("POST", "/agents/enum/files/x"), False)
upload = 3 * LIMIT
out, pulled = asyncio.run(drive(bodylimit.BodyLimit(echo_app), scope_for("POST", "/agents/enum/files", upload),
                                (b"B" * 65536 for _ in range(upload // 65536))))
check("a 3 MiB upload body passes the gate untouched", json.loads(out["body"])[0], upload)

print("sign-in fields over their caps are a 422, not a 500 from agenti-authd")
authd_calls.clear()
for name, b in (("password over 1024", login_body(password="p" * 1025)),
                ("user over 128", login_body(user="u" * 129))):
    out, _ = asyncio.run(drive(main.app, scope_for("POST", "/auth/login", len(b)), [b]))
    check(f"{name}: 422", out["status"], 422)
b = json.dumps({"code": "1" * 65}).encode()
out, _ = asyncio.run(drive(main.app, scope_for("POST", "/auth/totp", len(b)), [b]))
check("2FA code over 64: 422", out["status"], 422)
check("none of them reached agenti-authd", authd_calls, [])

print("the API's unit has a ceiling")
conf = (HERE / "configure.sh").read_text()
api_unit = conf.split('cat > "$API_UNIT" <<EOF', 1)[1].split("\nEOF\n", 1)[0]
check("agenti-api.service sets MemoryMax=1G and TasksMax=512",
      ("\nMemoryMax=1G\n" in api_unit, "\nTasksMax=512\n" in api_unit), (True, True))

print()
if failures:
    print(f"FAILED: {failures} check(s)")
    sys.exit(1)
print("all body-limit checks passed")

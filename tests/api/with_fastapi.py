"""with_fastapi.py — run a suite under a Python that has the web API's packages.

`use(__file__)` at the top of a suite: if FastAPI is missing here, the suite starts
again under $AGENTI_API_PYTHON (CI) or ~/.local/agenti-tools/api-venv (a desk), a venv
built from packaging/runtime/api.lock. Without either, it says how to make one and
returns False: the caller prints its own [SKIP] line, which fails on CI (shared/ci.sh).
"""
import asyncio
import json
import os
import sys
from pathlib import Path

HOW = ("FastAPI is not installed (python3 -m venv ~/.local/agenti-tools/api-venv && "
       "~/.local/agenti-tools/api-venv/bin/pip install --require-hashes --no-deps -r packaging/runtime/api.lock)")


def use(suite: str) -> bool:
    try:
        import fastapi  # noqa: F401
        return True
    except ImportError:
        pass
    for py in (os.environ.get("AGENTI_API_PYTHON", ""), str(Path.home() / ".local/agenti-tools/api-venv/bin/python")):
        if py and Path(py).is_file() and os.environ.get("_AGENTI_SUITE_REEXEC") != "1":
            os.environ["_AGENTI_SUITE_REEXEC"] = "1"
            sys.stdout.flush()
            os.execv(py, [py, suite, *sys.argv[1:]])
    return False


def post_json(app, path: str, body) -> tuple:
    """One POST through the app itself: (status, body text)."""
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}

    async def send(msg):
        sent.append(msg)

    asyncio.run(app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                     "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
                     "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")],
                     "client": ("127.0.0.1", 1), "server": ("testserver", 80)}, receive, send))
    return (next(m["status"] for m in sent if m["type"] == "http.response.start"),
            b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body").decode())

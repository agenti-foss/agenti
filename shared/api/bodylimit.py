"""
bodylimit.py — the request-body size gate, ahead of everything else.

FastAPI reads and parses a whole JSON body before a route's sign-in check
runs, and nothing else limited its size: an unauthenticated 1 GiB POST to
/auth/login grew the API to 7 GB and pushed the host into swap (audit run 3,
N02, confirmed live). This pure ASGI middleware sits outermost and, for every
request except the two file uploads:
  - answers 413 at once when Content-Length is over the limit, reading nothing;
  - otherwise reads the body itself, counting, and answers 413 the moment it
    passes the limit (a chunked body has no Content-Length to trust);
  - hands the app the body it read, then the client's own later messages
    (a stream still learns when its client leaves).
So at most JSON_MAX_BYTES is ever held per request, and the 413 comes before
sign-in, parsing or agenti-authd.

The uploads (POST /agents/<agent>/files, /teams/<team>/files) stream raw file
bytes under their own 100 MB cap, counted as they arrive, and only after the
sign-in check (routes_common._spool_upload): they pass through untouched.
"""
from __future__ import annotations

import json
import re

# The largest legitimate JSON body is a 30,000-character text field (org
# instructions, a review note), at most ~180 KB even with every character
# escaped as \\uXXXX. 1 MiB leaves room and still bounds a request.
JSON_MAX_BYTES = 1024 * 1024

_UPLOAD_PATH = re.compile(r"^/(?:agents|teams)/[^/]+/files$")

_TOO_LARGE = json.dumps({"detail": (
    f"the request body is larger than the {JSON_MAX_BYTES // 1024} KB limit. Nothing was read or "
    f"changed. Files go through the attach button (up to 100 MB each), not in a form field.")}).encode()


def is_upload(method: str, path: str) -> bool:
    return method == "POST" and bool(_UPLOAD_PATH.match(path))


class BodyLimit:
    def __init__(self, app, max_bytes: int = JSON_MAX_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or is_upload(scope["method"], scope["path"]):
            return await self.app(scope, receive, send)
        length = dict(scope.get("headers") or ()).get(b"content-length")
        if length is not None:
            try:
                declared = int(length)
            except ValueError:
                declared = -1
            if declared < 0 or declared > self.max_bytes:
                return await self._refuse(send)
        chunks, size = [], 0
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return                              # the client left before sending it all
            body = msg.get("body", b"")
            size += len(body)
            if size > self.max_bytes:
                return await self._refuse(send)
            chunks.append(body)
            if not msg.get("more_body", False):
                break
        replay = [{"type": "http.request", "body": b"".join(chunks), "more_body": False}]

        async def replayed():
            return replay.pop() if replay else await receive()
        await self.app(scope, replayed, send)

    @staticmethod
    async def _refuse(send):
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(_TOO_LARGE)).encode()),
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": _TOO_LARGE})

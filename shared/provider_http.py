"""
provider_http.py — one JSON request to an AI provider, through the run's relay.

Used by the OpenAI-compatible engine (engine_openai.py) and the research
agent's web search (provider_search.py). Standard library only.
"""
from __future__ import annotations

import http.client
import json
import re
from urllib.parse import urlsplit

import model_registry
from model_session import EngineError

MAX_REPLY_BYTES = 8_000_000

_TLS = None


def _tls():
    """One verifying TLS context per process (loading the CA bundle is the
    costly part); each turn still opens its own connection, so the relay
    checks the destination every time."""
    global _TLS
    if _TLS is None:
        import ssl
        _TLS = ssl.create_default_context()
    return _TLS


def post_json(url: str, body: dict, headers: dict, relay: str, timeout: float) -> dict:
    """POST JSON, through the relay's CONNECT tunnel when there is one (http
    and https alike: the relay only tunnels, it never reads the traffic)."""
    u = urlsplit(url)
    https = u.scheme == "https"
    host, port = u.hostname or "", u.port or (443 if https else 80)
    tls = {"context": _tls()} if https else {}
    cls = http.client.HTTPSConnection if https else http.client.HTTPConnection
    if relay:
        r = urlsplit(relay if "://" in relay else f"http://{relay}")
        conn = cls(r.hostname, r.port or 80, timeout=timeout, **tls)
        conn.set_tunnel(host, port)
    else:
        conn = cls(host, port, timeout=timeout, **tls)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        conn.request("POST", path, body=json.dumps(body).encode(),
                     headers={"Content-Type": "application/json", "User-Agent": "agenti", **headers})
        resp = conn.getresponse()
        raw = resp.read(MAX_REPLY_BYTES + 1)
    finally:
        conn.close()
    if len(raw) > MAX_REPLY_BYTES:
        raise EngineError("the provider's reply was unexpectedly large; refused")
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        data = {}
    if resp.status >= 400:
        err = data.get("error")
        msg = str((err.get("message") if isinstance(err, dict) else err) or raw[:300].decode("utf-8", "replace"))[:model_registry.MAX_SAID]
        code = str((err.get("code") or err.get("type") or "") if isinstance(err, dict) else "")[:100]
        raise ProviderRefused(resp.status, code, msg, _seconds(resp.getheader("Retry-After"), msg))
    return data


def _seconds(header: str | None, message: str) -> float | None:
    """How long the provider asks to wait: its Retry-After header, or OpenAI's
    "Please try again in 6.2s" (also 350ms, 1m30s). None when it does not say."""
    if header and re.fullmatch(r"\d{1,6}(\.\d+)?", header.strip()):
        return float(header)
    m = re.search(r"try again in (?:(\d+)m(?!s))?(?:(\d+(?:\.\d+)?)(ms|s))?", message)
    if not m or not (m.group(1) or m.group(2)):
        return None
    return int(m.group(1) or 0) * 60 + float(m.group(2) or 0) / (1000 if m.group(3) == "ms" else 1)


class ProviderRefused(EngineError):
    """The provider answered with an error. OpenAISession turns it into
    model_registry.provider_problem's plain sentence, which knows the
    provider and the model; this class only carries what came back."""

    def __init__(self, status: int, code: str, message: str, retry_after: float | None = None):
        super().__init__(model_registry.provider_problem("", status, code, message))
        self.status, self.code, self.message, self.retry_after = status, code, message, retry_after

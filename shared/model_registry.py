"""
model_registry.py — which AI providers Agenti can talk to, and what a model
name means (docs/model-providers.md).

A model is named `<provider>:<model>`: `openai:gpt-5.1`, `local:qwen3:32b`,
`anthropic:claude-sonnet-5-5`. Claude models keep their old spellings too:
the aliases `haiku` / `sonnet` / `opus` and a bare `claude-…` id are Claude's,
and a Claude model's canonical form stays the bare id the Claude SDK expects
(so every existing run-config, report and allowed list means what it meant).

This module checks the FORM of a name and which provider it belongs to; it
never decides a name is "unknown" (any model a provider serves is fine — the
provider answers). What is allowed is the organization's policy
(engagement_context.model_allowed), which may list exact names or
`<provider>:*`.

Standard library only: system python3 (preflight, engagement_store) imports it.
"""
from __future__ import annotations

import json
import hashlib
import http.client
import re
import time
import urllib.request
from urllib.parse import urlsplit
from dataclasses import dataclass


@dataclass(frozen=True)
class Provider:
    name: str              # the prefix in a model name
    label: str             # what a person sees
    engine: str            # "claude" (the Claude Agent SDK) or "openai" (Agenti's own loop)
    key_env: str           # the secret holding its API key (the usual tiers)
    key_required: bool
    base_url: str          # "" = read from base_url_env
    base_url_env: str = ""
    relay_host: str = ""   # host:port the egress relay must allow by default
    wire: str = "chat"     # engine_openai's format: "responses" (OpenAI) or "chat" (Chat Completions)
    bare_ids: bool = False   # its models are written without the prefix (the default provider's)
    free: bool = False       # a model costs nothing, so it needs no price
    auth: str = "bearer"     # how the key goes on the wire: "bearer" or "x-api-key"


PROVIDERS: dict[str, Provider] = {
    "anthropic": Provider("anthropic", "Claude (Anthropic)", "claude", "ANTHROPIC_API_KEY", True,
                          "https://api.anthropic.com/v1", relay_host="api.anthropic.com:443",
                          bare_ids=True, auth="x-api-key"),
    # The Responses API: OpenAI's reasoning models take tools only there.
    "openai": Provider("openai", "ChatGPT (OpenAI)", "openai", "OPENAI_API_KEY", True,
                       "https://api.openai.com/v1", relay_host="api.openai.com:443", wire="responses"),
    # Anything speaking the OpenAI-compatible Chat Completions API: Ollama,
    # vLLM, LM Studio, llama.cpp server, LiteLLM. Its address is the
    # organization's (LOCAL_LLM_BASE_URL); root adds it to the relay.
    "local": Provider("local", "Self-hosted (OpenAI-compatible)", "openai", "LOCAL_LLM_API_KEY", False,
                      "", base_url_env="LOCAL_LLM_BASE_URL", free=True),
}

# The old curated names, still accepted everywhere.
CLAUDE_ALIASES: dict[str, str] = {
    "haiku": "claude-haiku-4-5-20251001",
    "sonnet": "claude-sonnet-5",
    "opus": "claude-opus-5",
}

# A model id after its provider prefix: what providers actually use (Ollama's
# "qwen3:32b", "meta-llama/Llama-3.3-70B", "gpt-5.1-mini", dates, "@" tags).
_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")


class ModelNameError(ValueError):
    """A model name that cannot be one: the message says what form is expected."""


def split(name: str) -> tuple[str, str]:
    """(provider, model id) of any accepted spelling. Raises ModelNameError."""
    name = str(name or "").strip()
    if not name:
        raise ModelNameError("no model given")
    if name in CLAUDE_ALIASES:
        return "anthropic", CLAUDE_ALIASES[name]
    prefix, sep, rest = name.partition(":")
    if sep and prefix in PROVIDERS:
        if not _MODEL_ID.match(rest):
            raise ModelNameError(f"'{rest}' is not a model name (letters, digits and . _ : / @ -, up to 128)")
        if rest.partition(":")[0] in PROVIDERS:
            # "anthropic:local:qwen3" once canonicalised to another provider's
            # allowed entry and opened the run on the Claude engine (run 3, N07).
            raise ModelNameError(f"'{name}' names two providers; write one: <provider>:<model>")
        if prefix == "anthropic" and rest in CLAUDE_ALIASES:
            return "anthropic", CLAUDE_ALIASES[rest]
        return prefix, rest
    if name.startswith("claude-") and _MODEL_ID.match(name):
        return "anthropic", name
    raise ModelNameError(
        f"'{name}' does not name a provider. Write <provider>:<model>, e.g. "
        f"openai:gpt-5.1 or local:qwen3:32b (providers: {', '.join(PROVIDERS)}), "
        f"or a Claude name: {', '.join(CLAUDE_ALIASES)} or claude-…")


def canonical(name: str) -> str:
    """One spelling per model: a Claude model as its bare id (what the Claude
    SDK and every existing record use), any other as <provider>:<id>."""
    provider, model = split(name)
    return model if PROVIDERS[provider].bare_ids else f"{provider}:{model}"


def provider_of(name: str) -> Provider:
    return PROVIDERS[split(name)[0]]


def valid_policy_entry(entry: str) -> bool:
    """An allowed_models entry: any accepted model name, or <provider>:*."""
    prefix, sep, rest = str(entry).partition(":")
    if sep and rest == "*" and prefix in PROVIDERS:
        return True
    try:
        split(entry)
        return True
    except ModelNameError:
        return False


def allowed(name: str, entries: list[str]) -> bool:
    """Is model `name` covered by the allowed list (exact names or <provider>:*)?"""
    try:
        provider, model = split(name)
    except ModelNameError:
        return False
    want = canonical(name)
    for e in entries or []:
        prefix, sep, rest = str(e).partition(":")
        if sep and rest == "*" and prefix == provider:
            return True
        try:
            if split(e)[0] == provider and canonical(e) == want:   # same provider AND model (N07)
                return True
        except ModelNameError:
            continue
    return False


# ---------------------------------------------------------------------------
# Prices: USD per million tokens (input, output). Claude's spend is the Claude
# SDK's own figure; for the OpenAI-compatible engine the organization states
# the price of each cloud model it allows (policy.model_prices), because a
# table here would go stale and an unbounded spend must never be the default.
# A self-hosted model costs nothing (turns and the wall clock still bound it).
# ---------------------------------------------------------------------------
def price_for(name: str, model_prices: dict | None) -> tuple[float, float] | None:
    """(input, output) USD per million tokens, or None when unknown."""
    provider, _ = split(name)
    if PROVIDERS[provider].free:
        return (0.0, 0.0)
    want = canonical(name)
    for k, v in (model_prices or {}).items():
        try:
            if canonical(k) == want and isinstance(v, (list, tuple)) and len(v) == 2:
                return (float(v[0]), float(v[1]))
        except (ModelNameError, TypeError, ValueError):
            continue
    return None


def cost_usd(price: tuple[float, float], prompt_tokens: int, completion_tokens: int) -> float:
    return (prompt_tokens * price[0] + completion_tokens * price[1]) / 1_000_000


# ---------------------------------------------------------------------------
# A provider's refusal, in words a person can act on. Both engines and the
# launch failure message use this: "HTTP 429: You have no credits remaining"
# reached the operator as "no reason was recorded" (user's notes, 2026-12-17).
# ---------------------------------------------------------------------------
BILLING_PAGES = {
    "openai": "platform.openai.com → Settings → Billing",
    "anthropic": "console.anthropic.com → Settings → Billing",
}
# Anything shaped like a key in a provider's message is masked: the text goes
# to the journal and the browser (OpenAI echoes part of a wrong key back).
_KEYISH = re.compile(r"\b(sk|key|api)[-_][A-Za-z0-9_*.-]{6,}", re.IGNORECASE)
_BILLING_CODES = {"insufficient_quota", "billing_error", "billing_not_active", "billing_hard_limit_reached"}
_BILLING_WORDS = re.compile(r"credit|quota|billing|payment", re.IGNORECASE)
_MODEL_WORDS = re.compile(r"model\b.*(does not exist|not found|not supported)|not have access to (the )?model",
                          re.IGNORECASE)


def provider_problem(provider: str, status: int | None = None, code: str = "", message: str = "",
                     model: str = "") -> str:
    """One plain sentence for a provider's refusal, with what fixes it.
    `code` is the provider's error code or the Claude SDK's error kind
    (billing_error, authentication_failed, rate_limit, server_error, ...)."""
    p = PROVIDERS.get(provider)
    who = p.label if p else "The AI provider"
    code = str(code or "").lower()
    message = _KEYISH.sub("[key hidden]", str(message or "")).strip()
    what = f"the model '{model}'" if model else "the chosen model"
    if code in _BILLING_CODES or (status in (None, 400, 402, 403, 429) and _BILLING_WORDS.search(message)):
        page = BILLING_PAGES.get(provider, "the provider's billing page")
        return (f"{who} says the account behind this API key has no credit left (out of credits, or over "
                f"its spending limit). Add credit at {page}, then run again.")
    if code == "model_not_found" or status == 404 or _MODEL_WORDS.search(message):
        return (f"{who} does not offer {what} to this API key. Choose another model on the launch page "
                f"(the list shows what the key can use).")
    if status in (401, 403) or code in ("authentication_failed", "invalid_api_key", "authentication_error",
                                        "permission_error"):
        return (f"{who} refused the API key: it is wrong, revoked or expired. An admin enters a new one "
                f"in Settings → AI providers.")
    if status == 429 or code in ("rate_limit", "rate_limit_exceeded", "rate_limit_error"):
        return (f"{who} is limiting how fast this API key may be used. Wait a minute and run again, or "
                f"raise the key's limits in the provider's account.")
    if (status or 0) >= 500 or code in ("server_error", "overloaded_error", "api_error"):
        return f"{who} had a problem on its side{f' (HTTP {status})' if status else ''}. Try again in a few minutes."
    detail = f": {message[:200]}" if message else ""
    return f"{who} refused the request{f' (HTTP {status})' if status else ''}{detail}"


def secret_digest(provider: str, key: str, base_url: str = "") -> str:
    """Bind approval to the provider, address and key without exposing the key."""
    return hashlib.sha256(json.dumps([provider, base_url, key], separators=(",", ":")).encode()).hexdigest()


def validate_base_url(value: str) -> str:
    """The address shape supported by the CONNECT relay; never echo credentials."""
    try:
        url = urlsplit(value)
        valid = (url.scheme in ("http", "https") and url.hostname and
                 re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", url.hostname) and
                 not url.username and not url.password and not url.query and not url.fragment and
                 not any(c.isspace() or ord(c) < 32 for c in value) and
                 (url.port is None or 1 <= url.port <= 65535))
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("Use an HTTP or HTTPS address with a DNS name or IPv4 address and port 1–65535, without credentials, a query or a fragment.")
    return value


def setup_problems(p: Provider, values: dict) -> list[str]:
    """What stops a run of provider `p` with these key-tier values, each with
    its fix; empty = ready. The one readiness rule: the launch precheck,
    Settings → AI providers and the model list all ask here."""
    out = []
    fix = f"sudo /usr/lib/agenti/set-secret.sh --provider {p.name}"
    if p.key_required and not values.get(p.key_env):
        out.append(f"no {p.label} API key ({p.key_env}) for this run; set one with: {fix}")
    if p.base_url_env:
        try:
            validate_base_url(values.get(p.base_url_env, ""))
        except ValueError:
            out.append(f"no valid {p.label} address ({p.base_url_env}); set one with: "
                       f"{fix} --base-url http://<host>:<port>/v1")
    return out


# ---------------------------------------------------------------------------
# What a key can use, live from the provider (GET /models). Through the relay
# when a run or the CLI has one (HTTPS_PROXY); the caller supplies the key.
# ---------------------------------------------------------------------------
MODELS_MAX_BYTES = 2_000_001


def _read_by(response, deadline: float) -> bytes:
    """The body, capped in size AND in total time: a socket timeout bounds one
    read, so a server sending a byte every few seconds held root's process for
    days (audit run 3, N01)."""
    chunks, total = [], 0
    while total < MODELS_MAX_BYTES:
        if time.monotonic() > deadline:
            raise TimeoutError("the model list took too long")
        chunk = response.read1(65536) if hasattr(response, "read1") else response.read(65536)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)[:MODELS_MAX_BYTES]


def list_models(provider: str, *, api_key: str = "", base_url: str = "",
                opener=urllib.request.urlopen, timeout: float = 15, relay: str = "") -> list[str]:
    """The model ids the provider says this key can use, as Agenti names them
    (sorted). Raises RuntimeError with a plain reason on any failure."""
    p = PROVIDERS.get(provider)
    if p is None:
        raise RuntimeError(f"unknown provider '{provider}' (one of {', '.join(PROVIDERS)})")
    url = (base_url or p.base_url).rstrip("/")
    if not url:
        raise RuntimeError(f"{p.label}: no address set ({p.base_url_env})")
    validate_base_url(url)
    headers = {"Accept": "application/json", "User-Agent": "agenti"}
    if p.auth == "x-api-key":
        headers.update({"x-api-key": api_key, "anthropic-version": "2023-06-01"})
    elif api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url + "/models", headers=headers)
    deadline = time.monotonic() + 2 * timeout
    try:
        if relay:
            endpoint, proxy = urlsplit(url), urlsplit(relay)
            cls = http.client.HTTPSConnection if endpoint.scheme == "https" else http.client.HTTPConnection
            conn = cls(proxy.hostname, proxy.port or 80, timeout=timeout)
            conn.set_tunnel(endpoint.hostname, endpoint.port or (443 if endpoint.scheme == "https" else 80))
            try:
                conn.request("GET", endpoint.path.rstrip("/") + "/models", headers=headers)
                response = conn.getresponse()
                if response.status >= 400:
                    raise RuntimeError(f"{p.label} returned HTTP {response.status}; check the provider key and relay allow-list")
                data = json.loads(_read_by(response, deadline))
            finally:
                conn.close()
        else:
            with opener(req, timeout=timeout) as r:
                data = json.loads(_read_by(r, deadline))
    except Exception as e:  # noqa: BLE001 - one plain message for the person
        code = getattr(e, "code", None)
        if code in (401, 403):
            raise RuntimeError(f"{p.label} refused the API key (HTTP {code})") from e
        # URLs and transport exceptions can contain provider credentials.
        # Never send either back to the CLI or the web tier.
        raise RuntimeError(f"could not reach {p.label} ({type(e).__name__}); check the server address, API key and relay allow-list") from e
    ids = [str(m.get("id")) for m in (data.get("data") or []) if isinstance(m, dict) and m.get("id")]
    out = []
    for i in ids:
        try:
            out.append(canonical(i if p.bare_ids else f"{p.name}:{i}"))
        except ModelNameError:
            continue
    return sorted(set(out))

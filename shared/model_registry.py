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
from pathlib import Path
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import NamedTuple

from cli_text import inert


@dataclass(frozen=True)
class Provider:
    name: str              # the prefix in a model name
    label: str             # what a person sees
    engine: str            # "claude" (the Claude Agent SDK) or "openai" (Agenti's own loop)
    key_env: str           # the secret holding its API key (the usual tiers)
    key_required: bool
    base_url: str          # "" = read from base_url_env
    base_url_env: str = ""
    wire: str = "chat"     # engine_openai's format: "responses" (OpenAI) or "chat" (Chat Completions)
    bare_ids: bool = False   # its models are written without the prefix (the default provider's)
    free: bool = False       # a model costs nothing, so it needs no price
    auth: str = "bearer"     # how the key goes on the wire: "bearer" or "x-api-key"

    def auth_headers(self, key: str) -> dict:
        """The headers that carry `key`; none for a provider that needs none."""
        if self.auth == "x-api-key":
            return {"x-api-key": key, "anthropic-version": "2023-06-01"}
        return {"Authorization": f"Bearer {key}"} if key else {}


PROVIDERS: dict[str, Provider] = {
    "anthropic": Provider("anthropic", "Claude (Anthropic)", "claude", "ANTHROPIC_API_KEY", True,
                          "https://api.anthropic.com/v1", bare_ids=True, auth="x-api-key"),
    # The Responses API: OpenAI's reasoning models take tools only there.
    "openai": Provider("openai", "ChatGPT (OpenAI)", "openai", "OPENAI_API_KEY", True,
                       "https://api.openai.com/v1", wire="responses"),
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
# Prices: USD per million tokens, for an ESTIMATE of what a run costs (shown
# with a "~") and for stopping it near its dollar budget. No provider's API
# says what a request cost, only its token counts, so only the provider's bill
# is exact (user's decision, 2026-12-22: an honest estimate, no price-update
# machinery). Claude's spend is the Claude SDK's own estimate; for the
# OpenAI-compatible engine it is tokens x price: the list Agenti ships
# (model-prices.json, refreshed each release), or a rate set at a terminal
# (policy.model_prices), which wins. A cloud model on neither still runs
# (user's decision, 2026-12-17): its turn and time caps bound it, and its cost
# is reported as not tracked. A self-hosted model costs nothing.
# ---------------------------------------------------------------------------
_DATED = re.compile(r"-(\d{4}-\d{2}-\d{2}|\d{8})$")
_BUILTIN: dict | None = None
_SEARCH: dict[str, float] = {}
COST_NOTE = "an estimate: your provider's bill is the exact amount"
UNPRICED_NOTE = ("not tracked: Agenti knows no price for this model, so the run was bounded by its turn "
                 "and time caps instead of the dollar budget")


class Price(NamedTuple):
    """USD per million tokens. `cached`: input the model already read on an
    earlier step, most of an agent's input (None = the input price). `above`:
    a request whose input exceeds it is charged at the long rates, all of it,
    as providers do (0 = no such rates)."""
    input: float
    output: float
    cached: float | None = None
    above: int = 0
    long_input: float = 0.0
    long_output: float = 0.0
    long_cached: float | None = None


def _to_price(v) -> Price | None:
    """A list entry ({in, out, cached?, long?: {above, in, out, cached?}}) or
    a terminal-set [in, out]; None when it is neither."""
    try:
        if isinstance(v, dict):
            lg = v.get("long") or {}
            price = Price(float(v["in"]), float(v["out"]), float(v["cached"]) if "cached" in v else None,
                          int(lg.get("above", 0)), float(lg.get("in", 0)), float(lg.get("out", 0)),
                          float(lg["cached"]) if "cached" in lg else None)
        elif isinstance(v, (list, tuple)) and len(v) == 2:
            price = Price(float(v[0]), float(v[1]))
        else:
            return None
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return price if all(x is None or x >= 0 for x in price) else None


def builtin_prices() -> dict:
    """{provider: {model id: Price}}: the list Agenti ships."""
    global _BUILTIN
    if _BUILTIN is None:
        try:
            data = json.loads((Path(__file__).resolve().parent / "model-prices.json").read_text())
            _BUILTIN = {p: {m: price for m, v in (data.get(p) or {}).items() if (price := _to_price(v))}
                        for p in PROVIDERS}
            _SEARCH.update({p: float(v) for p, v in (data.get("search") or {}).items()})
        except (OSError, ValueError, AttributeError):
            _BUILTIN = {p: {} for p in PROVIDERS}
    return _BUILTIN


def search_price(provider: str) -> float:
    """What the provider charges for one built-in web search (USD), beside the
    tokens the search reads (model-prices.json "search")."""
    builtin_prices()
    return _SEARCH.get(provider, 0.0)


def price_for(name: str, model_prices: dict | None) -> Price | None:
    """The model's price, or None when unknown: a rate set at a terminal
    first, then the built-in list (a dated id takes its family's price)."""
    provider, model = split(name)
    if PROVIDERS[provider].free:
        return Price(0.0, 0.0)
    want = canonical(name)
    for k, v in (model_prices or {}).items():
        try:
            if canonical(k) == want and (price := _to_price(v)):
                return price
        except ModelNameError:
            continue
    table = builtin_prices().get(provider) or {}
    return table.get(model) or table.get(_DATED.sub("", model))


def cost_usd(price: Price, prompt_tokens: int, completion_tokens: int, cached_tokens: int = 0) -> float:
    """What one request cost. `prompt_tokens` counts all input, `cached_tokens`
    the part of it the provider served from its cache (at the cached rate). A
    long request (input above the price's threshold) is charged at the long
    rates for all of it, as providers do."""
    if price.above and prompt_tokens > price.above:
        pin, pout, pc = price.long_input, price.long_output, price.long_cached
    else:
        pin, pout, pc = price.input, price.output, price.cached
    cached = min(max(int(cached_tokens or 0), 0), max(prompt_tokens, 0))
    return ((prompt_tokens - cached) * pin + cached * (pin if pc is None else pc)
            + completion_tokens * pout) / 1_000_000


# ---------------------------------------------------------------------------
# How a model reads in a menu (user's notes, 2026-12-17: "a clean dropdown of
# choices", like the Claude and ChatGPT apps). A provider's /models answer
# lists everything the key can call, speech and image models included; only
# models that can run an agent are offered, the newest of each family first,
# the rest under "More models".
# ---------------------------------------------------------------------------
_NOT_AGENTS = re.compile(r"(^|-)(tts|transcribe|diarize|audio|realtime|embedding|embed|whisper|dall-e|image|"
                         r"moderation|search-api|search-preview|davinci|babbage|computer-use|sora|instruct)(-|$)",
                         re.IGNORECASE)
_LOWER_WORDS = {"mini", "nano", "preview", "latest"}
EFFORT_LEVELS = ("low", "medium", "high", "xhigh", "max")
# Claude's families: the levels from a version on, newest first (none before the
# last). A family's plain entry, (), covers every version.
_ALL, _NO_XHIGH, _TO_HIGH = EFFORT_LEVELS, ("low", "medium", "high", "max"), ("low", "medium", "high")
_CLAUDE_EFFORT = {
    "fable": (((), _ALL),),
    "mythos": (((), _ALL),),
    "opus": (((4, 7), _ALL), ((4, 6), _NO_XHIGH), ((4, 5), _TO_HIGH)),
    "sonnet": (((5,), _ALL), ((4, 6), _NO_XHIGH)),
    "haiku": (((5,), _ALL),),
}
# The everyday model of each provider, chosen first in a fresh browser (not
# the dearest of the list): the family the providers' own apps start on.
RECOMMENDED_FAMILY = {"anthropic": "opus", "openai": "sol"}


def agent_capable(provider: str, model: str) -> bool:
    """False for a model that cannot hold a tool-using conversation."""
    if provider == "local":
        return True
    return not _NOT_AGENTS.search(model)


def _version(model: str) -> tuple[str, tuple]:
    """(family, version) of a model id: ("sol", (6, 1)) for gpt-6.1-sol,
    ("opus", (5, 5)) for claude-opus-5-5, ("", ()) when it has none."""
    m = _DATED.sub("", model)
    if m.startswith("claude-"):
        parts = m[len("claude-"):].split("-")
        nums = [int(x) for x in parts[1:] if x.isdigit()]
        return parts[0], tuple(nums)
    g = re.match(r"^(gpt|o)-?(\d+(?:\.\d+)?)(o?)(?:-(.*))?$", m)
    if g:
        ver = tuple(int(x) for x in g.group(2).split("."))
        family = (g.group(1) + g.group(3) + "-" + (g.group(4) or "")).rstrip("-")
        return family, ver
    return m, ()


def display_name(provider: str, model: str, api_name: str = "") -> str:
    """'Opus 5.5', 'GPT-6.1 Sol', 'GPT-4o mini (2024-07-18)'."""
    dated = _DATED.search(model)
    when = ""
    if dated:
        d = dated.group(1).replace("-", "")
        when = f" ({d[:4]}-{d[4:6]}-{d[6:]})"
    if provider == "anthropic" and api_name:
        return api_name.removeprefix("Claude ").strip() or model
    base = _DATED.sub("", model)
    if provider == "anthropic" and base.startswith("claude-"):
        family, ver = _version(base)
        return f"{family.title()} {'.'.join(map(str, ver))}".strip() + when
    if provider == "openai":
        if base == "chat-latest":
            return "ChatGPT latest"
        words = base.split("-")
        out = []
        i = 0
        if words[0] == "gpt" and len(words) > 1:
            out.append("GPT-" + words[1])
            i = 2
        for w in words[i:]:
            out.append(w if (w in _LOWER_WORDS or re.match(r"^o\d", w) or w[:1].isdigit()) else w.title())
        return " ".join(out) + when
    return model


def effort_levels(provider: str, model: str) -> list[str]:
    """The effort settings a model accepts ([] = none: the menu hides the
    chooser and a start refuses --effort). Claude: _CLAUDE_EFFORT. OpenAI:
    reasoning.effort on its reasoning models (GPT-5 and later, the o-series),
    xhigh from GPT-5.2."""
    family, ver = _version(model)
    if provider == "anthropic":
        return next((list(levels) for since, levels in _CLAUDE_EFFORT.get(family, ()) if ver >= since), [])
    if provider == "openai" and ver:
        if family.startswith("gpt") and ver >= (5,):
            return [*_TO_HIGH, "xhigh"] if ver >= (5, 2) else list(_TO_HIGH)
        if family.startswith("o"):
            return list(_TO_HIGH)
    return []


def effort_problem(model: str, effort: str) -> str:
    """Why `model` cannot run at `effort`, with what it takes; '' = it can."""
    levels = effort_levels(*split(model))
    if effort in levels:
        return ""
    return (f"effort '{effort}' is not one {model} takes"
            + (f" (it takes: {', '.join(levels)})" if levels else "; it has no effort setting, so leave --effort out"))


@dataclass(eq=False)
class _Row:
    """One model on its way into the menu."""
    id: str
    name: str
    effort: list
    price: Price | None
    family: str
    ver: tuple
    dated: bool

    def newest_first(self) -> tuple:
        return (not self.ver, tuple(-x for x in self.ver), self.dated, self.name)


def _main_rows(rows: list[_Row]) -> list[_Row]:
    """The newest model of each family of the newest generation; every row
    when there are no generations to sort by (a model server's own names)."""
    major = max((r.ver[0] for r in rows if r.ver and not r.dated), default=None)
    if major is None:
        return rows
    newest = [r for r in rows if r.ver and r.ver[0] == major]
    # A family that only extends another of the same generation is a variant of it
    # (gpt-luna-healthcare of gpt-luna, gpt-pro of gpt): it waits under More, as in
    # the providers' own apps.
    families = {r.family for r in newest}
    best: dict[str, _Row] = {}
    for r in newest:
        if r.dated or any(r.family.startswith(f + "-") for f in families):
            continue
        if r.family not in best or r.ver > best[r.family].ver:
            best[r.family] = r
    return list(best.values())


def menu(provider: str, models: list[str], names: dict | None = None,
         model_prices: dict | None = None, *, dated_twins: bool = False) -> list[dict]:
    """The models a person can pick, in menu order: each {id, name, group
    ("main" | "more"), effort, priced, recommended}. Main = the newest model of
    each family from the newest generation (the way the Claude and ChatGPT apps
    list them), most capable (dearest) first; More = everything else, newest
    first. Recommended: chosen first when a browser has no remembered model.
    A dated snapshot whose undated name is listed too ("gpt-5.5-2026-04-23"
    beside "gpt-5.5") is left out unless dated_twins: the launch menu read as
    every model twice; Settings' checkbox list keeps them, and "Other model…"
    still takes one."""
    names = names or {}
    listed = {full.removeprefix(provider + ":") for full in models}
    rows = []
    for full in models:
        bare = full.removeprefix(provider + ":")
        dated = bool(_DATED.search(bare))
        if not agent_capable(provider, bare) or (dated and not dated_twins and _DATED.sub("", bare) in listed):
            continue
        family, ver = _version(bare)
        rows.append(_Row(full, display_name(provider, bare, names.get(full, "") or names.get(bare, "")),
                         effort_levels(provider, bare), price_for(f"{provider}:{bare}", model_prices),
                         family, ver, dated))
    main = sorted(rows if provider == "local" else _main_rows(rows),
                  key=lambda r: (-(r.price.input if r.price else 0), *r.newest_first()))
    more = sorted((r for r in rows if r not in main), key=_Row.newest_first)
    pick = next((r for r in main if r.family.rsplit("-", 1)[-1] == RECOMMENDED_FAMILY.get(provider)),
                main[0] if main else None)
    return [{"id": r.id, "name": r.name, "group": group, "effort": r.effort, "priced": r.price is not None,
             "recommended": r is pick}
            for group, part in (("main", main), ("more", more)) for r in part]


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
MAX_SAID = 2000         # of a provider's message, before any pattern sees it: 8 MB once held a run for minutes
_KEYISH = re.compile(r"\b(sk|key|api)[-_][A-Za-z0-9_*.-]{6,}", re.IGNORECASE)
_BILLING_CODES = {"insufficient_quota", "billing_error", "billing_not_active", "billing_hard_limit_reached",
                  "api_key_spend_limit_exceeded"}
_BILLING_WORDS = re.compile(r"credit|quota|billing|payment|spend(ing)? limit", re.IGNORECASE)
_MODEL_WORDS = re.compile(r"model\b.{0,200}?(does not exist|not found|not supported)|not have access to (the )?model",
                          re.IGNORECASE)


def _no_credit(status: int | None, code: str, message: str) -> bool:
    return code in _BILLING_CODES or (status in (None, 400, 402, 403, 429) and bool(_BILLING_WORDS.search(message)))


def _said(text, limit: int) -> str:
    """The provider's words as one inert line, without keys or account ids."""
    text = _KEYISH.sub("[key hidden]", inert(" ".join(str(text or "")[:4 * limit].split())))
    return re.sub(r"\b(org|proj|req)[-_]\w{6,}", "[id hidden]", text)[:limit]


def refusal_detail(status: int, code: str = "", message: str = "") -> str:
    """The provider's own words for the run's journal. A self-hosted endpoint
    chooses its code as freely as its message (audit run 4)."""
    code = code if code in _BILLING_CODES else _said(code, 60)     # 'api_key_spend_limit_exceeded' is no key
    said = _said(message, 400)
    return f"HTTP {status}{f' {code}' if code else ''}{f': {said}' if said else ''}"


def passes_by_itself(status: int, code: str = "", message: str = "") -> bool:
    """Whether a refusal is worth waiting out: the key's speed limit, or trouble
    on the provider's side. Not an empty account, nor one request larger than
    the limit allows at all, nor a day's allowance used up: those stay."""
    if _no_credit(status, str(code or "").lower(), message) or re.search(r"request too large|per day|\b[TR]PD\b", message, re.IGNORECASE):
        return False
    return status in (429, 500, 502, 503, 504, 529)


def provider_problem(provider: str, status: int | None = None, code: str = "", message: str = "",
                     model: str = "") -> str:
    """One plain sentence for a provider's refusal, with what fixes it.
    `code` is the provider's error code or the Claude SDK's error kind
    (billing_error, authentication_failed, rate_limit, server_error, ...)."""
    p = PROVIDERS.get(provider)
    who = p.label if p else "The AI provider"
    code = str(code or "").lower()
    message = _KEYISH.sub("[key hidden]", inert(" ".join(str(message or "")[:MAX_SAID].split())))
    what = f"the model '{model}'" if model else "the chosen model"
    page = BILLING_PAGES.get(provider, "the provider's billing page")
    if "spend_limit" in code or re.search(r"spend(ing)? limit", message, re.IGNORECASE):
        where = "platform.openai.com → API keys (edit this key)" if provider == "openai" else page
        if code.startswith("api_key"):       # the key's own limit: the billing page shows credit left, and misleads
            return (f"{who} says this API key has reached the spending limit set for it. That is a limit on the key "
                    f"itself, so it stops even while the account has credit left. Whoever manages the account can raise "
                    f"it at {where}, then run again.")
        return (f"{who} says a spending limit set in the account has been reached, which can happen while there is "
                f"credit left. Whoever manages the account can raise it at {page}, then run again.")
    if _no_credit(status, code, message):
        return (f"{who} says the account behind this API key has no credit left (out of credits, or over "
                f"its spending limit). Add credit at {page}, then run again.")
    if code == "model_not_found" or status == 404 or _MODEL_WORDS.search(message):
        return (f"{who} does not offer {what} to this API key. Choose another model on the launch page "
                f"(the list shows what the key can use).")
    if status in (401, 403) or code in ("authentication_failed", "invalid_api_key", "authentication_error",
                                        "permission_error"):
        return (f"{who} refused the API key: it is wrong, revoked or expired. An admin enters a new one "
                f"in Settings → AI providers.")
    if status == 429 and re.search(r"per day|\b[TR]PD\b", message):
        return (f"{who} says this API key has used up what it may use of {what} in a day. Wait until it is free "
                f"again, choose another model, or raise the key's limits in the provider's account.")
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


def key_models(p: Provider, values: dict, *, relay: str, names: dict | None = None) -> list[str]:
    """list_models for one resolved set of provider settings (key, address)."""
    return list_models(p.name, api_key=values.get(p.key_env, ""),
                       base_url=values.get(p.base_url_env, "") if p.base_url_env else "",
                       relay=relay, names=names)


def list_models(provider: str, *, api_key: str = "", base_url: str = "",
                opener=urllib.request.urlopen, timeout: float = 15, relay: str = "",
                names: dict | None = None) -> list[str]:
    """The model ids the provider says this key can use, as Agenti names them
    (sorted). Raises RuntimeError with a plain reason on any failure. With
    `names`, fills it with the provider's own readable name of each model
    where it gives one (Anthropic's display_name)."""
    p = PROVIDERS.get(provider)
    if p is None:
        raise RuntimeError(f"unknown provider '{provider}' (one of {', '.join(PROVIDERS)})")
    url = (base_url or p.base_url).rstrip("/")
    if not url:
        raise RuntimeError(f"{p.label}: no address set ({p.base_url_env})")
    validate_base_url(url)
    headers = {"Accept": "application/json", "User-Agent": "agenti", **p.auth_headers(api_key)}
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
    out = []
    for m in data.get("data") or []:
        if not isinstance(m, dict) or not m.get("id"):
            continue
        i = str(m.get("id"))
        try:
            name = canonical(i if p.bare_ids else f"{p.name}:{i}")
        except ModelNameError:
            continue
        out.append(name)
        label = m.get("display_name")
        if names is not None and isinstance(label, str) and 0 < len(label) <= 80 and label.isprintable():
            names[name] = label
    return sorted(set(out))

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
import os
import re
import stat
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import NamedTuple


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
# Prices: USD per million tokens. Claude's spend is the Claude SDK's own
# figure; for the OpenAI-compatible engine a run's dollar budget is tokens x
# price. Agenti ships list prices (model-prices.json, refreshed each release)
# and, when root switched the daily price update on, keeps a newer copy that
# price_list.py downloaded and checked against Agenti's signing key
# (/var/lib/agenti/prices); the newer of the two wins, model by model. An
# admin's price (policy.model_prices) wins over both. A cloud model on none
# still runs (user's decision, 2026-12-17): its turn and time caps bound it,
# and its cost is reported as not tracked. A self-hosted model costs nothing.
#
# A price has a rate for input, for output and, as providers charge it, a
# lower one for CACHED input (what the model already read on an earlier step:
# most of an agent's input, since every step re-reads the run so far), plus
# higher rates for a long request when the provider has them.
# ---------------------------------------------------------------------------
_DATED = re.compile(r"-(\d{4}-\d{2}-\d{2}|\d{8})$")


class Price(NamedTuple):
    """USD per million tokens. `cached` None = the input price; `above` 0 =
    no long-request rates (else a request whose input exceeds it is charged
    at the long rates, all of it, as providers do)."""
    input: float
    output: float
    cached: float | None = None
    above: int = 0
    long_input: float = 0.0
    long_output: float = 0.0
    long_cached: float | None = None


UNPRICED_NOTE = ("not tracked: Agenti knows no price for this model, so the run was bounded by its turn "
                 "and time caps instead of the dollar budget (an admin can add a price in Settings → "
                 "Engagement → Advanced)")

# The price list's rules: the same in the publisher's tool
# (agenti-foss/model-prices, tools/prices.py). Keep them in step.
PRICE_LIST_FORMAT = 2
PRICE_LIST_PROVIDERS = ("openai", "anthropic")
_PRICE_META = {"format", "serial", "signed_at", "as_of", "about", "sources"}
_PRICE_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_PRICE = 10_000.0
_MAX_PRICED_MODELS = 2_000
PRICE_LIST_MAX_BYTES = 1_000_000


def _amount(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= _MAX_PRICE


def price_entry_problems(name: str, e) -> list[str]:
    where = f"{name}:"
    if not isinstance(e, dict):
        return [f"{where} a price is an object with 'in' and 'out'"]
    out = []
    unknown = set(e) - {"in", "out", "cached", "long"}
    if unknown:
        out.append(f"{where} unknown fields {sorted(unknown)}")
    for k in ("in", "out"):
        if not _amount(e.get(k)):
            out.append(f"{where} '{k}' must be a number from 0 to {_MAX_PRICE:g}")
    if "cached" in e and not (_amount(e["cached"]) and _amount(e.get("in")) and e["cached"] <= e["in"]):
        out.append(f"{where} 'cached' must be a number no higher than 'in'")
    if "long" in e:
        lg = e["long"]
        if not isinstance(lg, dict) or set(lg) - {"above", "in", "out", "cached"}:
            out.append(f"{where} 'long' takes 'above', 'in', 'out' and 'cached'")
        else:
            a = lg.get("above")
            if not (isinstance(a, int) and not isinstance(a, bool) and 1 <= a <= 100_000_000):
                out.append(f"{where} 'long.above' must be a whole number of tokens")
            for k in ("in", "out"):
                if not _amount(lg.get(k)):
                    out.append(f"{where} 'long.{k}' must be a number from 0 to {_MAX_PRICE:g}")
            if "cached" in lg and not (_amount(lg["cached"]) and _amount(lg.get("in")) and lg["cached"] <= lg["in"]):
                out.append(f"{where} 'long.cached' must be a number no higher than 'long.in'")
    return out


def price_list_problems(doc, *, signed: bool) -> list[str]:
    """Everything wrong with a price list ([] = good). `signed`: the fields
    the publisher's signing adds (format, serial, signed_at) must be there."""
    if not isinstance(doc, dict):
        return ["the list must be a JSON object"]
    out = []
    unknown = set(doc) - _PRICE_META - set(PRICE_LIST_PROVIDERS)
    if unknown:
        out.append(f"unknown top-level fields {sorted(unknown)}")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(doc.get("as_of", ""))):
        out.append("'as_of' must be a date, YYYY-MM-DD")
    if signed:
        if doc.get("format") != PRICE_LIST_FORMAT:
            out.append(f"'format' must be {PRICE_LIST_FORMAT}")
        if not (isinstance(doc.get("serial"), int) and not isinstance(doc.get("serial"), bool) and doc["serial"] > 0):
            out.append("'serial' must be a positive whole number")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", str(doc.get("signed_at", ""))):
            out.append("'signed_at' must be a UTC time, YYYY-MM-DDTHH:MM:SSZ")
    total = 0
    for p in PRICE_LIST_PROVIDERS:
        table = doc.get(p, {})
        if not isinstance(table, dict):
            out.append(f"'{p}' must be an object of model prices")
            continue
        total += len(table)
        for name, e in table.items():
            if not _PRICE_MODEL_ID.fullmatch(str(name)):
                out.append(f"{p}: {name!r} is not a model id")
            out += [f"{p}: {x}" for x in price_entry_problems(str(name), e)]
    if total > _MAX_PRICED_MODELS:
        out.append(f"{total} models: at most {_MAX_PRICED_MODELS}")
    return out


def _to_price(v) -> Price | None:
    """A list entry ({in, out, cached?, long?}) or an admin's [in, out]."""
    if isinstance(v, dict):
        if price_entry_problems("x", v):
            return None
        lg = v.get("long") or {}
        return Price(float(v["in"]), float(v["out"]),
                     float(v["cached"]) if "cached" in v else None,
                     int(lg.get("above", 0)), float(lg.get("in", 0.0)), float(lg.get("out", 0.0)),
                     float(lg["cached"]) if "cached" in lg else None)
    if isinstance(v, (list, tuple)) and len(v) == 2:
        try:
            pin, pout = float(v[0]), float(v[1])
        except (TypeError, ValueError):
            return None
        return Price(pin, pout) if pin >= 0 and pout >= 0 else None
    return None


def signed_price_list_path() -> Path:
    """Where price_list.py keeps the last verified download (root's, 0644)."""
    return Path(os.environ.get("AGENTI_STATE", "/var/lib/agenti")) / "prices" / "model-prices.json"


def _read_list(path: Path, *, signed: bool) -> dict | None:
    """A price list file, or None. The downloaded copy counts only as root
    (or this very account, in tests) left it, writable by nobody else: its
    signature was checked when it was written, by root."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > PRICE_LIST_MAX_BYTES:
            return None
        if signed and (st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022):
            return None
        with os.fdopen(fd, "rb") as f:
            fd = -1
            doc = json.loads(f.read(PRICE_LIST_MAX_BYTES + 1))
    except (OSError, ValueError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)
    return doc if not price_list_problems(doc, signed=signed) else None


_LISTS: dict = {"key": None, "prices": {}, "as_of": {}, "lists": []}


def price_lists() -> list[dict]:
    """The lists in force, oldest first: [{source: "shipped"|"signed",
    as_of, signed_at?, serial?}]."""
    _load_lists()
    return [dict(x) for x in _LISTS["lists"]]


def _load_lists() -> None:
    shipped = Path(__file__).resolve().parent / "model-prices.json"
    signed = signed_price_list_path()
    key = []
    for f in (shipped, signed):
        try:
            st = os.stat(f)
            key.append((st.st_mtime_ns, st.st_size, st.st_ino, st.st_mode, st.st_uid))
        except OSError:
            key.append(None)
    if _LISTS["key"] == key:
        return
    lists = []
    for path, source in ((shipped, "shipped"), (signed, "signed")):
        doc = _read_list(path, signed=source == "signed")
        if doc is not None:
            meta = {"source": source, "as_of": doc["as_of"]}
            if source == "signed":
                meta.update(signed_at=doc["signed_at"], serial=doc["serial"])
            lists.append((meta, doc))
    # The newer list wins, model by model; a tie goes to the signed download.
    lists.sort(key=lambda x: (x[0]["as_of"], x[0]["source"] == "signed"))
    prices: dict = {p: {} for p in PROVIDERS}
    as_of: dict = {p: {} for p in PROVIDERS}
    for meta, doc in lists:
        for p in PRICE_LIST_PROVIDERS:
            for name, e in (doc.get(p) or {}).items():
                price = _to_price(e)
                if price is not None and p in prices:
                    prices[p][name], as_of[p][name] = price, meta["as_of"]
    _LISTS.update(key=key, prices=prices, as_of=as_of, lists=[m for m, _ in lists])


def builtin_prices() -> dict:
    """{provider: {model id: Price}}: the shipped list and the signed download, merged."""
    _load_lists()
    return _LISTS["prices"]


def _list_entry(provider: str, model: str) -> tuple[Price, str] | None:
    """(price, the date of the list it came from), a dated id taking its family's."""
    _load_lists()
    for candidate in (model, _DATED.sub("", model)):
        found = _LISTS["prices"].get(provider, {}).get(candidate)
        if found:
            return found, _LISTS["as_of"][provider][candidate]
    return None


def _admin_price(name: str, model_prices: dict | None) -> Price | None:
    want = canonical(name)
    for k, v in (model_prices or {}).items():
        try:
            if canonical(k) == want:
                found = _to_price(v)
                if found:
                    return found
        except (ModelNameError, TypeError, ValueError):
            continue
    return None


def price_for(name: str, model_prices: dict | None) -> Price | None:
    """The model's price, or None when unknown: the admin's first, then
    Agenti's lists (a dated id takes its family's price)."""
    provider, model = split(name)
    if PROVIDERS[provider].free:
        return Price(0.0, 0.0)
    found = _admin_price(name, model_prices)
    if found:
        return found
    entry = _list_entry(provider, model)
    return entry[0] if entry else None


def price_source(name: str, model_prices: dict | None) -> str:
    """'free', 'admin', 'builtin' or 'none': where a model's price comes from."""
    provider, model = split(name)
    if PROVIDERS[provider].free:
        return "free"
    if _admin_price(name, model_prices):
        return "admin"
    return "builtin" if _list_entry(provider, model) else "none"


def price_basis(name: str, model_prices: dict | None) -> str:
    """Where a run's cost figure comes from, in words, for its report."""
    provider, model = split(name)
    if provider == "anthropic":
        # The Claude SDK reports Claude's cost itself; no price here changes it.
        return "Claude Code's own figure, at Anthropic's list prices"
    src = price_source(name, model_prices)
    if src == "free":
        return "self-hosted model: no charge"
    if src == "admin":
        return "your organization's price for this model (Settings → Engagement)"
    if src == "none":
        return UNPRICED_NOTE
    return f"{PROVIDERS[provider].label} list prices, from Agenti's price list of {_list_entry(provider, model)[1]}"


def _same(a: str, b: str) -> bool:
    try:
        return canonical(a) == canonical(b)
    except ModelNameError:
        return False


def cost_usd(price, prompt_tokens: int, completion_tokens: int, cached_tokens: int = 0) -> float:
    """What one request cost. `prompt_tokens` counts all input, `cached_tokens`
    the part of it the provider served from its cache (at the cached rate). A
    long request (input above the price's threshold) is charged at the long
    rates for all of it, as providers do."""
    price = price if isinstance(price, Price) else Price(*price)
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
EFFORT_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "xhigh": "Extra", "max": "Max"}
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
    chooser and a start refuses --effort). Claude: the effort parameter
    (Opus 4.5: low-high; Opus/Sonnet 4.6: + max; 4.7 and later, Sonnet 5,
    Haiku 5.5, Fable, Mythos: all five; Sonnet/Haiku 4.5: none). OpenAI:
    reasoning.effort on its reasoning models (GPT-5 and later, the o-series),
    xhigh from GPT-5.2."""
    family, ver = _version(model)
    if provider == "anthropic":
        if family in ("fable", "mythos"):
            return list(EFFORT_LEVELS)
        if not ver:
            return []
        if family == "opus":
            if ver >= (4, 7):
                return list(EFFORT_LEVELS)
            if ver >= (4, 6):
                return ["low", "medium", "high", "max"]
            return ["low", "medium", "high"] if ver >= (4, 5) else []
        if family == "sonnet":
            if ver >= (5,):
                return list(EFFORT_LEVELS)
            return ["low", "medium", "high", "max"] if ver >= (4, 6) else []
        if family == "haiku":
            return list(EFFORT_LEVELS) if ver >= (5,) else []
        return []
    if provider == "openai":
        if not ver or not (family.startswith("gpt") or family.startswith("o")):
            return []
        if family.startswith("gpt") and ver < (5,):
            return []
        levels = ["low", "medium", "high"]
        return levels + ["xhigh"] if family.startswith("gpt") and ver >= (5, 2) else levels
    return []


def menu(provider: str, models: list[str], names: dict | None = None,
         model_prices: dict | None = None, *, dated_twins: bool = False) -> list[dict]:
    """The models a person can pick, in menu order: each {id, name, group
    ("main" | "more"), effort, priced}. Main = the newest model of each family
    from the newest generation (the way the Claude and ChatGPT apps list
    them), most capable (dearest) first; More = everything else, newest first.
    A dated snapshot whose undated name is listed too ("gpt-5.5-2026-04-23"
    beside "gpt-5.5") is left out unless dated_twins: the launch menu read as
    every model twice; Settings' checkbox list keeps them, and "Other model…"
    still takes one."""
    names = names or {}
    rows = []
    listed = {(m.split(":", 1)[1] if m.startswith(provider + ":") else m) for m in models}
    for full in models:
        bare = full.split(":", 1)[1] if full.startswith(provider + ":") else full
        if not agent_capable(provider, bare):
            continue
        if not dated_twins and _DATED.search(bare) and _DATED.sub("", bare) in listed:
            continue
        family, ver = _version(bare)
        price = price_for(full if ":" in full or provider == "anthropic" else f"{provider}:{full}", model_prices) \
            if provider != "local" else (0.0, 0.0)
        rows.append({"id": full, "bare": bare, "family": family, "ver": ver, "dated": bool(_DATED.search(bare)),
                     "name": display_name(provider, bare, names.get(full, "") or names.get(bare, "")),
                     "effort": effort_levels(provider, bare), "price": price})
    newest_major = max((r["ver"][0] for r in rows if r["ver"] and not r["dated"]), default=None)
    # A family that only extends another of the same generation is a variant of it
    # (gpt-luna-healthcare of gpt-luna, gpt-pro of gpt): it waits under More, as in
    # the providers' own apps.
    families = {r["family"] for r in rows if r["ver"] and r["ver"][0] == newest_major}
    variant = {f for f in families if any(f != g and f.startswith(g + "-") for g in families)}
    best: dict = {}
    for r in rows:
        if r["dated"] or not r["ver"] or r["ver"][0] != newest_major or r["family"] in variant:
            continue
        if r["family"] not in best or r["ver"] > best[r["family"]]["ver"]:
            best[r["family"]] = r
    main = {id(r) for r in best.values()}
    if provider == "local" or newest_major is None:
        main = {id(r) for r in rows}          # a model server's own names: no generations to sort by
    out = []
    for r in rows:
        out.append({"id": r["id"], "name": r["name"], "group": "main" if id(r) in main else "more",
                    "effort": r["effort"], "priced": r["price"] is not None,
                    "recommended": False,
                    "_family": r["family"],
                    "_key": (0 if id(r) in main else 1, -(r["price"][0] if r["price"] else 0) if id(r) in main else 0,
                             0 if r["ver"] else 1, tuple(-x for x in r["ver"]), r["dated"], r["name"])})
    out.sort(key=lambda d: d["_key"])
    mains = [d for d in out if d["group"] == "main"]
    pick = next((d for d in mains if d["_family"].rsplit("-", 1)[-1] == RECOMMENDED_FAMILY.get(provider)), mains[0] if mains else None)
    if pick:
        pick["recommended"] = True           # chosen first when this browser has no remembered model
    for d in out:
        d.pop("_key")
        d.pop("_family")
    return out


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

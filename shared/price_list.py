#!/usr/bin/env python3
"""price_list.py — keep Agenti's model prices up to date (opt-in, root).

    agenti admin prices                 the state: lists in force, last check, unpriced models
    agenti admin prices --update        download and check the signed list now (root)

WHAT IT IS FOR. A run's cost, and the dollar budget that stops it, are worked
out from token counts the provider reports times the model's price. Agenti
ships the providers' list prices (model-prices.json, refreshed each release);
this keeps them current between releases, and tells admins when a model their
keys can use has no price at all (its runs are then held to turn and time
limits, their cost "not tracked").

OFF BY DEFAULT. A self-hosted security tool does not phone home unasked (as
update_check.py). Root switches the platform policy `price-update` on at a
terminal (`sudo agenti admin set-policy price-update on`); until then this
makes no network request at all. The API can read the state and ask for a
check now; it can never switch the policy.

WHAT HAPPENS ONCE A DAY (agenti-prices.timer, and --update):
  1. A plain GET of model-prices.signed from the agenti-foss/model-prices
     repository's "current" release on GitHub (no account, id, host name or
     version is sent; GitHub sees this machine's IP address). HTTPS only, also
     after redirects, at most 1 MB, 20 s.
  2. Its Ed25519 signature is checked with `openssl` against price-list.pub,
     shipped beside this file; then the list's rules
     (model_registry.price_list_problems); a list older than the one kept
     here (its serial) is refused, so an old signed list cannot be replayed.
  3. The verified JSON goes to /var/lib/agenti/prices/model-prices.json (root,
     0644, readable by runs and the API, which use the newer of it and the
     shipped list, model by model: model_registry.builtin_prices).
  4. With the organization's own provider keys unlocked, each provider is
     asked which models it offers (as `agenti models` does), and the allowed
     models without a price are noted for Settings → Platform.
The outcome goes to status.json beside it. A failed download keeps the list
this machine already had: prices never get worse than the shipped ones.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import model_registry as mr

URL = "https://github.com/agenti-foss/model-prices/releases/download/current/model-prices.signed"
POLICY = "price-update"
ENABLE_COMMAND = "sudo agenti admin set-policy price-update on"
DISABLE_COMMAND = "sudo agenti admin set-policy price-update off"
MAGIC = b"agenti-price-list 1"
TIMEOUT_S = 20
STALE_DAYS = 7
PUBKEY = Path(__file__).resolve().parent / "price-list.pub"


def store() -> Path:
    return mr.signed_price_list_path().parent


def _now_iso(t: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Download, signature, rules
# ---------------------------------------------------------------------------
class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError(f"refused a redirect away from HTTPS ({newurl[:80]})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str = URL) -> bytes:
    if not url.lower().startswith("https://"):
        raise ValueError("the price list is fetched over HTTPS only")
    opener = urllib.request.build_opener(_HttpsOnly)
    req = urllib.request.Request(url, headers={"User-Agent": "agenti"})
    with opener.open(req, timeout=TIMEOUT_S) as r:
        data = r.read(mr.PRICE_LIST_MAX_BYTES + 4096)
    if len(data) > mr.PRICE_LIST_MAX_BYTES + 2048:
        raise ValueError("the download is larger than a price list can be")
    return data


def unpack(blob: bytes) -> tuple[bytes, bytes]:
    head, _, rest = blob.partition(b"\n")
    sig64, _, payload = rest.partition(b"\n")
    if head != MAGIC or not sig64 or not payload:
        raise ValueError("the download is not a signed Agenti price list")
    try:
        return base64.b64decode(sig64, validate=True), payload
    except ValueError:
        raise ValueError("the price list's signature line is not base64") from None


def verify(blob: bytes, pub: Path | None = None) -> tuple[dict, bytes]:
    """(the list, its JSON bytes) once the signature and the rules hold."""
    pub = PUBKEY if pub is None else pub
    if not pub.is_file():
        raise ValueError(f"the signing key {pub} is missing: reinstall Agenti")
    sig, payload = unpack(blob)
    with tempfile.TemporaryDirectory(prefix="agenti-prices-") as td:
        d, s = Path(td) / "data", Path(td) / "sig"
        d.write_bytes(payload)
        s.write_bytes(sig)
        try:
            r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin",
                                "-in", str(d), "-sigfile", str(s)], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            raise ValueError(f"openssl could not check the signature ({e}): apt install openssl") from None
    if r.returncode != 0:
        raise ValueError("the price list's signature does not match Agenti's key: it was not published by "
                         "agenti-foss, or it was changed on the way. The list this machine has is kept")
    try:
        doc = json.loads(payload)
    except ValueError:
        raise ValueError("the signed price list is not valid JSON") from None
    bad = mr.price_list_problems(doc, signed=True)
    if bad:
        raise ValueError("the signed price list breaks Agenti's rules: " + "; ".join(bad[:3]))
    return doc, payload


def installed() -> dict | None:
    try:
        doc = json.loads(mr.signed_price_list_path().read_text())
    except (OSError, ValueError):
        return None
    return doc if not mr.price_list_problems(doc, signed=True) else None


def _write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def install(doc: dict, payload: bytes, blob: bytes) -> str:
    """'installed', 'current' (the same list) or raises (an older list)."""
    have = installed()
    if have is not None and doc["serial"] < have["serial"]:
        raise ValueError(f"the downloaded list (signed {doc['signed_at']}) is older than the one this machine "
                         f"has (signed {have['signed_at']}): refused, so an old list cannot be replayed")
    if have is not None and doc["serial"] == have["serial"]:
        return "current"
    d = store()
    d.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(d, 0o755)
    _write(d / "model-prices.signed", blob)
    _write(mr.signed_price_list_path(), payload)
    return "installed"


# ---------------------------------------------------------------------------
# Which allowed models have no price (the organization's own keys)
# ---------------------------------------------------------------------------
def check_models(root: Path) -> dict:
    """{"unpriced": {provider: [{"id", "name"}]}, "note": str|None, "errors": {provider: str}}."""
    import engagement_context as ec
    import paths
    import provider_settings
    try:
        values = provider_settings.settings(root, "", "")
    except (OSError, ValueError, RuntimeError) as e:
        return {"unpriced": {}, "errors": {}, "note": f"providers not checked: {e}"}
    record = root / "org" / ec.ORG_ENGAGEMENT_FILENAME
    try:
        policy = ec.resolve_policy(ec.read_record(record) if record.exists() else None)
    except (OSError, ValueError) as e:
        return {"unpriced": {}, "errors": {}, "note": f"providers not checked: the engagement could not be read ({e})"}
    unpriced, errors = {}, {}
    for p in mr.PROVIDERS.values():
        if p.free or not values.get(p.key_env) or mr.setup_problems(p, values):
            continue
        try:
            names: dict = {}
            models = mr.list_models(p.name, api_key=values.get(p.key_env, ""),
                                    base_url=values.get(p.base_url_env, "") if p.base_url_env else "",
                                    relay="http://" + paths.relay_addr(), names=names)
        except (OSError, RuntimeError, ValueError) as e:
            errors[p.name] = str(e)[:300]
            continue
        allowed = [m for m in models if mr.allowed(m, policy["allowed_models"])]
        menu = mr.menu(p.name, allowed, names, policy.get("model_prices"), dated_twins=False)
        missing = [{"id": m["id"], "name": m["name"]} for m in menu if not m["priced"]]
        if missing:
            unpriced[p.name] = missing
    return {"unpriced": unpriced, "errors": errors, "note": None}


# ---------------------------------------------------------------------------
# The state, and a check
# ---------------------------------------------------------------------------
def _read_status() -> dict:
    try:
        st = json.loads((store() / "status.json").read_text())
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError):
        return {}


def status(enabled: bool, *, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    last = _read_status()
    lists = mr.price_lists()
    signed = next((x for x in lists if x["source"] == "signed"), None)
    age_days = None
    if signed:
        try:
            age_days = (now - datetime.strptime(signed["signed_at"], "%Y-%m-%dT%H:%M:%SZ")
                        .replace(tzinfo=timezone.utc).timestamp()) / 86400
        except ValueError:
            age_days = None
    return {
        "enabled": enabled,
        "enable_command": ENABLE_COMMAND,
        "disable_command": DISABLE_COMMAND,
        "lists": lists,
        "newest_as_of": max((x["as_of"] for x in lists), default=None),
        "last_check": last.get("last_check"),
        "unpriced": last.get("unpriced") or {},
        "models_note": last.get("models_note"),
        "model_errors": last.get("model_errors") or {},
        # On, yet no signed list from the last week: downloads are failing,
        # or the publisher stopped. Admins are told; runs keep the last prices.
        "stale": bool(enabled and (age_days is None or age_days > STALE_DAYS)),
        "signed_age_days": None if age_days is None else round(age_days, 1),
    }


def update(root: Path, enabled: bool, *, fetcher=fetch, models=check_models, now: float | None = None) -> dict:
    if not enabled:
        return {**status(False), "outcome": "off"}
    t = time.time() if now is None else now
    check = {"at": _now_iso(t), "ok": False, "error": None, "result": None}
    try:
        blob = fetcher(URL)
        doc, payload = verify(blob)
        check["result"] = install(doc, payload, blob)
        check["ok"] = True
        check["list"] = {"as_of": doc["as_of"], "signed_at": doc["signed_at"], "serial": doc["serial"]}
    except urllib.error.HTTPError as e:
        check["error"] = f"GitHub answered {e.code} ({e.reason}) for the price list"[:300]
    except (OSError, ValueError) as e:
        check["error"] = str(getattr(e, "reason", None) or e)[:300]
    found = models(root)
    st = {"last_check": check, "unpriced": found["unpriced"], "models_note": found["note"],
          "model_errors": found["errors"]}
    d = store()
    d.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write(d / "status.json", (json.dumps(st, indent=1) + "\n").encode())
    return {**status(True, now=t), "outcome": "ok" if check["ok"] else "failed"}


def _lines(r: dict) -> list[str]:
    out = []
    if not r["enabled"]:
        out += ["The daily price update is off: Agenti uses the prices shipped with this release, and made no",
                "network request.", f"  turn it on:  {ENABLE_COMMAND}"]
    for x in r["lists"]:
        out.append(f"  {'downloaded, signed' if x['source'] == 'signed' else 'shipped with Agenti':<20} "
                   f"prices as of {x['as_of']}" + (f" (signed {x['signed_at']})" if x.get("signed_at") else ""))
    lc = r.get("last_check")
    if r["enabled"] and lc:
        out.append(f"  last check {lc['at']}: " + ("ok" if lc["ok"] else f"FAILED: {lc['error']}"))
    if r["stale"]:
        out.append(f"  ! no signed list from the last {STALE_DAYS} days: runs use the prices above, which may be out of date")
    for p, ms in (r.get("unpriced") or {}).items():
        out.append(f"  no price yet ({mr.PROVIDERS[p].label}): " + ", ".join(m["name"] for m in ms)
                   + " (their runs are held to turn and time limits; cost not tracked)")
    if r.get("models_note"):
        out.append(f"  {r['models_note']}")
    for p, e in (r.get("model_errors") or {}).items():
        out.append(f"  {p}: models not checked: {e}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description="Agenti's model price list: show it, or update it now.")
    ap.add_argument("--root", required=True)
    ap.add_argument("--enabled", action="store_true", help="the price-update policy is on (the CLI reads it)")
    ap.add_argument("--update", action="store_true", help="download and check the signed list now (root)")
    ap.add_argument("--quiet", action="store_true", help="print nothing but errors (the daily timer)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.update and os.geteuid() != 0:
        print("ERROR: updating the price list needs root: sudo agenti admin prices --update")
        return 1
    r = update(Path(a.root), a.enabled) if a.update else {**status(a.enabled), "outcome": None}
    if a.json:
        print(json.dumps(r))
    elif not a.quiet or r.get("outcome") == "failed":
        print("\n".join(_lines(r)))
    return 1 if r.get("outcome") == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())

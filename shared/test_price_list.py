#!/usr/bin/env python3
"""test_price_list.py — the daily model price update (price_list.py) and the
price lists model_registry uses. No network, no root; openssl for signatures.

    python3 shared/test_price_list.py

What matters: OFF by default and then NO request (a fetcher that fails the
test if called); only a list signed with the shipped key is used, never an
older one than the box has, never one others could have written; the newer
list wins model by model; cached input is charged at its own rate; a failed
download keeps the prices the box had.
"""
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
TMP = tempfile.TemporaryDirectory()
os.environ["AGENTI_STATE"] = str(Path(TMP.name) / "state")
import model_registry as mr  # noqa: E402
import price_list as pl  # noqa: E402

PASS = FAIL = 0


def check(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  [ OK ] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}\n         got  {got!r}\n         want {want!r}")


def boom(*_a, **_k):
    raise AssertionError("network was used while the price update is switched off")


def no_models(_root):
    return {"unpriced": {}, "errors": {}, "note": None}


work = Path(TMP.name)
KEY, PUB, OTHER, OTHER_PUB = work / "k.pem", work / "pub.pem", work / "o.pem", work / "o.pub"
for k, p in ((KEY, PUB), (OTHER, OTHER_PUB)):
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(k)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(k), "-pubout", "-out", str(p)], check=True, capture_output=True)
pl.PUBKEY = PUB


def signed(doc: dict, key: Path = KEY) -> bytes:
    payload = (json.dumps(doc, indent=1) + "\n").encode()
    data, sig = work / "data", work / "sig"
    data.write_bytes(payload)
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(data), "-out", str(sig)],
                   check=True, capture_output=True)
    import base64
    return pl.MAGIC + b"\n" + base64.b64encode(sig.read_bytes()) + b"\n" + payload


def a_list(serial: int, as_of: str, signed_at: str = "2026-12-22T05:17:00Z", **openai) -> dict:
    return {"format": 2, "serial": serial, "signed_at": signed_at, "as_of": as_of,
            "openai": openai or {"gpt-6.2-sol": {"in": 2.0, "out": 10.0, "cached": 0.1}}, "anthropic": {}}


# --- the rules ------------------------------------------------------------
shipped = json.loads((HERE / "model-prices.json").read_text())
check("the shipped list follows the rules", mr.price_list_problems(shipped, signed=False), [])
check("...and every shipped price reads as a price",
      all(mr._to_price(e) for p in mr.PRICE_LIST_PROVIDERS for e in shipped[p].values()), True)
check("a good signed list passes", mr.price_list_problems(a_list(5, "2026-12-22"), signed=True), [])
check("a cached rate above the input rate is refused",
      bool(mr.price_entry_problems("m", {"in": 1, "out": 2, "cached": 3})), True)
check("an unknown field is refused", bool(mr.price_entry_problems("m", {"in": 1, "out": 2, "free": True})), True)
check("a negative price is refused", bool(mr.price_entry_problems("m", {"in": -1, "out": 2})), True)
check("a model id with a slash is refused",
      bool(mr.price_list_problems(a_list(5, "2026-12-22", **{"../x": {"in": 1, "out": 1}}), signed=True)), True)
check("a signed list needs its serial", bool(mr.price_list_problems({**a_list(5, "2026-12-22"), "serial": 0}, signed=True)), True)

# --- cost -------------------------------------------------------------------
p = mr.Price(2.0, 10.0, 0.1, 272_000, 4.0, 15.0, 0.2)
check("cached input at its own rate", round(mr.cost_usd(p, 100_000, 2_000, 90_000), 6),
      round((10_000 * 2.0 + 90_000 * 0.1 + 2_000 * 10.0) / 1e6, 6))
check("no cached count: all input at the input rate", round(mr.cost_usd(p, 100_000, 2_000), 6), 0.22)
check("a long request at the long rates, its cached part too", round(mr.cost_usd(p, 300_000, 1_000, 200_000), 6),
      round((100_000 * 4.0 + 200_000 * 0.2 + 1_000 * 15.0) / 1e6, 6))
check("no cached rate: cached input costs the input rate", mr.cost_usd(mr.Price(1.0, 2.0), 1_000_000, 0, 500_000), 1.0)
check("a cached count above the input is held to it", mr.cost_usd(mr.Price(1.0, 2.0, 0.5), 1_000_000, 0, 9_000_000), 0.5)
check("an admin's [in, out] is a price", mr.price_for("openai:gpt-6.2-sol", {"openai:gpt-6.2-sol": [1, 2]})[:3],
      (1.0, 2.0, None))

# --- off by default: no request ------------------------------------------------
r = pl.update(work, False, fetcher=boom, models=boom)
check("off: no request, nothing checked", (r["outcome"], r["enabled"], r["last_check"]), ("off", False, None))
check("off: the shipped list is in force", [x["source"] for x in r["lists"]], ["shipped"])
check("off is not stale", r["stale"], False)

# --- a good download -------------------------------------------------------
newer = a_list(100, "2099-01-01", **{"gpt-6.2-sol": {"in": 3.0, "out": 12.0, "cached": 0.3},
                                     "gpt-new-model": {"in": 1.0, "out": 4.0}})
r = pl.update(work, True, fetcher=lambda url: signed(newer), models=no_models)
check("a signed list is installed", (r["outcome"], r["last_check"]["result"]), ("ok", "installed"))
check("...readable by runs and the API (0644, its folder 0755)",
      (oct(mr.signed_price_list_path().stat().st_mode & 0o777), oct(pl.store().stat().st_mode & 0o777)),
      ("0o644", "0o755"))
check("...and its newer prices win", mr.price_for("openai:gpt-6.2-sol", None)[:3], (3.0, 12.0, 0.3))
check("...a model only it has is priced", mr.price_for("openai:gpt-new-model", None)[:2], (1.0, 4.0))
check("...a model only the shipped list has keeps its price", mr.price_for("openai:gpt-6.1-sol", None) is not None, True)
check("...an admin's price still wins", mr.price_for("openai:gpt-6.2-sol", {"openai:gpt-6.2-sol": [1, 2]})[:2], (1.0, 2.0))
check("the report says where the price came from",
      mr.price_basis("openai:gpt-6.2-sol", None), "ChatGPT (OpenAI) list prices, from Agenti's price list of 2099-01-01")
check("...or that it is the organization's own",
      mr.price_basis("openai:gpt-6.2-sol", {"openai:gpt-6.2-sol": [1, 2]}).startswith("your organization's price"), True)
check("...and Claude's is Claude Code's own figure", "Claude Code" in mr.price_basis("sonnet", None), True)
check("the same list again is 'current'",
      pl.update(work, True, fetcher=lambda url: signed(newer), models=no_models)["last_check"]["result"], "current")

# --- what is refused, keeping the list the box has ---------------------------
def refused(name, blob, words):
    r = pl.update(work, True, fetcher=lambda url: blob, models=no_models)
    err = r["last_check"]["error"] or ""
    check(name, (r["outcome"], words in err, mr.price_for("openai:gpt-6.2-sol", None)[:2]), ("failed", True, (3.0, 12.0)))


refused("signed with another key", signed(a_list(200, "2099-02-01"), OTHER), "signature does not match")
tampered = signed(a_list(200, "2099-02-01")).replace(b'"in": 2.0', b'"in": 0.2')
refused("changed after signing", tampered, "signature does not match")
refused("an older signed list (a replay)", signed(a_list(50, "2099-03-01")), "older than the one this machine has")
refused("not a signed list at all", b"<html>404</html>", "not a signed Agenti price list")
refused("signed but against the rules", signed({**a_list(300, "2099-02-01"), "openai": {"m": {"in": -5, "out": 1}}}),
        "breaks Agenti's rules")


def offline(url):
    raise OSError("Network is unreachable")


r = pl.update(work, True, fetcher=offline, models=no_models)
check("a failed download is reported and keeps the prices",
      (r["outcome"], "unreachable" in r["last_check"]["error"], mr.price_for("openai:gpt-6.2-sol", None)[:2]),
      ("failed", True, (3.0, 12.0)))
def missing(url):
    raise urllib.error.HTTPError(url, 404, "Not Found", None, None)


check("an HTTP refusal says who answered what",
      pl.update(work, True, fetcher=missing, models=no_models)["last_check"]["error"],
      "GitHub answered 404 (Not Found) for the price list")
if os.geteuid() != 0:
    check("--update needs root", pl.main(["--root", str(work), "--enabled", "--update"]), 1)
check("showing the state needs nothing", pl.main(["--root", str(work), "--json"]), 0)

# --- a list writable by others is not used -------------------------------------
os.chmod(mr.signed_price_list_path(), 0o666)
check("a list others could write is ignored", mr.price_for("openai:gpt-new-model", None), None)
os.chmod(mr.signed_price_list_path(), 0o644)
check("...and used again once it is not", mr.price_for("openai:gpt-new-model", None)[:2], (1.0, 4.0))

# --- an older download never beats a newer shipped list --------------------------
os.environ["AGENTI_STATE"] = str(Path(TMP.name) / "state2")
old = a_list(10, "2000-01-01", "2000-01-01T00:00:00Z", **{"gpt-6.2-sol": {"in": 99.0, "out": 99.0}})
pl.update(work, True, fetcher=lambda url: signed(old), models=no_models)
check("a download older than the shipped list loses model by model",
      mr.price_for("openai:gpt-6.2-sol", None)[:2], tuple(float(x) for x in (shipped["openai"]["gpt-6.2-sol"]["in"],
                                                                             shipped["openai"]["gpt-6.2-sol"]["out"])))

# --- unpriced models and staleness ---------------------------------------------
def some_unpriced(_root):
    return {"unpriced": {"openai": [{"id": "openai:gpt-9", "name": "GPT-9"}]}, "errors": {}, "note": None}


r = pl.update(work, True, fetcher=offline, models=some_unpriced)
check("allowed models with no price are listed for admins", r["unpriced"], {"openai": [{"id": "openai:gpt-9", "name": "GPT-9"}]})
check("a signed list older than a week is stale", r["stale"], True)
check("...and the text says what that means",
      any("may be out of date" in line for line in pl._lines(r)) and any("GPT-9" in line for line in pl._lines(r)), True)

# --- HTTPS only -------------------------------------------------------------
try:
    pl.fetch("http://example.com/model-prices.signed")
    check("plain HTTP is refused", False, True)
except ValueError:
    check("plain HTTP is refused", True, True)

# --- the engine counts cached input ---------------------------------------------
import engine_openai as eo  # noqa: E402

chat = eo.ChatWire("s", []).parse({"choices": [{"message": {"content": "hi"}}],
                                   "usage": {"prompt_tokens": 1000, "completion_tokens": 10,
                                             "prompt_tokens_details": {"cached_tokens": 800}}})
resp = eo.ResponsesWire("s", []).parse({"output": [], "usage": {"input_tokens": 1000, "output_tokens": 10,
                                                                 "input_tokens_details": {"cached_tokens": 600}}})
check("Chat Completions: the cached part of the input is read", (chat.pin, chat.pcached), (1000, 800))
check("Responses: the cached part of the input is read", (resp.pin, resp.pcached), (1000, 600))
check("no usage details: nothing cached", eo.ChatWire("s", []).parse({"choices": [{}], "usage": {}}).pcached, 0)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

"""
site_security.py — what a website's own answers say about its security.

Every page the research agent fetches already arrives with the server's
security headers, its cookies' settings and its certificate. This reads them
from that answer: no extra request, no probing, no other program or service.
The judgement is code, not the model's, so the same site always gets the same
result; run_report.py shows it as the site's "Security checks".

    facts = {}                       # research-agent.py _http_get fills it
    checks(facts) -> {name: Check}

Bounds. It says what THIS visitor was sent: a page behind a login, or an old TLS
version the server would also accept, is not seen, and the report says so.
Cookie values are never kept, only names and settings. Everything a server
sends is text a stranger wrote: the report makes each value one inert line.

Standard library only.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

import redaction

GOOD, WEAK, BAD, NOTE = "good", "weak", "missing", "note"
WORDS = {GOOD: "OK", WEAK: "Could be better", BAD: "Missing", NOTE: "Note"}
_RANK = (GOOD, NOTE, WEAK, BAD)
HSTS_MIN_S = 180 * 86400            # half a year: what browsers' preload guidance calls short
CERT_SOON_DAYS = 14                 # automatic renewal is weeks earlier, so this near means it is stuck
MAX_HEADER_CHARS, MAX_COOKIES = 4000, 30
KEPT = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
        "server", "x-powered-by")


def worse(a: str, b: str) -> bool:
    """Is verdict `a` worse than `b`?"""
    return _RANK.index(a) > _RANK.index(b)


@dataclass
class Check:
    verdict: str
    detail: str
    meaning: str = ""


def read_answer(facts: dict, *, scheme: str, status: int, headers, sock=None, location: str = "") -> None:
    """Fill `facts` from one answer. `headers`: the http.client message; `sock`:
    the TLS socket it came over, its certificate already verified."""
    facts.update(scheme=scheme, status=status, location=location[:300])
    facts["html"] = "html" in (headers.get("Content-Type") or "").lower()
    # A header sent twice counts as both, joined as browsers read it.
    facts["headers"] = {k: ", ".join(headers.get_all(k) or [])[:MAX_HEADER_CHARS] for k in KEPT if headers.get(k)}
    facts["cookies"] = [_cookie(c) for c in (headers.get_all("Set-Cookie") or [])[:MAX_COOKIES]]
    if sock is not None:
        cert = sock.getpeercert() or {}
        facts["tls"] = sock.version() or ""
        facts["expires"] = _expiry(cert.get("notAfter"))
        facts["issuer"] = next((v for part in cert.get("issuer", ()) for k, v in part if k == "organizationName"), "")


def _cookie(raw: str) -> dict:
    """Its name and settings; never its value."""
    first, *rest = raw.split(";")
    flags = {p.strip().partition("=")[0].strip().lower() for p in rest}
    return {"name": redaction.redact(first.partition("=")[0].strip())[:60], "secure": "secure" in flags,
            "httponly": "httponly" in flags, "samesite": "samesite" in flags}


def _expiry(not_after) -> float | None:
    import ssl
    try:
        return float(ssl.cert_time_to_seconds(not_after))
    except (TypeError, ValueError):
        return None


def certificate_problem(error: BaseException) -> str:
    """Why a certificate was refused, in words; "" when that is not what failed."""
    import ssl
    if not isinstance(error, ssl.SSLCertVerificationError):
        return ""
    text = (getattr(error, "verify_message", "") or str(error)).lower()
    for sign, words in (("expired", "it has expired"), ("not yet valid", "it is not valid yet"),
                        ("mismatch", "it belongs to another name"), ("doesn't match", "it belongs to another name"),
                        ("not valid for", "it belongs to another name"),
                        ("self", "it is self-signed, so no browser trusts it"),
                        ("unable to get", "the server does not send the full chain, or its issuer is not trusted")):
        if sign in text:
            return words
    return "browsers would not trust it"


def checks(facts: dict, now: float | None = None) -> dict[str, Check]:
    """What one answer shows. A plain http:// answer says only whether it leads
    to https; page protections are read from an HTML page, not a redirect."""
    now = time.time() if now is None else now
    out: dict[str, Check] = {}
    if facts.get("cert_problem"):
        out["Certificate"] = Check(BAD, f"Not trusted: {facts['cert_problem']}",
                                   "Visitors get a full-page warning, and can't tell the real site from a fake one.")
        return out
    if "status" not in facts:
        return out
    headers, status = facts["headers"], facts["status"]
    if facts["scheme"] == "http":
        if 300 <= status < 400:
            safe = facts["location"].lower().startswith("https://")
            out["Plain HTTP"] = (Check(GOOD, "Sends visitors on to HTTPS") if safe else
                                 Check(WEAK, "Redirects, but not to HTTPS", "The visit can be read or changed on the way."))
        elif status < 400:
            out["Plain HTTP"] = Check(BAD, "Serves the page without encryption",
                                      "Anyone on the way can read or change what visitors see and type.")
        return out

    if facts.get("expires"):
        days = int((facts["expires"] - now) // 86400)
        detail = f"Valid, {days} days left" + (f", issued by {facts['issuer']}" if facts.get("issuer") else "")
        out["Certificate"] = (Check(GOOD, detail) if days >= CERT_SOON_DAYS else
                              Check(WEAK, detail, "It is about to expire; visitors then get a full-page warning."))
    if facts.get("tls"):
        old = facts["tls"] in ("TLSv1", "TLSv1.1", "SSLv3")
        out["Encryption"] = Check(WEAK if old else GOOD, f"{facts['tls'].replace('v', ' ', 1)} used for this visit",
                                  "An outdated version with known weaknesses." if old else "")
    out["Always HTTPS (HSTS)"] = _hsts(headers.get("strict-transport-security"))
    if cookies := facts["cookies"]:
        out["Cookies"] = _cookies(cookies)
    told = [headers[h] for h in ("server", "x-powered-by") if re.search(r"\d", headers.get(h, ""))]
    if told:
        out["Software versions"] = Check(WEAK, f"Announced: {'; '.join(told)}",
                                         "Tells an attacker which known problems to try.")
    if not (facts["html"] and 200 <= status < 300):
        return out

    csp = headers.get("content-security-policy", "")
    out["Script protection (CSP)"] = _csp(csp)
    framed = "frame-ancestors" in csp.lower() or headers.get("x-frame-options", "").strip().lower() in ("deny", "sameorigin")
    out["Framing (clickjacking)"] = Check(GOOD, "Other sites can't show this page inside theirs") if framed else Check(
        BAD, "Any site can show this page inside its own", "A fake page can trick visitors into clicking things here.")
    sniff = headers.get("x-content-type-options", "").strip().lower() == "nosniff"
    out["File type guessing"] = Check(GOOD, "Browsers are told not to guess") if sniff else Check(
        BAD, "No X-Content-Type-Options: nosniff", "A browser could run an uploaded file as a script.")
    return out


def _hsts(value: str | None) -> Check:
    risk = "On a hostile network, a visitor's first step can be kept on unencrypted HTTP."
    if not value:
        return Check(BAD, "No Strict-Transport-Security", risk)
    m = re.search(r"max-age\s*=\s*\"?(\d{1,12})", value, re.I)
    age = int(m.group(1)) if m else 0
    if age < HSTS_MIN_S:
        return Check(WEAK, f"Remembered for only {age // 86400} days", risk)
    return Check(GOOD, f"Remembered for {age // 86400} days" + (", subdomains too" if "includesubdomains" in value.lower() else ""))


def _csp(value: str) -> Check:
    if not value:
        return Check(BAD, "No Content-Security-Policy", "If an attacker gets a script into the page, nothing stops it running.")
    rules = {}
    for part in value.lower().split(";"):
        words = part.split()
        if words:
            rules.setdefault(words[0], words[1:])
    src = rules.get("script-src-elem") or rules.get("script-src") or rules.get("default-src")
    if src is None:
        return Check(WEAK, "Set, but it does not limit scripts", "An injected script would still run.")
    # A nonce or hash makes browsers ignore 'unsafe-inline'.
    strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in src)
    if ("'unsafe-inline'" in src and not strict) or "*" in src:
        return Check(WEAK, "Set, but it allows inline scripts or scripts from anywhere", "An injected script would still run.")
    return Check(GOOD, "Only approved scripts may run")


def _cookies(cookies: list[dict]) -> Check:
    lacking = []
    for c in cookies:
        gaps = [label for key, label in (("secure", "Secure"), ("httponly", "HttpOnly"), ("samesite", "SameSite")) if not c[key]]
        if gaps:
            lacking.append(f"{c['name']} (no {', '.join(gaps)})")
    if not lacking:
        return Check(GOOD, f"{len(cookies)} set, all protected")
    return Check(WEAK, "; ".join(lacking[:8]), "A cookie that keeps someone signed in could be read or sent where it shouldn't.")


def for_agent(found: dict[str, Check]) -> str:
    """The checks as the model gets them, beside the page."""
    if not found:
        return ""
    lines = [f"  {WORDS[c.verdict]}: {name}: {c.detail}" for name, c in found.items()]
    return ("\n\nAgenti's security checks of this site, from this answer (they go into the report by themselves; "
            "record a finding only for a real weakness, and put missing browser protections into ONE finding, "
            "usually Low or Info):\n" + "\n".join(lines))

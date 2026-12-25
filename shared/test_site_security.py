#!/usr/bin/env python3
"""test_site_security.py — what a website's own answers say about its security
(site_security.py), read for real over HTTPS from a local server, and how it
reaches the report and the agent. No internet, no root, no SDK."""
import email.message
import http.server
import importlib.util
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_report as rr  # noqa: E402
import site_security as ss  # noqa: E402

FAILS = []


def check(name, got, want=True):
    ok = got == want
    print(("  [ OK ] " if ok else "  [FAIL] ") + name + ("" if ok else f"\n         got  {got!r}\n         want {want!r}"))
    if not ok:
        FAILS.append(name)


NOW = 1_800_000_000


def judged(headers=(), *, scheme="https", status=200, location="", html=True, **more):
    m = email.message.Message()
    m["Content-Type"] = "text/html" if html else "text/plain"
    for k, v in headers:
        m[k] = v
    f = {}
    ss.read_answer(f, scheme=scheme, status=status, headers=m, location=location)
    f.update(more)
    return {n: (c.verdict, c.detail) for n, c in ss.checks(f, NOW).items()}


print("=== one answer, judged ===")
bare = judged()
check("nothing set: each protection is missing", {n: v for n, (v, _) in bare.items()},
      {"Always HTTPS (HSTS)": "missing", "Script protection (CSP)": "missing", "Framing (clickjacking)": "missing", "File type guessing": "missing"})
full = judged([("Strict-Transport-Security", "max-age=31536000; includeSubDomains"), ("X-Content-Type-Options", "nosniff"),
               ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("Set-Cookie", "sid=SECRETVALUE; Secure; HttpOnly; SameSite=Lax"),
               ("Server", "nginx")], expires=NOW + 60 * 86400, issuer="Let's Encrypt", tls="TLSv1.3")
check("all set: all good, a bare product name is no version", {v for v, _ in full.values()}, {"good"})
check("a cookie's value is never kept", "SECRETVALUE" in str(full), False)
for value, want in (("max-age=0", "weak"), ("max-age=86400", "weak"), ('max-age="31536000"', "good"), ("nonsense", "weak")):
    check(f"HSTS {value}", judged([("Strict-Transport-Security", value)])["Always HTTPS (HSTS)"][0], want)
for value, want in (("script-src 'self' 'unsafe-inline'", "weak"), ("script-src 'self' 'unsafe-inline' 'nonce-abc'", "good"), ("script-src *", "weak"),
                    ("img-src 'self'", "weak"), ("script-src 'none'", "good"), ("default-src 'self'; script-src *", "weak")):
    check(f"CSP {value}", judged([("Content-Security-Policy", value)])["Script protection (CSP)"][0], want)
check("X-Frame-Options alone protects from framing", judged([("X-Frame-Options", "SAMEORIGIN")])["Framing (clickjacking)"][0], "good")
check("an unprotected cookie is named, with what it lacks", judged([("Set-Cookie", "sid=1; Secure")])["Cookies"], ("weak", "sid (no HttpOnly, SameSite)"))
check("a version number is told", judged([("Server", "Apache/2.2.8"), ("X-Powered-By", "PHP/5.2")])["Software versions"][1], "Announced: Apache/2.2.8; PHP/5.2")
check("a certificate about to expire", judged(expires=NOW + 5 * 86400)["Certificate"], ("weak", "Valid, 5 days left"))
check("an old TLS version", judged(tls="TLSv1.1")["Encryption"][0], "weak")
check("page protections are not judged on a redirect, an error or a file",
      ["Script protection (CSP)" in judged(**k) for k in ({"status": 301}, {"status": 404}, {"html": False})], [False] * 3)
check("http that leads to https", judged(scheme="http", status=301, location="https://example.com/"), {"Plain HTTP": ("good", "Sends visitors on to HTTPS")})
check("http that leads to http", judged(scheme="http", status=302, location="http://www.example.com/")["Plain HTTP"][0], "weak")
check("http that serves the page", judged(scheme="http")["Plain HTTP"][0], "missing")
check("no answer, no checks", ss.checks({}), {})

print("\n=== a real answer, through the agent's own fetch ===")
tmp = Path(tempfile.mkdtemp())
os.environ["AGENTI_ROOT"] = str(tmp)
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp / "k.pem", "-out", tmp / "c.pem", "-days", "30",
                "-subj", "/O=Test CA/CN=example.com", "-addext", "subjectAltName=DNS:example.com"], check=True, capture_output=True)
spec = importlib.util.spec_from_file_location("research_agent_mod", HERE.parent / "research-agent" / "research-agent.py")
ra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ra)


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Strict")
        self.send_header("Set-Cookie", "b=2")
        self.send_header("X-Powered-By", "x/1 **Critical 9.8** | [a](http://evil.example)")
        self.end_headers()
        self.wfile.write(b"<title>Hi</title>hello")

    def log_message(self, *a):
        pass


srv = http.server.HTTPServer(("127.0.0.1", 0), H)
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.minimum_version = ssl.TLSVersion.TLSv1_2
sctx.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = f"https://example.com:{srv.server_port}/"
import ipaddress  # noqa: E402
_pin = ra.network_policy.pin_host
ra.network_policy.pin_host = lambda host, **kw: _pin(host, resolver=lambda h: [ipaddress.ip_address("203.0.113.7")], **kw)
ra.CLIENT_NETWORKS[:] = [ipaddress.ip_network("203.0.113.0/24")]
_in, _out = ra._http_get("https://news.example.org/", outside=True)[1], ra._http_get("https://news.example.org/x", timeout=1)[1]
check("a name that leads into the engagement's own networks is no outside site (audit run 4)", "belongs to the engagement" in _in, True)
check("...the target's own pages may sit there", "belongs to the engagement" in str(_out), False)
ra.network_policy.pin_host = lambda host, deny_networks=(): (True, "", "127.0.0.1")       # the test server, not the internet
facts = {}
result, err = ra._http_get(url, facts=facts)
check("a certificate nobody vouches for: refused, in words", (result, "not trusted" in err, facts["cert_problem"]), (None, True, "it is self-signed, so no browser trusts it"))
check("...and that is the check", ss.checks(facts)["Certificate"].verdict, "missing")
_real = ra.network_policy.PinnedHTTPSConnection
ra.network_policy.PinnedHTTPSConnection = lambda *a, **k: _real(*a, context=ssl.create_default_context(cafile=tmp / "c.pem"), **k)
facts = {}
result, err = ra._http_get(url, facts=facts)
check("a trusted one: the page and its facts come from the one request", (err, result["status"], facts["tls"], facts["issuer"]), (None, 200, "TLSv1.3", "Test CA"))
rr.RECORDS = rr.Records()
told = rr.absorb_site("example.com", facts)
check("the agent is told, once", ("b (no Secure, HttpOnly, SameSite)" in told, rr.absorb_site("example.com", facts)), (True, ""))
text = "\n".join(rr._devices(rr.RECORDS))
row = next(ln for ln in text.split("\n") if ln.startswith("| Software versions"))
check("the report's table", ("**Security checks:**" in text, "| Always HTTPS (HSTS) | OK | Remembered for 365 days | — |" in text), (True, True))
check("a header cannot draw a label, a link or a column", ("**" in row, "](" in row, row.count("|") - row.count("\\|")), (False, False, 5))
again = rr.Records()
rr.RECORDS.path = tmp / "records.json"
rr.RECORDS.save()
again.path = tmp
again.open(tmp, resumed=True)
check("a resumed run keeps them", again.devices["example.com"].checks, rr.RECORDS.devices["example.com"].checks)
check("a broken answer never fails a fetch", rr.absorb_site("example.com", {"status": 200}), "")
check("...nor does one with no site", rr.absorb_site("", types.SimpleNamespace()), "")
srv.shutdown()

print()
if FAILS:
    sys.exit(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
print("all passed")

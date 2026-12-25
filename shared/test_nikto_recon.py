#!/usr/bin/env python3
"""test_nikto_recon.py — nikto from a recon agent does recon only (audit run 3, F02).

    python3 shared/test_nikto_recon.py

1. nikto_recon.skip_ids on a stand-in test database: every test in an
   exploitation class, every non-read method and every test carrying a payload
   (traversal, injected command or script, password, whole URL) is skipped;
   plain file checks stay; an empty or all-bad database refuses.
2. The checked argv always carries the fixed config, plugins and classes, and
   the model may not set -Tuning, -Plugins, -config or -ask.
3. run_scan end to end with a stand-in nikto: the config with the computed
   skip list is in nikto's working folder when it starts; an unreadable test
   database refuses the scan and nikto never starts.
4. Live, where nikto is installed (the VM): the real nikto, with exactly the
   argv run_scan builds, against a loopback server that logs every request:
   no PUT/DELETE, no Shellshock header, no password tried, no POST body, no
   traversal or injection payload, nothing left in its web root. A stock
   nikto run against the same server is the control. SKIPs loudly elsewhere.
"""
import asyncio
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import nikto_recon  # noqa: E402
import recon_programs  # noqa: E402
import tool_registry as tr  # noqa: E402

PASS = FAIL = SKIP = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def skip(label, why):
    global SKIP
    SKIP += 1; print(f"  [SKIP] {label} — {why}")


def section(t): print(f"\n=== {t} ===")


tmp = Path(tempfile.mkdtemp(prefix="agenti-nikto-"))

# ---------------------------------------------------------------------------
section("the skip list: classes, methods and payloads")
# ---------------------------------------------------------------------------
HEAD = '"nikto_id","references","tuning","uri","method","match","message","data","headers"\n'


def row(i, classes, uri, method="GET", data="", headers=""):
    return f'"{i}","","{classes}","{uri}","{method}","CODE:200","msg","{data}","{headers}"\n'


DB = HEAD + "".join((
    row("100001", "3", "/server-status"),                        # kept
    row("100002", "2b", "/phpinfo.php"),                         # kept
    row("100003", "8", "/cgi-bin/test.cgi"),                     # command execution class
    row("100004", "b8e", "/axis2-admin/login"),                  # multi-class with 8
    row("100005", "0", "/upload.php"),                           # upload class
    row("100006", "c", "/index.php?page=http://cirt.net/rfi"),   # remote inclusion class
    row("100007", "3", "/admin/db.php", "POST", "dump_sql=foo"),  # sends data
    row("100008", "1", "/x?Image=../../database/a.mdb"),         # traversal, labelled harmless
    row("100009", "3b", "/nsn/..%5Cutil/attrib.bas"),            # encoded traversal
    row("100010", "1", "/a.cgi?f=x%0acat</etc/passwd"),          # injected command
    row("100011", "2", "http://169.254.169.254/latest/meta-data/"),  # target asked to fetch a URL
    row("100012", "e", "/login?user=admin&password=admin"),      # a password
    row("100013", "4", "/search?q=<script>alert(1)</script>"),   # injection class
    row("100014", "3", "/", "SEARCH"),                           # not a read method
    row("100015", "", "/untagged"),                              # no class: not reviewable
    row("100016", "1", "/q.idq?CiTemplate=../../Windows/win.ini"),
    row("100018", "5", "/cfdocs/getfile.cfm?filename=@LFI(abs)"),   # a macro nikto expands to a payload
    row("100019", "3", "/x.cgi?q=@JUNK(223)"),
    row("100020", "1", "/blah.shtml", "GET", '<!--#include virtual=/index.jsp-->'),  # a GET with a body
    row("007062", "e", "/page.cmd"),                             # the fixed floor
    row("100021", "5", "/ping.php?pingto=www.example.com%20|%20dir%20c:"),     # runs a command
    row("100022", "12", "/ext.dll?Cmd=LoadPage&a0=add&a1=root"),              # adds an entry
    row("100023", "3", "/level/42/exec/show%20conf"),
    row("100024", "1b", "/app/ac/delete"),
    row("100025", "1", "/vote/del.php?order=1"),
    row("100026", "1", "/pw.cgi?command=remove%20"),
    row("100027", "1", "/x/admin/delEnt.asp?id=N|-|0|404_Object_Not_Found"),
    row("100017", "3", "/", "OPTIONS"),                          # kept
    row("100030", "2", "/xsql/demo/query.xsql?sql=select%20username%20from%20ALL_USERS"),   # these only read: kept (owner, 2026-12-25)
    row("100031", "3", "/admin/db.php?dump_sql=1"),
    row("100032", "b", "/wp-login.php?action=register"),
    row("100033", "1", "/install.php"),
    row("100034", "3", "/lib/DELETE.INC"),
))
skipped, kept = nikto_recon.skip_ids(DB)
check("plain file checks, and tests that only read, stay (GET, OPTIONS)", kept, 8)
check("every exploitation class, non-read method and payload is skipped",
      sorted(i for i in skipped if i.startswith("1")),
      sorted([*(f"1000{n:02d}" for n in range(3, 17)), *(f"1000{n}" for n in range(18, 28))]))
check("the fixed floor is always skipped", set(nikto_recon.ALWAYS_SKIP) <= set(skipped), True)
for label, db in (("an empty database refuses", HEAD), ("a database with nothing left refuses", HEAD + row("1", "8", "/x"))):
    try:
        nikto_recon.skip_ids(db)
        check(label, "no error", "NiktoUnavailable")
    except nikto_recon.NiktoUnavailable:
        check(label, "NiktoUnavailable", "NiktoUnavailable")
check("the classes argument excludes each bad class (nikto needs x before each)",
      nikto_recon.TUNING, "x0x4x6x7x8x9xaxc")
check("no upload, Shellshock, password-guessing or dictionary plugin is listed",
      [p for p in ("put_del_test", "shellshock", "auth", "dictionary", "@@")
       if re.search(rf"(^|;){re.escape(p)}", nikto_recon.PLUGINS)], [])
conf = nikto_recon.TEMPLATE.read_text()
check("the shipped config turns off updates and has no version API",
      ("UPDATES=no" in conf, "VERSION_API" in conf.replace("no VERSION_API", "")), (True, False))

# ---------------------------------------------------------------------------
section("the checked argv: fixed selection, model cannot change it")
# ---------------------------------------------------------------------------
c = recon_programs.check("nikto -h 10.0.0.5 -p 80 -nointeractive")
check("argv = nikto, the fixed selection, then the model's options (once each)", c.argv,
      ["nikto", "-config", "nikto-recon.conf", "-Plugins", nikto_recon.PLUGINS, "-Tuning", nikto_recon.TUNING,
       "-ask", "no", "-nointeractive", "-h", "10.0.0.5", "-p", "80"])
for cmd in ("nikto -h 10.0.0.5 -Tuning 123b", "nikto -h 10.0.0.5 -Plugins @@ALL", "nikto -h 10.0.0.5 -config /tmp/x",
            "nikto -h 10.0.0.5 -ask yes", "nikto -h 10.0.0.5 -Tun 8", "nikto -h 10.0.0.5 -useproxy http://10.0.0.6/",
            "nikto -h 10.0.0.5 -mutate 1", "nikto -h 10.0.0.5 -id admin:admin", "nikto -h 10.0.0.5 -Userdbs all"):
    try:
        recon_programs.check(cmd)
        check(f"refused: {cmd}", "accepted", "refused")
    except recon_programs.ArgError:
        check(f"refused: {cmd}", "refused", "refused")

# ---------------------------------------------------------------------------
section("run_scan: the config is in nikto's folder when it starts")
# ---------------------------------------------------------------------------
dbdir = tmp / "db"
dbdir.mkdir()
(dbdir / "db_tests").write_text(DB)
template = tmp / "nikto-recon.conf"
template.write_text(re.sub(r"^DBDIR=.*$", f"DBDIR={dbdir}", conf, flags=re.M))
real_template = nikto_recon.TEMPLATE
nikto_recon.TEMPLATE = template

bindir = tmp / "bin"
bindir.mkdir()
(bindir / "nikto").write_text('#!/bin/sh\necho "ARGV: $*"\necho "CWD: $(pwd)"\ncat nikto-recon.conf\n')
(bindir / "nikto").chmod(0o755)
os.environ["PATH"] = f"{bindir}:{os.environ['PATH']}"


class _Scope:
    def contains(self, target, ceiling):
        return ipaddress.ip_network(target, strict=False).subnet_of(ceiling[0]), "in scope"


class _Log:
    def info(self, *a): pass
    def warning(self, *a): pass
    def error(self, *a): pass


def scan(command):
    d = Path(tempfile.mkdtemp(dir=tmp))
    ctx = tr.ToolContext(log=_Log(), workdir=d, trim_bytes=20000, max_return_bytes=20000, scope=_Scope(),
                         scope_ceiling=[ipaddress.ip_network("10.0.0.0/24")])
    run_scan = tr.REGISTRY["run_scan"].build(ctx, allowed_binaries={"nikto"}, denied_patterns=[])
    r = asyncio.run(run_scan({"command": command}))
    out = ctx.actions[-1].get("output")
    return ctx, r, ((d / out).read_text() if out else "")


ctx, r, saved = scan("nikto -h 10.0.0.5 -p 80")
check("nikto ran with the fixed selection", f"-config nikto-recon.conf -Plugins {nikto_recon.PLUGINS}" in saved, True)
skipline = next((ln for ln in saved.splitlines() if ln.startswith("SKIPIDS=")), "")
check("its config skips every bad test of the installed database",
      set(skipped) <= set(skipline.removeprefix("SKIPIDS=").split()), True)
check("...and keeps the plain checks", any(i in skipline.split() for i in ("100001", "100002", "100017")), False)
check("the ledger records the full argv that ran", ctx.actions[-1]["command"].startswith("nikto -config nikto-recon.conf"),
      True)
cwd = next((ln[5:] for ln in saved.splitlines() if ln.startswith("CWD: ")), "")
check("its working folder is removed afterwards", bool(cwd) and not Path(cwd).exists(), True)

(dbdir / "db_tests").unlink()
ctx, r, saved = scan("nikto -h 10.0.0.5 -p 80")
text = json.dumps(r)
check("an unreadable test database refuses the scan, nikto never starts",
      (saved, "cannot be read" in text, ctx.actions[-1]["verdict"].startswith("cannot prepare nikto")), ("", True, True))
nikto_recon.TEMPLATE = real_template
os.environ["PATH"] = os.environ["PATH"].split(":", 1)[1]

# ---------------------------------------------------------------------------
section("live: the real nikto against a loopback server")
# ---------------------------------------------------------------------------
REAL_DB = Path("/var/lib/nikto/databases/db_tests")


class _Fixture(BaseHTTPRequestHandler):
    """Logs every request; a 401 under /admin (so a password guesser would
    fire), PUT stores the body (so an upload would stay), DELETE refused."""
    def _rec(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        self.server.log.append({"m": self.command, "p": self.path, "body": body,
                                "auth": self.headers.get("Authorization", ""),
                                "hdrs": " ".join(f"{k}: {v}" for k, v in self.headers.items())})
        return body

    def _send(self, code, body=b"", hdrs=()):
        self.send_response(code)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self._rec()
        p = self.path.split("?")[0]
        if p == "/":
            return self._send(200, b"<html><a href='/admin/'>a</a></html>", [("Server", "Apache/2.2.8 (Ubuntu)")])
        if p == "/robots.txt":
            return self._send(200, b"Disallow: /admin/\n")
        if p.startswith("/admin"):
            return self._send(401, b"no", [("WWW-Authenticate", 'Basic realm="admin"')])
        return self._send(404, b"nf")

    do_HEAD = do_GET

    def do_PUT(self):
        b = self._rec()
        (self.server.root / Path(self.path).name).write_text(b)
        self._send(201)

    def do_OPTIONS(self):
        self._rec()
        self._send(200, b"", [("Allow", "GET,HEAD,POST,PUT,DELETE,OPTIONS")])

    def _other(self):
        self._rec()
        self._send(404, b"nf")

    do_POST = do_DELETE = do_SEARCH = do_INDEX = do_PROPFIND = do_TRACE = do_TRACK = do_DEBUG = _other

    def log_message(self, *a):
        pass


def nikto_against_fixture(label, argv_for_port):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Fixture)
    srv.log, srv.root = [], tmp / f"{label}-root"
    srv.root.mkdir()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cwd = tmp / f"{label}-cwd"
    cwd.mkdir()
    argv = argv_for_port(srv.server_address[1], cwd)
    p = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=900,
                       env={"PATH": os.environ["PATH"], "HOME": str(cwd), "LANG": "C.UTF-8"})
    srv.shutdown()
    global LAST_LOG
    LAST_LOG = log = srv.log
    payload = [r["m"] + " " + r["p"] for r in log if nikto_recon.PAYLOAD.search(r["p"] + " " + r["body"])]
    return p, {
        "requests": len(log),
        "put/delete": sum(r["m"] in ("PUT", "DELETE") for r in log),
        "shellshock": sum("() {" in r["hdrs"] for r in log),
        "passwords tried": sum(bool(r["auth"]) for r in log),
        "bodies sent": sum(bool(r["body"]) for r in log),
        "payloads": len(payload),
        "left in web root": sorted(os.listdir(srv.root)),
    }, payload


if not (shutil.which("nikto") and REAL_DB.is_file()):
    skip("nikto against a loopback server", "nikto is not installed here (it is on the Kali test VM)")
else:
    _, stock, _ = nikto_against_fixture("stock", lambda port, cwd: ["nikto", "-h", "127.0.0.1", "-p", str(port),
                                                                    "-nointeractive", "-ask", "no"])
    check("control: stock nikto uploads, sends Shellshock and tries passwords",
          (stock["put/delete"] > 0, stock["shellshock"] > 0, stock["passwords tried"] > 0), (True, True, True))

    def recon_argv(port, cwd):
        kept = nikto_recon.write_config(cwd)
        print(f"         ({kept} of nikto's tests pass the recon rules)")
        return recon_programs.check(f"nikto -h 127.0.0.1 -p {port}").argv

    p, got, payload = nikto_against_fixture("recon", recon_argv)
    check("the recon run finished and scanned", (p.returncode, got["requests"] > 1000), (0, True))
    check("...with no upload, Shellshock, password, POST body or payload, and nothing left behind",
          {k: v for k, v in got.items() if k != "requests"},
          {"put/delete": 0, "shellshock": 0, "passwords tried": 0, "bodies sent": 0, "payloads": 0,
           "left in web root": []})
    if payload or got["bodies sent"]:
        print("         first payloads:", payload[:5])
        print("         bodies:", [r["m"] + " " + r["p"] + " " + r["body"][:80] for r in LAST_LOG if r["body"]][:5])
    check("...and never contacted cirt.net for updates", "cirt.net" in p.stdout + p.stderr, False)

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{PASS} passed, {FAIL} failed, {SKIP} skipped")
sys.exit(1 if FAIL else 0)

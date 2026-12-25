#!/usr/bin/env python3
"""test_secret_leaks.py — secrets and client credentials stay where they belong
(audit run 3: F09, N09, F03, F20, F68).

    python3 shared/test_secret_leaks.py

  * F09  the analysis sandbox's own process (bubblewrap, its pid 1) holds no
         provider key: a program inside cannot read one from /proc/1/environ.
  * N09  every program a run starts (run_scan's scanners, trafficmon's
         tcpdump/zeek/suricata/tshark) gets an allow-listed environment, and
         the run unit writes no crash dump (LimitCORE=0).
  * F03  trafficmon's Suricata and Zeek output reaches the evidence folder
         only through an allow-list: no FTP PASS value, no SMTP/SNMP event,
         no payload attached to an alert, no raw suricata.log/stats.log.
  * F20  request URIs in the evidence keep the page and the parameter NAMES,
         never a query value, a user:password@ or a token-like path part.
  * F68  capture_host never leaves a pcap the engagement does not allow,
         whatever ends the call (cancelled, tshark failing).

Live parts use the real bubblewrap, Suricata and tshark when installed, and
say SKIP loudly when not; every other check runs everywhere.
"""
import asyncio
import importlib.util
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
_fake_sdk = types.ModuleType("claude_agent_sdk")
_fake_sdk.tool = lambda name, desc, schema: (lambda fn: fn)
sys.modules.setdefault("claude_agent_sdk", _fake_sdk)

import run_secrets  # noqa: E402
import sandbox  # noqa: E402
import tool_registry as tr  # noqa: E402

PASS = FAIL = SKIP = 0
KEY = "sk-test-000-FAKE-leak"            # a dummy value, never a real key
SECRET_VARS = {"ANTHROPIC_API_KEY": KEY, "OPENAI_API_KEY": KEY + "-oa", "LOCAL_LLM_API_KEY": KEY + "-ll",
               "AGENTI_RELAY": "127.0.0.1:9", "PYTHONPATH": "/usr/lib/agenti", "LD_PRELOAD": "/x.so"}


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


tmp = Path(tempfile.mkdtemp(prefix="agenti-secret-leaks-"))
os.environ.update(SECRET_VARS)            # this process now looks like a run holding keys

# ---------------------------------------------------------------------------
section("N09: a run's child gets an allow-listed environment")
# ---------------------------------------------------------------------------
env = run_secrets.child_env("/tmp/h", {"PATH": "/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C", "TZ": "UTC",
                                       "HOME": "/slot", **SECRET_VARS})
check("no key, relay address, PYTHONPATH or LD_* reaches a child",
      sorted(k for k in env if k in SECRET_VARS), [])
check("PATH, locale and time zone are kept; HOME is the caller's",
      (env.get("PATH"), env.get("LANG"), env.get("LC_ALL"), env.get("TZ"), env.get("HOME")),
      ("/usr/bin", "C.UTF-8", "C", "UTC", "/tmp/h"))
check("a missing PATH gets the standard one (programs are still found)",
      "/usr/bin" in run_secrets.child_env(None, {}).get("PATH", ""), True)

# run_scan, end to end, with a stand-in program that prints its environment.
import ipaddress  # noqa: E402
import recon_programs  # noqa: E402

bindir = tmp / "bin"
bindir.mkdir()
(bindir / "envdump").write_text("#!/bin/sh\nenv\n")
(bindir / "envdump").chmod(0o755)
os.environ["PATH"] = f"{bindir}:{os.environ['PATH']}"
recon_programs.PROGRAMS["envdump"] = recon_programs.Program("envdump", {}, positional="targets", min_positional=0)


class _Scope:
    def contains(self, target, ceiling):
        return ipaddress.ip_network(target, strict=False).subnet_of(ceiling[0]), "in scope"


class _Log:
    def info(self, *a): pass
    def warning(self, *a): pass
    def error(self, *a): pass


def _ctx():
    d = Path(tempfile.mkdtemp(dir=tmp))
    return tr.ToolContext(log=_Log(), workdir=d, trim_bytes=4000, max_return_bytes=4000, scope=_Scope(),
                          scope_ceiling=[ipaddress.ip_network("10.0.0.0/24")])


ctx = _ctx()
run_scan = tr.REGISTRY["run_scan"].build(ctx, allowed_binaries={"envdump"}, denied_patterns=[])
r = asyncio.run(run_scan({"command": "envdump 10.0.0.5"}))
saved = (ctx.workdir / ctx.actions[-1]["output"]).read_text() if ctx.actions[-1].get("output") else ""
check("run_scan ran the stand-in scanner", "PATH=" in saved, True)
check("...which saw no provider key, relay or PYTHONPATH",
      [k for k in SECRET_VARS if f"{k}=" in saved], [])
check("...and its HOME is its own empty folder", "HOME=/" in saved and "run_scan-" in saved, True)

unit = (HERE / "agenti-instance@.service").read_text()
check("the run unit writes no crash dump (LimitCORE=0, soft and hard)",
      any(line.strip() == "LimitCORE=0" for line in unit.splitlines()), True)
verify = (HERE / "verify.sh").read_text()
check("agenti verify checks it on the live unit", "-p LimitCORE -p LimitCORESoft" in verify, True)

# ---------------------------------------------------------------------------
section("F09: the sandbox's own process holds no key")
# ---------------------------------------------------------------------------
if not sandbox.available() or not Path(sandbox.PRLIMIT).exists():
    skip("live sandbox checks", "bubblewrap/prlimit not installed")
else:
    _fd = os.open(str(tmp / "held-open"), os.O_CREAT | os.O_RDWR, 0o600)
    held = 77                             # an inheritable descriptor at a number nothing else uses
    os.dup2(_fd, held, inheritable=True)
    os.close(_fd)
    res = sandbox.run(["/bin/sh", "-c",
                       "tr '\\0' '\\n' < /proc/1/environ; echo ---; tr '\\0' '\\n' < /proc/self/environ;"
                       " echo ---; ls /proc/1/fd /proc/self/fd"], "light")
    out = res.stdout if isinstance(res.stdout, str) else res.stdout.decode(errors="replace")
    if not res.ok and "user namespace" in str(res.stderr).lower():
        skip("live sandbox checks", "unprivileged user namespaces are restricted here")
    else:
        pid1_env, self_env, fds = (out.split("---") + ["", "", ""])[:3]
        check("the sandbox ran (control)", res.ok, True)
        check("/proc/1/environ (bubblewrap) holds no key", KEY in pid1_env, False)
        check("...and no other secret variable", [k for k in SECRET_VARS if f"{k}=" in pid1_env], [])
        check("the program's own environment holds none either", KEY in self_env, False)
        check("a descriptor the agent holds open does not leak into the sandbox",
              str(held) in fds.split(), False)
    os.close(held)

# ---------------------------------------------------------------------------
section("F20: request URIs lose their secret values")
# ---------------------------------------------------------------------------
spec = importlib.util.spec_from_file_location("trafficmon_agent", HERE.parent / "trafficmon-agent" / "trafficmon-agent.py")
os.environ.setdefault("AGENTI_INSTANCE", str(tmp / "slot"))
tm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tm)
for uri, want in (
        ("/api/v1/items?token=dummy-AAA&apikey=dummy-BBB", "/api/v1/items?token=&apikey="),
        ("/account/reset/dummy-v83-CCC", "/account/reset/{redacted}"),
        ("/login.php?user=alice&password=hunter2#frag", "/login.php?user=&password="),
        ("http://bob:pw123@proxy.example:8080/x?q=1", "http://proxy.example:8080/x?q="),
        ("/s/" + "a" * 40, "/s/{redacted}"),
        ("/images/2024/logo.png", "/images/2024/logo.png"),
        ("/index.html", "/index.html"),
        ("/reset?dummy-token-value", "/reset?{redacted}"),              # audit run 4: a value with no name
        ("/reset?ZHVtbXkxMjM0NTY3OA==", "/reset?{redacted}"),
        ("/reset?token%3Dabcdef&page=2", "/reset?{redacted}&page="),
        ("-", "-")):
    check(f"{uri[:44]!r} -> {want!r}", tm._scrub_uri(uri), want)
check("cleartext.log keeps command names, never the answer to AUTH (audit run 4)",
      [tm._command_name(v) for v in ("USER", "auth,RETR", "AGFsaWNlAGh1bnRlcjI=", "hunter2", "")],
      ["USER", "auth,RETR", "{other}", "{other}", ""])

section("audit run 4: a parser taken over leaves links and pipes, and gets nothing for them")
_raw, _out = tmp / "parser-out", tmp / "evidence-out"
_raw.mkdir(); _out.mkdir()
_secret = tmp / "keys.env"; _secret.write_text("#KEY=dummy-secret-value\n")
_was = (tm.shutil.which, tm.tempfile.mkdtemp, tm._parse, tm.shutil.rmtree, tm.suricata_offline.available)
tm.shutil.which, tm.tempfile.mkdtemp = lambda n: "/usr/bin/" + n, lambda prefix="": str(_raw)
tm._parse, tm.shutil.rmtree, tm.suricata_offline.available = lambda *a, **k: (0, "", ""), lambda *a, **k: None, lambda: True
try:
    for _kind in ("link", "pipe"):
        for _f in ("fast.log", "eve.json", "conn.log"):
            (_raw / _f).unlink(missing_ok=True)
            (_raw / _f).symlink_to(_secret) if _kind == "link" else os.mkfifo(_raw / _f)
        check(f"a {_kind} in place of each log: nothing kept",
              (tm.run_suricata(tmp / "c.pcap", _out), tm.run_zeek(tmp / "c.pcap", _out), any("dummy" in p.read_text() for p in _out.iterdir())),
              ([], [], False))
    (_raw / "fast.log").unlink(); (_raw / "fast.log").write_text("an ordinary alert\n")
    check("an ordinary one is kept", [p.read_text() for p in tm.run_suricata(tmp / "c.pcap", _out)], ["an ordinary alert\n"])
finally:
    tm.shutil.which, tm.tempfile.mkdtemp, tm._parse, tm.shutil.rmtree, tm.suricata_offline.available = _was

# ---------------------------------------------------------------------------
section("F03: Suricata's eve.json and Zeek's logs pass an allow-list")
# ---------------------------------------------------------------------------
events = [
    {"event_type": "ftp", "src_ip": "10.0.0.10", "ftp": {"command": "PASS", "command_data": "dummy-pw-000"}},
    {"event_type": "smtp", "smtp": {"helo": "x", "mail_from": "<a@b>"}, "email": {"from": "dummy-mail"}},
    {"event_type": "snmp", "snmp": {"community": "dummy-community"}},
    {"event_type": "alert", "src_ip": "10.0.0.10", "dest_ip": "10.0.0.5", "dest_port": 21,
     "alert": {"signature": "FTP login", "signature_id": 1, "severity": 2, "metadata": {"x": ["y"]}},
     "ftp": {"command": "PASS", "command_data": "dummy-pw-000"}, "payload": "UEFTUyBkdW1teS1wdy0wMDA=",
     "payload_printable": "PASS dummy-pw-000", "packet": "AAAA", "flow": {"pkts_toserver": 4}},
    {"event_type": "http", "http": {"hostname": "svc", "url": "/a?token=dummy-tok", "http_method": "GET",
                                    "request_headers": [{"name": "Authorization", "value": "Basic ZHVtbXk="}],
                                    "http_refer": "http://x/?sid=dummy-sid"}},
    {"event_type": "dns", "dns": {"rrname": "svc.example.com"}},
    {"event_type": "stats", "stats": {"uptime": 1}},
]
raw = tmp / "eve-raw.json"
raw.write_text("".join(json.dumps(e) + "\n" for e in events) + "not json\n")
kept_text = tm._filter_eve(raw, tmp / "eve.json").read_text()
kept = [json.loads(line) for line in kept_text.splitlines()]
check("only alert, http and dns events survive (ftp, smtp, snmp, stats dropped)",
      [e["event_type"] for e in kept], ["alert", "http", "dns"])
for needle in ("dummy-pw-000", "dummy-community", "dummy-mail", "dummy-tok", "ZHVtbXk", "dummy-sid", "UEFTUyBk"):
    check(f"no {needle!r} anywhere in the filtered eve.json", needle in kept_text, False)
check("the alert keeps its signature, addresses and flow",
      (kept[0]["alert"]["signature"], kept[0]["dest_port"], kept[0]["flow"]), ("FTP login", 21, {"pkts_toserver": 4}))
check("the http event keeps the page", kept[1]["http"]["url"], "/a?token=")

zraw = tmp / "zeek-raw"
zraw.mkdir()
(zraw / "http.log").write_text(
    "#separator \\x09\n#fields\tts\tuid\thost\turi\treferrer\tusername\tpassword\tuser_agent\n"
    "1.0\tC1\tsvc\t/r/dummy-zk-123?k=dummy-zv\t-\tdummy-zuser\tdummy-zpass\tt/1\n"
    "short\trow\n")
(zraw / "ftp.log").write_text("#fields\tts\tuser\tpassword\targ\n1.0\tdummy-zuser\tdummy-zpass\tx\n")
(zraw / "snmp.log").write_text("#fields\tts\tcommunity\n1.0\tdummy-zcomm\n")
(zraw / "conn.log").write_text("#fields\tts\tid.orig_h\n1.0\t10.0.0.1\n")
zout = tmp / "zeek-out"
zout.mkdir()
copied = [p for p in (tm._scrub_zeek_log(s, zout / s.name) for s in sorted(zraw.glob("*.log"))) if p]
check("only allow-listed Zeek logs are copied (ftp.log and snmp.log are not)",
      sorted(p.name for p in copied), ["conn.log", "http.log"])
zhttp = (zout / "http.log").read_text()
check("Zeek http.log: no username, password, query value or token path",
      [n for n in ("dummy-zuser", "dummy-zpass", "dummy-zv", "dummy-zk-123") if n in zhttp], [])
check("...keeps the host, page and user agent", "svc\t/r/{redacted}?k=\t-\t-\t-\tt/1" in zhttp, True)


# A synthetic capture: an FTP login and an HTTP request with secrets, snaplen
# 512 as trafficmon captures when payloads are not allowed. Dummy values only.
def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


def _pkt(src, dst, sp, dp, seq, ack, flags, data=b""):
    th = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    ph = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(th))
    th = th[:16] + struct.pack("!H", _csum(ph + th)) + th[18:]
    ih = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(th), 1, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ih = ih[:10] + struct.pack("!H", _csum(ih)) + ih[12:]
    return b"\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\x00" + ih + th


def _session(C, S, cp, sp, lines):
    c, s, fr = 1000, 5000, []
    fr.append(_pkt(C, S, cp, sp, c, 0, 0x02)); c += 1
    fr.append(_pkt(S, C, sp, cp, s, c, 0x12)); s += 1
    fr.append(_pkt(C, S, cp, sp, c, s, 0x10))
    for from_client, d in lines:
        if from_client:
            fr.append(_pkt(C, S, cp, sp, c, s, 0x18, d)); c += len(d)
        else:
            fr.append(_pkt(S, C, sp, cp, s, c, 0x18, d)); s += len(d)
    fr.append(_pkt(C, S, cp, sp, c, s, 0x11)); c += 1
    fr.append(_pkt(S, C, sp, cp, s, c, 0x11)); s += 1
    fr.append(_pkt(C, S, cp, sp, c, s, 0x10))
    return fr


frames = _session("10.0.0.10", "10.0.0.5", 40001, 21, [
    (False, b"220 FTP ready\r\n"), (True, b"USER alice\r\n"), (False, b"331 Password required\r\n"),
    (True, b"PASS dummy-pw-000\r\n"), (False, b"230 Login ok\r\n"), (True, b"QUIT\r\n"), (False, b"221 Bye\r\n")])
frames += _session("10.0.0.10", "10.0.0.6", 40002, 80, [
    (True, b"GET /account/reset/dummy-v83-CCC?token=dummy-tok-777 HTTP/1.1\r\nHost: svc.example.com\r\n"
           b"User-Agent: t/1\r\n\r\n"),
    (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
pcap = tmp / "window.pcap"
with open(pcap, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 512, 1))
    for i, x in enumerate(frames):
        x = x[:512]
        f.write(struct.pack("<IIII", 1700000000 + i, 0, len(x), len(x)))
        f.write(x)
NEEDLES = ("dummy-pw-000", "dummy-v83-CCC", "dummy-tok-777")


def _no_needles(folder):
    found = []
    for p in folder.rglob("*"):
        if p.is_file():
            t = p.read_bytes()
            found += [f"{p.name}:{n}" for n in NEEDLES if n.encode() in t]
    return found


real_suricata = shutil.which("suricata")
wd = tmp / "ev-suricata"
if real_suricata is None:
    # Suricata runs in the sandbox (design item 7.1), which sees only the
    # host's /usr: a stand-in program on PATH cannot run there.
    skip("Suricata's evidence filter on a real run", "suricata not installed")
else:
    logs = tm.run_suricata(pcap, wd)
    check("Suricata really ran, in the sandbox (an eve.json came out)", (wd / "eve.json").exists(), True)
    check("Suricata: only eve.json and fast.log reach the evidence folder",
          sorted(p.name for p in wd.iterdir()), sorted(p.name for p in logs))
    check("Suricata: no FTP password, token path or query value in the evidence", _no_needles(wd), [])
    check("Suricata: its raw output folder is gone (nothing left in a temp folder)",
          [p for p in Path(tempfile.gettempdir()).glob("suricata-*") if p.stat().st_uid == os.getuid()
           and (p / "eve.json").exists()], [])

section("design item 7.1: trafficmon's parsers run in the sandbox: no key, no network, no slot HOME")
_inside = tm._parse(["sh", "-c", "env; echo NET:; cat /proc/net/dev"], pcap)
if _inside[0] == 126:
    skip("a parser inside the sandbox", _inside[2])
else:
    check("a parser sees no provider key, relay or PYTHONPATH", [k for k in SECRET_VARS if f"{k}=" in _inside[1]], [])
    check("...a throwaway HOME, never the run's slot", "HOME=/tmp" in _inside[1], True)
    check("...and no network but loopback",
          sorted(ln.split(":")[0].strip() for ln in _inside[1].split("NET:", 1)[1].splitlines()[2:] if ":" in ln),
          ["lo"])

real_tshark = shutil.which("tshark")
if real_tshark is None:
    skip("tshark http.log on a real capture", "tshark not installed")
else:
    tm.FILTER_ERRORS.clear()
    tlogs = tm.tshark_evidence(pcap, tmp / "ev-tshark")
    http = (tmp / "ev-tshark" / "http.log")
    check("tshark: http.log was written from the capture (control)", http.exists(), True)
    check("tshark: no token path or query value in any evidence file", _no_needles(tmp / "ev-tshark"), [])
    check("...but the page and the parameter name are there",
          http.exists() and "/account/reset/{redacted}?token=" in http.read_text(), True)

# trafficmon's own children: a stand-in tcpdump-like program dumps its env.
rc, out = tm._run(["envdump"], timeout=10)
check("trafficmon's capture program (tcpdump; the parsers run in the sandbox) sees no key",
      [k for k in SECRET_VARS if f"{k}=" in out], [])

# ---------------------------------------------------------------------------
section("F68: capture_host keeps no forbidden pcap, whatever ends the call")
# ---------------------------------------------------------------------------
import threading  # noqa: E402
import time  # noqa: E402


def _build(capture_window, tshark_evidence, payloads=False):
    c = _ctx()
    c.extra["capture_payloads"] = payloads
    return c, tr.REGISTRY["capture_host"].build(
        c, default_iface=lambda: "eth0", bpf_from_scope=lambda nets, exclude: "net x",
        management_exclusion=lambda i: "", capture_window=capture_window,
        tshark_evidence=tshark_evidence, max_followup_s=60)


def _pcaps(c):
    return [p.name for p in c.workdir.rglob("*.pcap")]


release = threading.Event()


def slow_capture(bpf, iface, seconds, pcap_path):
    pcap_path.write_bytes(b"PCAP")
    release.wait(5)
    return True, "1 packet"


def fine_tshark(pcap_path, base):
    (base / "summary.txt").write_text("x\n")
    return [base / "summary.txt"]


def broken_tshark(pcap_path, base):
    raise RuntimeError("tshark crashed")


async def _cancel_mid(tool):
    task = asyncio.create_task(tool({"host": "10.0.0.5", "seconds": 5}))
    await asyncio.sleep(0.2)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


c1, tool1 = _build(slow_capture, fine_tshark)
asyncio.run(_cancel_mid(tool1))
release.set()
time.sleep(0.3)                           # the worker thread finishes after the cancel
check("cancelled during the capture: no pcap left", _pcaps(c1), [])
release.clear()

c2, tool2 = _build(lambda b, i, s, p: (p.write_bytes(b"PCAP"), (True, "1"))[1], broken_tshark)
try:
    asyncio.run(tool2({"host": "10.0.0.5", "seconds": 5}))
except RuntimeError:
    pass
check("tshark failing: no pcap left", _pcaps(c2), [])

c3, tool3 = _build(lambda b, i, s, p: (p.write_bytes(b"PCAP"), (True, "1"))[1], fine_tshark, payloads=True)
asyncio.run(tool3({"host": "10.0.0.5", "seconds": 5}))
check("payload capture allowed: the pcap is kept (control)", _pcaps(c3), ["capture.pcap"])

for k in SECRET_VARS:
    os.environ.pop(k, None)
shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{PASS} passed, {FAIL} failed, {SKIP} skipped")
sys.exit(1 if FAIL else 0)

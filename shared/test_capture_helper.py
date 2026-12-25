#!/usr/bin/env python3
"""test_capture_helper.py — the service that captures packets for a Traffic
monitor run (capture_helper.py; audit run 4, F27): who may ask, for what, and
that a capture ends with the run. No root, no network: a stand-in for tcpdump."""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_helper as ch  # noqa: E402

PASS = FAIL = 0


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


tmp = Path(tempfile.mkdtemp(prefix="capture-test-"))
ch.BASE, ch.NET = tmp / "run", tmp / "net"
for name, flags in (("eth0", "0x1003"), ("lo", "0x9"), ("agp0123456789", "0x1003")):
    (ch.NET / name).mkdir(parents=True)
    (ch.NET / name / "flags").write_text(flags + "\n")
UNIT = "agenti-trafficmon-instance@alice.run-1a2b3c4d.service"
TERMS = {"engagement_id": "E", "valid_until": "2099-12-31", "retention_days": 0}

print("what root writes at a run's start")
path = ch.allow(UNIT, ["10.0.0.0/24", "192.0.2.7", "2001:db8::/64"], payloads=False, terms=TERMS)
rule = ch.rule_for(UNIT)
check("the run's networks, nothing about contents, the last day", (rule["networks"], rule["payloads"], rule["until"] > time.time()),
      (["10.0.0.0/24", "192.0.2.7/32", "2001:db8::/64"], False, True))
check("nobody but root writes it", oct(path.stat().st_mode & 0o777), "0o644")
for bad in ("../../etc/x", "agenti-api.service", "agenti-enum-instance@../x.service"):
    try:
        ch.allow(bad, ["10.0.0.0/24"], payloads=False, terms=TERMS); got = "written"
    except ch.Refused:
        got = "refused"
    check(f"{bad}: refused", got, "refused")
for terms in ({}, {"valid_until": "soon"}):
    try:
        ch.allow(UNIT, ["10.0.0.0/24"], payloads=False, terms=terms); got = "written"
    except ch.Refused:
        got = "refused"
    check("no last day known: refused", got, "refused")

print("what a run may ask for")
OK = {"filter": "(host 10.0.0.5 or net 192.0.2.7/32) and not (tcp port 22 and host 10.0.0.2)", "iface": "eth0", "seconds": 30}


def asked(now=None, rule=rule, **over):
    try:
        return ch.command({**OK, **over}, rule, now=now)
    except ch.Refused as e:
        return f"refused: {e}"


argv = asked()
check("its own hosts: tcpdump, headers only, for the time asked", (argv[:5], argv[argv.index("-s") + 1], argv[-1]),
      (["timeout", "--signal=INT", "--kill-after=5", "30", "tcpdump"], "512", OK["filter"]))
check("contents only when root says so", (lambda a: a[a.index("-s") + 1])(asked(rule={**rule, "payloads": True})), "0")
check("...never because the run says so", (lambda a: a[a.index("-s") + 1])(asked(payloads=True)), "512")
for what, over in (
        ("no filter", {"filter": ""}), ("another host", {"filter": "(host 10.0.1.5)"}), ("a wider network", {"filter": "(net 10.0.0.0/16)"}),
        ("a filter that closes its bracket", {"filter": "(host 10.0.0.5) or (tcp)"}), ("a port", {"filter": "(host 10.0.0.5 or port 8420)"}),
        ("a negated term", {"filter": "(not host 10.0.0.5)"}), ("a name", {"filter": "(host localhost)"}),
        ("an option", {"filter": "-F/etc/shadow"}), ("the loopback", {"iface": "lo"}), ("every card", {"iface": "any"}),
        ("a run's private cable", {"iface": "agp0123456789"}), ("a path for a card", {"iface": "../net/eth0"}),
        ("an option for a card", {"iface": "-w"}), ("no time", {"seconds": 0}), ("a word for the time", {"seconds": "60; id"})):
    check(f"{what}: refused", str(asked(**over)).startswith("refused"))
check("not past the engagement's last day", (asked(now=rule["until"] - 10)[3], str(asked(now=rule["until"] + 1)).startswith("refused")), ("10", True))
check("never longer than the service's own limit", asked(seconds=10**9)[3], str(ch.MAX_SECONDS))

print("who is asking")
a, b = socket.socketpair()
try:
    ch.requester(a); got = "answered"
except ch.Refused:
    got = "refused"
check("a process that is no run is refused, by the kernel's word", got, "refused")
a.close(); b.close()

print("a whole capture")
bins = tmp / "bin"
bins.mkdir()
(bins / "tcpdump").write_text("#!/bin/sh\nprintf 'PCAPDATA'; env > " + str(tmp / "env") + "\necho $$ > " + str(tmp / "pid")
                              + "\n[ -e " + str(tmp / "slow") + " ] && exec sleep 60\necho 'x packets captured' >&2\n")
(bins / "tcpdump").chmod(0o755)
ch._ENV = {"PATH": f"{bins}:/usr/bin:/bin", "LC_ALL": "C"}
ch.requester = lambda sock: UNIT
srv = socket.socket(socket.AF_UNIX); srv.bind(str(ch.BASE / "sock")); srv.listen()


def accept():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        threading.Thread(target=lambda c=c: (ch.serve(c), c.close()), daemon=True).start()


threading.Thread(target=accept, daemon=True).start()
os.environ["ANTHROPIC_API_KEY"] = "dummy-key"
out = tmp / "c.pcap"
check("the packets arrive in the run's own file, with how it ended", (ch.capture(OK["filter"], "eth0", 5, out), out.read_bytes()),
      ((0, "x packets captured"), b"PCAPDATA"))
check("the capture program sees no key", "dummy-key" in (tmp / "env").read_text(), False)
rc, detail = ch.capture("(host 10.9.9.9)", "eth0", 5, out)
check("a refusal comes back in words", (rc, "outside this run's networks" in detail), (126, True))
(tmp / "slow").touch()
stop_at = time.monotonic() + 1.5
t0 = time.monotonic()
check("a stop ends the wait", ch.capture(OK["filter"], "eth0", 60, out, stop=lambda: time.monotonic() > stop_at)[0], 124)
pid = int((tmp / "pid").read_text())
gone = False
for _ in range(80):
    try:
        gone = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        gone = True
    if gone:
        break
    time.sleep(0.1)
check("...and the capture with it, on a quiet network too", (gone, time.monotonic() - t0 < 15), (True, True))
c = socket.socket(socket.AF_UNIX); c.connect(str(ch.BASE / "sock")); c.sendall(b"[" * 1000 + b"\n")
check("nonsense gets a refusal, not a crash", (struct.unpack(">I", c.recv(4))[0], json.loads(c.recv(4096))["rc"]), (0, 126))
srv.close()
(ch.BASE / "sock").unlink()
check("no service: said, with what to look at", "agenti-capture.socket" in ch.capture(OK["filter"], "eth0", 1, out)[1])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

#!/usr/bin/env python3
"""
capture_helper.py — the one program that listens to this machine's network
card, for the Traffic monitor.

WHY A SERVICE OF ITS OWN. A program that may open a packet socket reads
everything on every interface, the loopback included: behind a local proxy
that is Agenti's own sign-ins in the clear. The Traffic monitor's run held that
right itself, beside a model and the output of parsers (audit run 4, F27). Now
no run holds it. A run asks this service for a capture over a socket and gets
the finished packets back; the service decides, from what root wrote down at
the run's start, whether that is a capture this run may have.

  who        the asking process's unit, from the kernel (SO_PEERCRED, then its
             control group): only a run root wrote a rule for
  what       the filter must be the plain list of hosts and networks the runs
             build (_FILTER), each inside the run's own networks
  where      an existing network card, never the loopback or one of Agenti's cables
  how much   packet contents only when the engagement allows them (else 512
             bytes a packet), until its last day at most, MAX_SECONDS, MAX_BYTES

    capture_helper.py allow --unit U --terms-file F [--payloads] NETWORK...
        root, at a run's start: writes the rule
    capture_helper.py serve
        agenti-capture@.service, one for each connection (its stdin)

The answer is a row of pieces, each a 4-byte length and that many bytes of the
capture file; a length of 0 ends it, and one JSON line follows: {"rc", "detail"}.

Standard library only. Runs as a throwaway account with CAP_NET_RAW alone.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(os.environ.get("AGENTI_CAPTURE_DIR", "/run/agenti-capture"))
NET = Path("/sys/class/net")
UNIT = re.compile(r"agenti-[a-z0-9][a-z0-9_-]*-instance@[A-Za-z0-9._-]+\.service")
MAX_SECONDS = 3600
MAX_BYTES = 1 << 30
MAX_REQUEST = 256 * 1024
HEADERS_ONLY = 512              # bytes kept of a packet when its contents may not be stored
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

_TERM = r"(?:host|net) [0-9A-Fa-f.:]+(?:/\d{1,3})?"
_FILTER = re.compile(rf"\(({_TERM}(?: or {_TERM})*)\)(?: and not \(tcp port 22 and host ([0-9.]+)\))?")


class Refused(Exception):
    pass


# ---------------------------------------------------------------------------
# Root, at a run's start
# ---------------------------------------------------------------------------
def allow(unit: str, networks: list[str], *, payloads: bool, terms: dict) -> Path:
    """Write what `unit` may capture until its engagement ends."""
    if not UNIT.fullmatch(unit):
        raise Refused(f"'{unit}' is not a run")
    nets = [str(ipaddress.ip_network(n, strict=False)) for n in networks]
    if not nets:
        raise Refused("the run has no networks")
    try:
        end = datetime.fromisoformat(str(terms.get("valid_until"))).replace(tzinfo=timezone.utc) + timedelta(days=1)
    except ValueError:
        raise Refused("the engagement's last day could not be read")
    BASE.mkdir(mode=0o755, exist_ok=True)
    now = time.time()
    for old in BASE.glob("*.json"):              # of runs that are over; a rule helps nobody but its own unit
        try:
            if now - old.stat().st_mtime > 7 * 86400:
                old.unlink()
        except OSError:
            pass
    path, tmp = BASE / f"{unit}.json", BASE / f".{unit}.tmp"
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"unit": unit, "networks": nets, "payloads": payloads, "until": end.timestamp()}, fh)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return path


# ---------------------------------------------------------------------------
# The service
# ---------------------------------------------------------------------------
def requester(sock: socket.socket) -> str:
    """The unit of the process at the other end, as the kernel has it."""
    pid, _uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    try:
        groups = Path(f"/proc/{pid}/cgroup").read_text()
    except OSError:
        raise Refused("who is asking could not be established")
    for part in groups.strip().rsplit(":", 1)[-1].split("/"):
        if UNIT.fullmatch(part):
            return part
    raise Refused("only a Traffic monitor run may ask for a capture")


def rule_for(unit: str) -> dict:
    try:
        rule = json.loads((BASE / f"{unit}.json").read_text())
    except (OSError, ValueError):
        raise Refused(f"no capture was allowed for {unit}")
    return rule


def command(request: dict, rule: dict, *, now: float | None = None) -> list[str]:
    """The tcpdump command for a request this rule allows; Refused otherwise."""
    if not isinstance(request, dict):
        raise Refused("not a request")
    seconds, iface, bpf = request.get("seconds"), request.get("iface"), request.get("filter")
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 1:
        raise Refused("the capture's length is not a number of seconds")
    left = int(rule["until"] - (time.time() if now is None else now))
    if left <= 0:
        raise Refused("the engagement is over")
    if not isinstance(iface, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,14}", iface) or not (NET / iface).exists():
        raise Refused("no such network card")
    try:
        flags = int((NET / iface / "flags").read_text(), 16)
    except (OSError, ValueError):
        raise Refused("that network card cannot be read")
    if flags & 0x8 or iface.startswith("agp"):         # IFF_LOOPBACK; a run's private network
        raise Refused(f"{iface} is never captured")
    m = _FILTER.fullmatch(bpf) if isinstance(bpf, str) else None
    if m is None:
        raise Refused("the filter is not a plain list of hosts and networks")
    allowed = [ipaddress.ip_network(n) for n in rule["networks"]]
    for term in m[1].split(" or "):
        try:
            net = ipaddress.ip_network(term.split(" ")[1])
        except ValueError:
            raise Refused(f"'{term}' is not an address or network")
        if not any(net.version == a.version and net.subnet_of(a) for a in allowed):
            raise Refused(f"{net} is outside this run's networks")
    return ["timeout", "--signal=INT", "--kill-after=5", str(min(seconds, left, MAX_SECONDS)),
            "tcpdump", "-i", iface, "-n", "-U", "-w", "-", "-s", "0" if rule.get("payloads") is True else str(HEADERS_ONLY), bpf]


def _read_request(sock: socket.socket) -> dict:
    sock.settimeout(10)
    buf = b""
    while b"\n" not in buf:
        got = sock.recv(65536)
        if not got or len(buf) > MAX_REQUEST:
            raise Refused("no request came")
        buf += got
    try:
        return json.loads(buf.split(b"\n", 1)[0])
    except (ValueError, RecursionError):
        raise Refused("the request is not one line of JSON")


def _finish(sock: socket.socket, rc: int, detail: str) -> None:
    sock.sendall(struct.pack(">I", 0) + json.dumps({"rc": rc, "detail": detail[:300]}).encode() + b"\n")


def serve(sock: socket.socket) -> int:
    """One capture, for the run at the other end; it ends when that run hangs up."""
    try:
        request = _read_request(sock)
        unit = requester(sock)
        argv = command(request, rule_for(unit))
    except (Refused, OSError, KeyError, TypeError) as e:
        print(f"REFUSED | {e}", flush=True)
        try:
            _finish(sock, 126, f"refused: {e}")
        except OSError:
            pass
        return 0
    print(f"CAPTURE | {unit} | {' '.join(argv[3:])}", flush=True)
    sock.settimeout(30)                  # a run that does not take the packets
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_ENV)
    sent, why = 0, ""
    try:
        while True:
            ready, _, _ = select.select([proc.stdout, sock], [], [])
            if sock in ready and not sock.recv(1):
                why = "the run hung up"
                break
            if proc.stdout in ready:
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                sent += len(chunk)
                sock.sendall(struct.pack(">I", len(chunk)) + chunk)
                if sent >= MAX_BYTES:
                    why = f"cut at {MAX_BYTES >> 20} MB"
                    break
    except OSError as e:
        why = f"the run did not take the packets ({e})"
    if why:
        proc.terminate()
    try:
        _out, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        _out, err = proc.communicate()
    try:
        _finish(sock, 124 if why.startswith("cut") else proc.returncode, why or err.decode("utf-8", "replace").strip())
    except OSError:
        pass
    print(f"DONE | {unit} | rc={proc.returncode} | {sent} bytes{f' | {why}' if why else ''}", flush=True)
    return 0


# ---------------------------------------------------------------------------
# The run's side
# ---------------------------------------------------------------------------
def capture(bpf: str, iface: str, seconds: int, out: Path, *, stop=lambda: False) -> tuple[int, str]:
    """(exit code, detail) of a capture written to `out`: timeout(1)'s 124 when
    the time was up, 126 when it was refused. `stop()` is asked every second."""
    deadline = time.monotonic() + seconds + 30
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        try:
            sock.settimeout(10)
            sock.connect(str(BASE / "sock"))
            sock.sendall(json.dumps({"filter": bpf, "iface": iface, "seconds": seconds}).encode() + b"\n")
        except OSError as e:
            return 125, f"the capture service does not answer ({e}); check it: systemctl status agenti-capture.socket"
        sock.settimeout(1)
        buf = b""

        def need(n: int) -> bytes:
            nonlocal buf
            while len(buf) < n:
                if stop() or time.monotonic() > deadline:
                    raise TimeoutError
                try:
                    got = sock.recv(1 << 20)
                except TimeoutError:
                    continue
                if not got:
                    raise ConnectionError("the capture service hung up")
                buf += got
            piece, buf = buf[:n], buf[n:]
            return piece
        try:
            with open(out, "wb") as fh:
                while n := struct.unpack(">I", need(4))[0]:
                    if n > 1 << 20:
                        raise ConnectionError("not an answer")
                    fh.write(need(n))
            tail = b""
            while not tail.endswith(b"\n"):
                tail += need(1)
            end = json.loads(tail)
            return int(end["rc"]), str(end["detail"])
        except TimeoutError:
            return 124, "stopped"
        except (OSError, ValueError, KeyError, TypeError) as e:
            return 125, f"the capture ended early ({e})"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, prog="capture_helper.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("allow", allow_abbrev=False, help="root: write what a run may capture")
    a.add_argument("--unit", required=True)
    a.add_argument("--terms-file", required=True, type=Path)
    a.add_argument("--payloads", action="store_true")
    a.add_argument("networks", nargs="+")
    sub.add_parser("serve", allow_abbrev=False, help="answer the one connection on stdin")
    args = ap.parse_args(argv)
    if args.cmd == "serve":
        with socket.socket(fileno=os.dup(0)) as sock:
            return serve(sock)
    try:
        terms = json.loads(args.terms_file.read_text() or "{}")
        allow(args.unit, args.networks, payloads=args.payloads, terms=terms if isinstance(terms, dict) else {})
    except (Refused, OSError, ValueError) as e:
        print(f"could not write what this run may capture: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

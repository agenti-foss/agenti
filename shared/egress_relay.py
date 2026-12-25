#!/usr/bin/env python3
"""
egress_relay.py — the one way out of an IP-scoped run that is not a target.

Since audit run 1 (fix 1b) every run of an IP-scoped agent (enum, exploit,
trafficmon) is fenced by the kernel: systemd's IPAddressDeny=any plus
IPAddressAllow=<the run's approved networks> localhost. Nothing in the run —
the harness, a scanner, Metasploit — can send a packet anywhere else, whatever
Agenti's own checks say. The model still has to reach Anthropic, so the Claude
CLI (and only it: the harness hands it HTTPS_PROXY, not the scanners) goes
through this relay on localhost.

The relay accepts HTTP CONNECT for the allowed endpoints only — by default
the cloud model providers, api.anthropic.com:443 and api.openai.com:443
(docs/model-providers.md) — and refuses everything else with 403. It never sees the
traffic: TLS runs end to end between the CLI and Anthropic, with the CLI
verifying Anthropic's certificate. It resolves the name itself, outside the
run's fence. It is not a general proxy and keeps no logs of content.

    egress_relay.py [--listen 127.0.0.1:8429 | --fd 3] [--allow api.anthropic.com:443 ...]

Its port is held by systemd from boot (agenti-relay.socket, operator decision
2026-10-23: a free port could be taken by any local user); the relay itself
starts on a run's first connection and takes the socket as fd 3. The allowed list can be changed only by root:
/etc/agenti/relay.conf, ALLOW=host:port host:port. That list REPLACES the
default, so it names every endpoint, e.g. for a self-hosted model:
ALLOW=api.anthropic.com:443 api.openai.com:443 10.0.0.5:11434
"""
from __future__ import annotations

import argparse
import asyncio
import fcntl
import os
import pwd
import re
import socket
import sys
import tempfile
from pathlib import Path

DEFAULT_LISTEN = "127.0.0.1:8429"
DEFAULT_ALLOW = ("api.anthropic.com:443", "api.openai.com:443")
CONF = "/etc/agenti/relay.conf"
MAX_HEADER = 8192
# Any local account can connect. Without a cap, idle connections held open
# used up the descriptors and stalled every run's model traffic (audit run 3,
# F28): at most MAX_CONNECTIONS at once (the unit's LimitNOFILE leaves room for
# both ends of each), and a request must arrive within HEADER_TIMEOUT_S.
MAX_CONNECTIONS = 512
HEADER_TIMEOUT_S = 5
# The cap alone let one local account fill it and cut every run off (audit run
# 4): only the account runs use, and root (it asks a provider for its models),
# get a connection at all.
RUN_USER = os.environ.get("AGENTI_SVC_USER", "agenti-run")
FIRST_BYTE_TIMEOUT_S = 30        # a tunnel that never says anything
IDLE_TIMEOUT_S = 900
CONNECT_RE = re.compile(rb"^CONNECT ([A-Za-z0-9.-]{1,253}):([0-9]{1,5}) HTTP/1\.[01]\r$")


def _conf_allow(path: str = CONF) -> tuple[str, ...]:
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.startswith("ALLOW="):
                return tuple(x.lower() for x in line[6:].split() if x)
    except OSError:
        pass
    return ()


def allow_endpoint(endpoint: str, path: str = CONF) -> tuple[str, ...]:
    """Root's additive edit: preserve configured destinations or the defaults."""
    conf = Path(path)
    conf.parent.mkdir(parents=True, exist_ok=True)
    with open(str(conf) + ".lock", "a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        return _allow_endpoint(endpoint, path)


def _allow_endpoint(endpoint: str, path: str) -> tuple[str, ...]:
    match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252}):([0-9]{1,5})", endpoint)
    if not match or not 1 <= int(match[2]) <= 65535:
        raise ValueError("use host:port, e.g. model.example.com:11434 (port 1–65535)")
    endpoint = f"{match[1].lower()}:{int(match[2])}"
    conf = Path(path)
    try:
        original = conf.read_text()
    except FileNotFoundError:
        original = ""
    allowed = tuple(dict.fromkeys((*(_conf_allow(path) or DEFAULT_ALLOW), endpoint)))
    lines = [line for line in original.splitlines() if not line.startswith("ALLOW=")]
    lines.append("ALLOW=" + " ".join(allowed))
    fd, temporary = tempfile.mkstemp(prefix=".relay-", dir=conf.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write("\n".join(lines) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o644)
        os.replace(temporary, conf)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return allowed


def _tcp_key(addr: tuple) -> str:
    """127.0.0.1:8429 as /proc/net/tcp writes it: 0100007F:20ED."""
    return f"{int.from_bytes(socket.inet_aton(addr[0]), sys.byteorder):08X}:{addr[1]:04X}"


def peer_uid(peer: tuple, here: tuple, table: str = "/proc/net/tcp") -> int | None:
    """The account behind a loopback connection to us, from the kernel's own
    table; None when it is gone already (or the table cannot be read)."""
    want = [_tcp_key(peer), _tcp_key(here)]
    try:
        with open(table) as fh:
            for line in fh:
                f = line.split()
                if f[1:3] == want:
                    return int(f[7])
    except (OSError, ValueError, IndexError):
        pass
    return None


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, first: float = IDLE_TIMEOUT_S) -> None:
    wait = first
    try:
        while True:
            data = await asyncio.wait_for(reader.read(65536), wait)
            wait = IDLE_TIMEOUT_S
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def _refuse(writer: asyncio.StreamWriter, code: int, why: str) -> None:
    body = why.encode() + b"\n"
    writer.write(b"HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                 % (code, b"Forbidden" if code == 403 else b"Bad Request", len(body), body))
    try:
        await writer.drain()
    finally:
        writer.close()


def make_handler(allowed: set[str], max_connections: int = MAX_CONNECTIONS, uids: set[int] | None = None):
    """`uids`: the accounts served (None: any, for a relay outside an install)."""
    open_now = [0]

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if uids is not None and peer_uid(writer.get_extra_info("peername"), writer.get_extra_info("sockname")) not in uids:
            writer.close()            # before it counts: it takes no run's place
            return
        if open_now[0] >= max_connections:
            writer.close()            # full: refused at once, never queued
            return
        open_now[0] += 1
        try:
            await _handle(reader, writer)
        finally:
            open_now[0] -= 1

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT_S)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            writer.close()
            return
        if len(head) > MAX_HEADER:
            return await _refuse(writer, 400, "request too large")
        m = CONNECT_RE.match(head.split(b"\n", 1)[0])
        if not m:
            return await _refuse(writer, 400, "only CONNECT host:port is accepted here")
        target = f"{m.group(1).decode().lower()}:{int(m.group(2))}"
        if target not in allowed:
            print(f"REFUSED CONNECT {target}", file=sys.stderr, flush=True)
            return await _refuse(writer, 403, f"{target} is not an allowed destination")
        host, port = target.rsplit(":", 1)
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 20)
        except (OSError, asyncio.TimeoutError) as e:
            return await _refuse(writer, 403, f"cannot reach {target}: {e}")
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(_pipe(reader, up_w, FIRST_BYTE_TIMEOUT_S), _pipe(up_r, writer))
    return handle


async def serve(listen: str, allowed: set[str], fd: int | None = None, uids: set[int] | None = None) -> None:
    if fd is not None:
        # systemd's agenti-relay.socket holds the port from boot and hands it
        # over here, so it is never free for another program (audit run 2).
        sock = socket.socket(fileno=fd)
        server = await asyncio.start_server(make_handler(allowed, uids=uids), sock=sock, limit=MAX_HEADER)
        listen = "%s:%s" % sock.getsockname()[:2]
    else:
        host, port = listen.rsplit(":", 1)
        server = await asyncio.start_server(make_handler(allowed, uids=uids), host, int(port), limit=MAX_HEADER)
    print(f"agenti relay on {listen}, allowing: {', '.join(sorted(allowed))}", flush=True)
    async with server:
        await server.serve_forever()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, description="Agenti's egress relay: CONNECT to the allowed endpoints only.")
    ap.add_argument("--listen", default=os.environ.get("AGENTI_RELAY_ADDR", DEFAULT_LISTEN))
    ap.add_argument("--allow", action="append", default=[], metavar="HOST:PORT")
    ap.add_argument("--fd", type=int, default=None,
                    help="serve on this inherited listening socket (systemd socket activation: 3)")
    ap.add_argument("--add-allowed", metavar="HOST:PORT", help="root only: add a destination, preserving the current allow-list")
    a = ap.parse_args(argv)
    if a.add_allowed:
        if os.geteuid() != 0:
            ap.error("adding a destination needs root: sudo agenti admin relay allow host:port")
        try:
            print("Allowed relay destinations: " + " ".join(allow_endpoint(a.add_allowed)))
        except (OSError, ValueError) as e:
            ap.error(str(e))
        return 0
    allowed = {x.lower() for x in (a.allow or _conf_allow() or DEFAULT_ALLOW)}
    try:
        uids = {0, pwd.getpwnam(RUN_USER).pw_uid}
    except KeyError:
        uids = None
        print(f"no account {RUN_USER!r} here: serving any local account", file=sys.stderr, flush=True)
    asyncio.run(serve(a.listen, allowed, a.fd, uids))
    return 0


if __name__ == "__main__":
    sys.exit(main())

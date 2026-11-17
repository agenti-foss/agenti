"""
serve.py — run the API on every listening socket systemd hands over.

agenti-api.socket holds the GUI's port (audit run 1, F09). For a loopback bind
it holds BOTH 127.0.0.1 and ::1 on that port: holding one family only let
another local account bind the other on the same port and answer anyone who
opened "localhost" (audit run 3, N04). `uvicorn --fd 3` serves one socket;
this serves them all (LISTEN_FDS from fd 3, socket activation's contract).

    python3 serve.py [--ssl-certfile CERT --ssl-keyfile KEY]

Run from the api/ folder (main:app). No proxy headers are trusted here:
api/proxytrust.py applies its own explicit rule (audit run 1, F33).
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
from pathlib import Path

SD_LISTEN_FDS_START = 3


def inherited_sockets() -> list[socket.socket]:
    """The listening sockets systemd passed to THIS process; none if they were
    meant for another (LISTEN_PID) or there are none."""
    try:
        n = int(os.environ.get("LISTEN_FDS", "0"))
        pid = int(os.environ.get("LISTEN_PID", "0"))
    except ValueError:
        return []
    if n <= 0 or pid != os.getpid():
        return []
    return [socket.socket(fileno=fd) for fd in range(SD_LISTEN_FDS_START, SD_LISTEN_FDS_START + n)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="serve.py", allow_abbrev=False)
    ap.add_argument("--ssl-certfile", default=None)
    ap.add_argument("--ssl-keyfile", default=None)
    a = ap.parse_args(argv)
    socks = inherited_sockets()
    if not socks:
        print("serve.py: no listening socket from systemd (agenti-api.socket must start this service)",
              file=sys.stderr)
        return 1
    import uvicorn
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    config = uvicorn.Config("main:app", proxy_headers=False, ssl_certfile=a.ssl_certfile,
                            ssl_keyfile=a.ssl_keyfile)
    uvicorn.Server(config).run(sockets=socks)
    return 0


if __name__ == "__main__":
    sys.exit(main())

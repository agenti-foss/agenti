#!/usr/bin/env python3
"""
private_net.py: a private network for one run's programs whose options are
not checked (root side; stdlib only, run as `python3 -I`).

WHY IT EXISTS
-------------
An admin may switch option checks off for a program of a BUILT recon agent
(CLAUDE.md carve-out C, user's decision 2026-12-17). Some such programs build
their own packets: masscan, and nmap's SYN scan, OS detection and the like.
That needs raw network access, and raw access in this machine's own network
would get around the run's kernel fence: systemd's per-run IP filter
(scope.conf) checks packets in the IP layer, and raw frames are written below
it (audit run 2). So those programs get a network of their own instead
(user's decision 2026-12-17: "build the private network"):

  * a network namespace owned by a user namespace that belongs to the run
    account. Inside it a program may hold CAP_NET_RAW, over that network only,
    never over this machine's;
  * one virtual cable (a veth pair) from it to this machine: 198.18.x.2/30
    inside (RFC 2544's benchmarking range, unused on real networks), .1 here;
  * on this machine's end, nftables rules that only root can see or change:
    a packet from the cable must come from the inside address and go to one
    of the run's scope networks, nothing from it may reach this machine
    itself, only replies come back in, and the scans leave with this
    machine's address (masquerade).

However a packet was built inside, it crosses the cable and these rules, and
before them the cable's own filter (tc), which holds the same scope when a
firewall reload has flushed the rules. The
run cannot reach them: it holds no capability in this machine's network.
Proven live (2026-12-17): masscan and nmap -sS found the lab target's ports
from inside, a SYN to an outside address and a forged source were dropped
here, and tcpdump on the real network card saw neither.

IP FORWARDING
-------------
Replies come in on the real network card and are forwarded to the cable, so
forwarding must be on while a private network exists. When this module turns
it on (it was off), it also loads a guard table that drops every forwarded
packet not to or from one of its cables, so this machine does not become a
router for anything else; the last teardown turns forwarding off again, puts
back the settings the kernel changes with it (accept_redirects, each
interface's own forwarding) and removes the guard. If forwarding was already on (Docker, a VPN), it is left
alone, and a firewall that drops forwarded traffic is reported before any
run starts (host_problems).

LAYOUT (BASE = /run/agenti-pnet, root 0755; gone at reboot with everything else)
  <id>/       root:agenti-run 0750, one per run unit; <id> = sha256(unit)[:10]
    user net  bind mounts of the namespaces (the run's sandbox enters them)
    info.json unit, interface, addresses, networks
  .lock       flock for setup/teardown/sweep
  .forwarding present while this module holds forwarding on: the settings before

The run unit's pnet.conf drop-in (capability-dropin.sh pnet_dropin) binds
<id> into the run, every run unit's template hides the rest of BASE, and an
ExecStopPost runs `teardown` as root when the run ends.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(os.environ.get("AGENTI_PNET_DIR", "/run/agenti-pnet"))
POOL = ipaddress.ip_network("198.18.0.0/15")
IFACE_PREFIX = "agp"
TABLE_PREFIX = "agenti_pnet_"
GUARD_TABLE = "agenti_pnet_guard"
INNER_IFACE = "eth0"
FORWARD_FILE = Path("/proc/sys/net/ipv4/ip_forward")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
TOOLS = ("nft", "ip", "tc", "nsenter", "unshare", "setpriv", "mount", "umount", "sleep")


class PnetError(RuntimeError):
    """A private network could not be made or checked. The message says what
    and how to fix it; the run is not started."""


# --------------------------------------------------------------------------
# Names and addresses (pure: the tests drive these)
# --------------------------------------------------------------------------
def net_id(unit: str) -> str:
    return hashlib.sha256(unit.encode()).hexdigest()[:10]


def iface_name(nid: str) -> str:
    return IFACE_PREFIX + nid             # 13 characters, under IFNAMSIZ (15)


def table_name(nid: str) -> str:
    return TABLE_PREFIX + nid


def ipv4_networks(networks: list[str]) -> list[ipaddress.IPv4Network]:
    """The run's scope networks the private network can reach: IPv4 only (it
    has no IPv6; an IPv6 target is simply unreachable from inside)."""
    out = []
    for n in networks:
        net = ipaddress.ip_network(n, strict=False)
        if net.version == 4:
            out.append(net)
    return out


def choose_block(scope: list[ipaddress.IPv4Network], taken: set[str],
                 host_nets: list[ipaddress.IPv4Network]) -> ipaddress.IPv4Network:
    """The first free /30 of the pool that overlaps no scope network, no
    address or route this machine already has, and no other private network."""
    avoid = list(scope) + list(host_nets)
    for block in POOL.subnets(new_prefix=30):
        if str(block) in taken or any(block.overlaps(n) for n in avoid):
            continue
        return block
    raise PnetError(f"no free address block in {POOL} for a private network (every block overlaps the "
                    f"run's scope, an address or route of this machine, or another run's network)")


def addresses(block: ipaddress.IPv4Network) -> tuple[str, str]:
    hosts = list(block.hosts())
    return str(hosts[0]), str(hosts[1])          # (this machine's end, the inside)


def render_rules(nid: str, inner: str, scope: list[ipaddress.IPv4Network]) -> str:
    """The nftables table for one private network. Each line can only drop
    (or NAT); an `accept` here never overrides another table's drop."""
    if not scope:
        raise PnetError("the run's scope has no IPv4 network, so its private network could reach nothing")
    ifn = iface_name(nid)
    elements = ", ".join(str(n) for n in scope)
    return f"""table inet {table_name(nid)} {{
  set scope {{
    type ipv4_addr
    flags interval
    elements = {{ {elements} }}
  }}
  chain pnet_forward {{
    type filter hook forward priority -5; policy accept;
    iifname "{ifn}" meta nfproto != ipv4 counter drop
    iifname "{ifn}" ip saddr != {inner} counter drop
    iifname "{ifn}" ip daddr != @scope counter drop
    oifname "{ifn}" ct state established,related accept
    oifname "{ifn}" counter drop
  }}
  chain pnet_input {{
    type filter hook input priority -5; policy accept;
    iifname "{ifn}" counter drop
  }}
  chain pnet_nat {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr {inner} oifname != "{ifn}" masquerade
  }}
}}
"""


def cable_filter(nid: str, inner: str, scope: list[ipaddress.IPv4Network], own: list[str]) -> list[list[str]]:
    """The same limit a second time, on the cable itself: tc filters on this
    machine's end. nftables rules vanish when anything reloads the machine's
    firewall (Debian's nftables.conf starts with `flush ruleset`), and the
    cable stayed (audit run 4). They pass ARP and IPv4 from the inside address
    to the scope, drop this machine's own addresses (`own`) and everything
    else, and go with the cable."""
    dev = iface_name(nid)
    add = ["tc", "filter", "add", "dev", dev, "ingress"]
    return ([["tc", "qdisc", "add", "dev", dev, "ingress"],
             [*add, "prio", "1", "protocol", "arp", "matchall", "action", "pass"]]
            + [[*add, "prio", "2", "protocol", "ip", "flower", "dst_ip", a, "action", "drop"] for a in own]
            + [[*add, "prio", "3", "protocol", "ip", "flower", "src_ip", inner, "dst_ip", str(n), "action", "pass"] for n in scope]
            + [[*add, "prio", "9", "protocol", "all", "matchall", "action", "drop"]])


def _load_table(name: str, rules: str) -> None:
    """In one transaction, whatever was there before under that name gone:
    a leftover table would merge its old scope into this run's."""
    _sh(["nft", "-f", "-"], input=f"table inet {name}\ndelete table inet {name}\n{rules}")


def render_guard() -> str:
    """While this module holds forwarding on: forward nothing but the private
    networks' own traffic."""
    return f"""table inet {GUARD_TABLE} {{
  chain guard_forward {{
    type filter hook forward priority -10; policy accept;
    iifname "{IFACE_PREFIX}*" return
    oifname "{IFACE_PREFIX}*" return
    counter drop
  }}
}}
"""


def forward_blockers(ruleset: dict) -> list[str]:
    """Base chains (from `nft -j list ruleset`) that would drop the private
    networks' forwarded traffic: a forward hook whose policy is drop. Ours do
    not count."""
    out = []
    for item in (ruleset or {}).get("nftables", []):
        ch = item.get("chain") if isinstance(item, dict) else None
        if not isinstance(ch, dict) or ch.get("hook") != "forward" or ch.get("policy") != "drop":
            continue
        if str(ch.get("table", "")).startswith(TABLE_PREFIX):
            continue
        out.append(f"{ch.get('family')} {ch.get('table')} {ch.get('name')}")
    return out


def legacy_forward_drop(text: str) -> bool:
    """`iptables-legacy -S FORWARD`: is its policy DROP?"""
    return any(line.strip() == "-P FORWARD DROP" for line in text.splitlines())


# --------------------------------------------------------------------------
# Running commands
# --------------------------------------------------------------------------
def _sh(argv: list[str], *, input: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, input=input, capture_output=True, text=True, env=_ENV, timeout=30)
    if check and p.returncode != 0:
        raise PnetError(f"`{' '.join(argv)}` failed: {(p.stderr or p.stdout).strip() or f'exit {p.returncode}'}")
    return p


@contextlib.contextmanager
def _locked():
    BASE.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(BASE, 0o755)
    fd = os.open(BASE / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _read_info(d: Path) -> dict:
    try:
        info = json.loads((d / "info.json").read_text())
        return info if isinstance(info, dict) else {}
    except (OSError, ValueError):
        return {}


def _existing() -> list[Path]:
    if not BASE.is_dir():
        return []
    return sorted(p for p in BASE.iterdir() if p.is_dir() and not p.is_symlink()
                  and len(p.name) == 10 and all(c in "0123456789abcdef" for c in p.name))


def _own_addresses() -> list[str]:
    """This machine's IPv4 addresses."""
    try:
        data = json.loads(_sh(["ip", "-j", "-4", "addr"], check=False).stdout or "[]")
    except ValueError:
        return []
    return sorted({a["local"] for item in data for a in item.get("addr_info", []) or [] if "local" in a})


def _host_nets() -> list[ipaddress.IPv4Network]:
    out: list[ipaddress.IPv4Network] = []
    for argv in (["ip", "-j", "-4", "addr"], ["ip", "-j", "-4", "route", "show", "table", "all"]):
        p = _sh(argv, check=False)
        try:
            data = json.loads(p.stdout or "[]")
        except ValueError:
            continue
        for item in data:
            for a in item.get("addr_info", []) or []:
                with contextlib.suppress(ValueError, KeyError):
                    out.append(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False))
            dst = item.get("dst")
            if dst and dst != "default":
                with contextlib.suppress(ValueError):
                    net = ipaddress.ip_network(dst, strict=False)
                    if net.version == 4:
                        out.append(net)
    return out


def _settings_forwarding_moves() -> dict[str, str]:
    """What the kernel changes along with ip_forward, as it is now: whether
    ICMP redirects are believed, and each interface's own forwarding switch."""
    conf, out = FORWARD_FILE.parent / "conf", {}
    for f in (conf / "all" / "accept_redirects", *sorted(conf.glob("*/forwarding"))):
        with contextlib.suppress(OSError):
            out[str(f.relative_to(conf))] = f.read_text().strip()
    return out


def _put_back(saved: dict[str, str]) -> None:
    conf = FORWARD_FILE.parent / "conf"
    # "all" sets every interface, so it goes first.
    for name, value in sorted(saved.items(), key=lambda kv: (not kv[0].startswith("all/"), kv[0])):
        if name.split("/")[0] in ("..", ".") or name.count("/") != 1:
            continue
        with contextlib.suppress(OSError):
            f = conf / name
            if f.is_file() and f.read_text().strip() != value:
                f.write_text(f"{value}\n")


def _forwarding() -> bool:
    try:
        return FORWARD_FILE.read_text().strip() == "1"
    except OSError:
        return False


# --------------------------------------------------------------------------
# Host checks
# --------------------------------------------------------------------------
def host_problems() -> list[str]:
    """Why a private network cannot be made on this machine now; [] = it can.
    Each reason says how to fix it."""
    reasons = []
    missing = [t for t in TOOLS if not shutil.which(t, path=_ENV["PATH"])]
    if missing:
        pkg = "nftables" if "nft" in missing else "util-linux iproute2"
        reasons.append(f"the private network for programs with option checks off needs {', '.join(missing)}, "
                       f"which this machine lacks: sudo apt install {pkg}")
        return reasons
    clone = Path("/proc/sys/kernel/unprivileged_userns_clone")
    with contextlib.suppress(OSError):
        if clone.read_text().strip() == "0":
            reasons.append("unprivileged user namespaces are switched off (kernel.unprivileged_userns_clone=0), "
                           "and the private network for programs with option checks off needs them: "
                           "sudo sysctl -w kernel.unprivileged_userns_clone=1")
    p = _sh(["nft", "-j", "list", "ruleset"], check=False)
    try:
        ruleset = json.loads(p.stdout or "{}")
    except ValueError:
        ruleset = {}
    blockers = forward_blockers(ruleset)
    legacy = shutil.which("iptables-legacy", path=_ENV["PATH"])
    if legacy and legacy_forward_drop(_sh([legacy, "-S", "FORWARD"], check=False).stdout):
        blockers.append("iptables-legacy filter FORWARD")
    if blockers:
        reasons.append(
            f"this machine's firewall drops forwarded traffic ({'; '.join(blockers)}), so the private network of "
            f"programs with option checks off could not reach the targets. Let that firewall forward traffic to "
            f"and from the interfaces named {IFACE_PREFIX}* (Agenti's own rules still hold them to the run's "
            f"scope), or switch option checks back on for the agent's programs in Settings → Agents.")
    return reasons


# --------------------------------------------------------------------------
# Setup and teardown
# --------------------------------------------------------------------------
def _teardown_dir(d: Path) -> None:
    nid = d.name
    iface = _read_info(d).get("iface") or iface_name(nid)
    # The cable first: it never exists without its rules (audit run 4).
    _sh(["ip", "link", "del", iface], check=False)
    if _sh(["ip", "link", "show", iface], check=False).returncode == 0:
        raise PnetError(f"could not remove the interface {iface}; its rules and forwarding were kept. Remove it: sudo ip link del {iface}")
    _sh(["nft", "delete", "table", "inet", table_name(nid)], check=False)
    for f in ("user", "net"):
        if os.path.ismount(d / f):
            _sh(["umount", str(d / f)], check=False)
    for f in ("user", "net", "info.json"):
        with contextlib.suppress(FileNotFoundError):
            (d / f).unlink()
    with contextlib.suppress(OSError):
        d.rmdir()


def _release_forwarding() -> None:
    """After a teardown: with no private network left, undo what setup did."""
    if _existing():
        return
    marker = BASE / ".forwarding"
    if marker.exists():
        try:
            saved = json.loads(marker.read_text())
        except (OSError, ValueError):
            saved = {}
        with contextlib.suppress(OSError):
            FORWARD_FILE.write_text("0\n")
        _put_back(saved if isinstance(saved, dict) else {})
        _sh(["nft", "delete", "table", "inet", GUARD_TABLE], check=False)
        marker.unlink(missing_ok=True)


def _unit_state(unit: str) -> str:
    """"" when systemd gave no answer: that is never "the run is over"."""
    p = _sh(["systemctl", "is-active", unit], check=False)
    return (p.stdout or "").strip()


STARTING_S = 180        # from a network's making to its run's start: another start must not sweep it away


def _sweep_locked(keep: str = "") -> list[str]:
    gone = []
    for d in _existing():
        info = _read_info(d)
        unit = info.get("unit", "")
        if unit and unit == keep:
            continue
        created = info.get("created")
        if isinstance(created, (int, float)) and 0 <= time.time() - created < STARTING_S:
            continue
        if not unit or _unit_state(unit) in ("inactive", "failed", "unknown"):
            try:
                _teardown_dir(d)
            except PnetError as e:          # said, and never in the way of another run's start
                print(f"private network of {unit or d.name}: {e}", file=sys.stderr)
                continue
            gone.append(unit or d.name)
        else:
            _reload_if_flushed(d, info)
    _release_forwarding()
    return gone


def _reload_if_flushed(d: Path, info: dict) -> None:
    """A live run whose rules a firewall reload took with it: the cable's own
    filter still holds its scope; the rules are what lets replies come back."""
    if _sh(["nft", "list", "table", "inet", table_name(d.name)], check=False).returncode == 0:
        return
    with contextlib.suppress(PnetError, ValueError):
        _load_table(table_name(d.name), render_rules(d.name, info["inner"], ipv4_networks(info["networks"])))
        if (BASE / ".forwarding").exists():
            _load_table(GUARD_TABLE, render_guard())
        print(f"the firewall was reloaded; the rules of {info.get('unit')} were loaded again", file=sys.stderr)


def sweep() -> list[str]:
    """Removes the private networks of runs that are no longer running (a
    start that died before its unit ran, a teardown that never came)."""
    with _locked():
        return _sweep_locked()


def teardown(unit: str) -> None:
    with _locked():
        d = BASE / net_id(unit)
        if d.is_dir() and not d.is_symlink():
            _teardown_dir(d)
        _release_forwarding()


def _wait_for_namespaces(pid: int) -> None:
    own_user, own_net = os.readlink("/proc/self/ns/user"), os.readlink("/proc/self/ns/net")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            if os.readlink(f"/proc/{pid}/ns/user") != own_user and os.readlink(f"/proc/{pid}/ns/net") != own_net:
                return
        except OSError:
            pass
        time.sleep(0.02)
    raise PnetError("the private network's namespaces did not appear within 5 s "
                    "(are unprivileged user namespaces allowed? sudo agenti verify)")


def setup(unit: str, networks: list[str], svc_user: str) -> tuple[Path, str]:
    """Makes (or remakes) the private network of `unit`; returns its folder
    and its inside address.
    On any failure what was made is removed and PnetError says why."""
    import grp
    import pwd
    scope = ipv4_networks(networks)
    if not scope:
        raise PnetError("the run's scope has no IPv4 network, so programs with option checks off could reach "
                        "nothing from their private network (it has no IPv6)")
    problems = host_problems()
    if problems:
        raise PnetError(problems[0])
    pw = pwd.getpwnam(svc_user)
    gid = grp.getgrnam(svc_user).gr_gid
    nid = net_id(unit)
    d = BASE / nid
    with _locked():
        _sweep_locked(keep=unit)
        if d.exists():
            _teardown_dir(d)
        taken = {str(ipaddress.ip_network(f"{_read_info(x).get('inner', '0.0.0.0')}/30", strict=False))
                 for x in _existing()}
        block = choose_block(scope, taken, _host_nets())
        host_ip, inner_ip = addresses(block)
        ifn = iface_name(nid)
        holder = None
        try:
            d.mkdir(mode=0o750)
            os.chown(d, 0, gid)
            os.chmod(d, 0o750)
            # The namespaces are made by the RUN ACCOUNT, so it owns the user
            # namespace (and only that one), and are pinned by bind mounts.
            holder = subprocess.Popen(
                ["setpriv", f"--reuid={pw.pw_uid}", f"--regid={gid}", "--clear-groups", "--",
                 "unshare", "--user", "--net", "--", "sleep", "60"],
                env=_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            _wait_for_namespaces(holder.pid)
            proc = Path(f"/proc/{holder.pid}")
            (proc / "setgroups").write_text("deny")
            (proc / "uid_map").write_text(f"0 {pw.pw_uid} 1")
            (proc / "gid_map").write_text(f"0 {gid} 1")
            for f in ("user", "net"):
                (d / f).touch(mode=0o640)
                _sh(["mount", "--bind", str(proc / "ns" / f), str(d / f)])
            _sh(["ip", "link", "add", ifn, "type", "veth", "peer", "name", INNER_IFACE,
                 "netns", str(holder.pid)])
            _sh(["ip", "addr", "add", f"{host_ip}/30", "dev", ifn])
            _sh(["ip", "link", "set", ifn, "up"])
            with contextlib.suppress(OSError):
                Path(f"/proc/sys/net/ipv6/conf/{ifn}/disable_ipv6").write_text("1\n")
            inside = ["nsenter", f"--net={d / 'net'}", "--"]
            _sh(inside + ["ip", "link", "set", "lo", "up"])
            _sh(inside + ["ip", "addr", "add", f"{inner_ip}/30", "dev", INNER_IFACE])
            _sh(inside + ["ip", "link", "set", INNER_IFACE, "up"])
            _sh(inside + ["ip", "route", "add", "default", "via", host_ip])
            # No IPv6 inside: nothing could route it, and the rules drop it anyway.
            _sh(inside + ["sh", "-c", "for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; "
                                      "do echo 1 > \"$f\"; done"], check=False)
            for argv in cable_filter(nid, inner_ip, scope, [a for a in _own_addresses() if a != host_ip]):
                _sh(argv)
            _load_table(table_name(nid), render_rules(nid, inner_ip, scope))
            if not _forwarding():
                _load_table(GUARD_TABLE, render_guard())
                (BASE / ".forwarding").write_text(json.dumps(_settings_forwarding_moves()) + "\n")
                FORWARD_FILE.write_text("1\n")
            info = {"unit": unit, "iface": ifn, "host": host_ip, "inner": inner_ip,
                    "networks": [str(n) for n in scope], "created": int(time.time())}
            (d / "info.json").write_text(json.dumps(info) + "\n")
            os.chmod(d / "info.json", 0o640)
            os.chown(d / "info.json", 0, gid)
        except BaseException:
            with contextlib.suppress(PnetError):
                _teardown_dir(d)
            _release_forwarding()
            raise
        finally:
            if holder is not None:
                holder.kill()
                holder.wait()
    return d, inner_ip


def selftest(svc_user: str) -> str:
    """`agenti verify`: make a private network for a pretend run (scope: a
    documentation range, nothing is sent), check every part of it, remove it,
    and check that nothing is left. Returns a one-line summary; raises PnetError."""
    unit = "agenti-verify-pnet.service"
    was_on, before = _forwarding(), _settings_forwarding_moves()
    d, _ = setup(unit, ["192.0.2.0/24"], svc_user)
    try:
        info = _read_info(d)
        ifn = info.get("iface", "")
        checks = {
            "the namespaces are pinned": all(os.path.ismount(d / f) for f in ("user", "net")),
            "this machine's end of the cable is up": "UP" in _sh(["ip", "-br", "link", "show", ifn]).stdout,
            "the inside has its address and route": f"default via {info.get('host')}" in _sh(
                ["nsenter", f"--net={d / 'net'}", "--", "ip", "-4", "route"]).stdout,
            "the scope rules are loaded": "192.0.2.0/24" in _sh(
                ["nft", "list", "table", "inet", table_name(d.name)]).stdout,
            "the cable's own filter is loaded": "192.0.2.0/24" in _sh(["tc", "filter", "show", "dev", ifn, "ingress"]).stdout,
            "forwarding is on": _forwarding(),
        }
        bad = [k for k, ok in checks.items() if not ok]
        if bad:
            raise PnetError("private network self-test: " + "; ".join(f"NOT {b}" for b in bad))
    finally:
        teardown(unit)
    left = [x for x in ("namespaces" if d.exists() else "",
                        "interface" if _sh(["ip", "link", "show", iface_name(net_id(unit))], check=False).returncode == 0 else "",
                        "rules" if _sh(["nft", "list", "table", "inet", table_name(net_id(unit))], check=False).returncode == 0 else "",
                        "forwarding" if _forwarding() != was_on else "",
                        "network settings" if any(before.get(k, v) != v for k, v in _settings_forwarding_moves().items()) else "") if x]
    if left:
        raise PnetError(f"private network self-test: teardown left these behind: {', '.join(left)}")
    return (f"private network: made, checked and removed (cable, inside route, scope rules"
            f"{', forwarding switched on and back off' if not was_on else ''})")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="private_net.py", allow_abbrev=False,
                                 description="The private network of a run's programs whose options are not checked.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", allow_abbrev=False, help="make (or remake) a run's private network; prints its folder, then its inside address")
    s.add_argument("--unit", required=True)
    s.add_argument("--svc-user", required=True)
    s.add_argument("networks", nargs="+")
    t = sub.add_parser("teardown", allow_abbrev=False, help="remove a run's private network")
    t.add_argument("--unit", required=True)
    sub.add_parser("sweep", allow_abbrev=False, help="remove the private networks of runs that are not running")
    sub.add_parser("check", allow_abbrev=False, help="can this machine make private networks? (reasons, one per line)")
    v = sub.add_parser("selftest", allow_abbrev=False, help="make, check and remove a pretend run's private network")
    v.add_argument("--svc-user", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "setup":
            print(*setup(a.unit, a.networks, a.svc_user), sep="\n")
        elif a.cmd == "teardown":
            teardown(a.unit)
        elif a.cmd == "sweep":
            for u in sweep():
                print(f"removed the private network of {u}")
        elif a.cmd == "check":
            problems = host_problems()
            print("\n".join(problems) if problems else "ok")
            return 3 if problems else 0
        elif a.cmd == "selftest":
            print(selftest(a.svc_user))
    except PnetError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

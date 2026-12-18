#!/usr/bin/env python3
"""test_private_net.py: the private network of a run's programs whose options
are not checked (private_net.py; user's decision 2026-12-17).

    python3 shared/test_private_net.py

No root, no namespaces, no nftables: what is pinned here is what root WRITES
(the firewall rules, the guard, the addresses it picks) and what it refuses.
That the rules hold against masscan and a forged source, and that a whole
setup/teardown leaves nothing behind, is proven live (`sudo agenti verify`
runs the self-test; docs/hardening.md, "Unlocked programs").
"""
import ipaddress
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import private_net as pn  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


N = ipaddress.ip_network
print("names")
unit = "agenti-web-deep-check-instance@alice.run-1a2b3c4d.service"
nid = pn.net_id(unit)
check("one id per unit, 10 hex characters", (len(nid), nid == pn.net_id(unit), nid != pn.net_id(unit + "x")),
      (10, True, True))
check("the interface name fits the kernel's 15 characters and says what it is",
      (len(pn.iface_name(nid)) <= 15, pn.iface_name(nid).startswith("agp")), (True, True))
check("the table is Agenti's own, one per run", pn.table_name(nid), "agenti_pnet_" + nid)

print("addresses")
check("only the scope's IPv4 networks are reachable (the network has no IPv6)",
      [str(n) for n in pn.ipv4_networks(["10.0.0.0/24", "2001:db8::/64", "192.0.2.7"])],
      ["10.0.0.0/24", "192.0.2.7/32"])
b = pn.choose_block([N("10.0.0.0/24")], set(), [])
check("the first block is from RFC 2544's benchmarking range, a /30", (str(b), b.subnet_of(pn.POOL)),
      ("198.18.0.0/30", True))
check("this machine's end is .1, the inside .2", pn.addresses(b), ("198.18.0.1", "198.18.0.2"))
check("a block another run holds is skipped", str(pn.choose_block([], {"198.18.0.0/30"}, [])), "198.18.0.4/30")
check("a block overlapping the run's scope is skipped",
      str(pn.choose_block([N("198.18.0.0/29")], set(), [])), "198.18.0.8/30")
check("a block overlapping this machine's own addresses or routes is skipped",
      str(pn.choose_block([], set(), [N("198.18.0.0/24")])), "198.18.1.0/30")
try:
    pn.choose_block([N("198.18.0.0/15")], set(), [])
    check("a scope covering the whole range is refused", "no error", "PnetError")
except pn.PnetError as e:
    check("a scope covering the whole range is refused, saying why", "no free address block" in str(e), True)

print("the rules root writes")
rules = pn.render_rules(nid, "198.18.0.2", [N("10.0.0.0/24"), N("10.0.1.5/32")])
ifn = pn.iface_name(nid)
lines = [ln.strip() for ln in rules.splitlines()]
check("the scope set holds exactly the run's networks", "elements = { 10.0.0.0/24, 10.0.1.5/32 }" in lines, True)
check("nothing but IPv4 leaves the cable", f'iifname "{ifn}" meta nfproto != ipv4 counter drop' in lines, True)
check("a forged source is dropped", f'iifname "{ifn}" ip saddr != 198.18.0.2 counter drop' in lines, True)
check("anything not to the scope is dropped", f'iifname "{ifn}" ip daddr != @scope counter drop' in lines, True)
check("only replies come back in",
      (f'oifname "{ifn}" ct state established,related accept' in lines, f'oifname "{ifn}" counter drop' in lines),
      (True, True))
check("nothing from the cable reaches this machine itself", f'iifname "{ifn}" counter drop' in lines, True)
check("the scans leave with this machine's address",
      f'ip saddr 198.18.0.2 oifname != "{ifn}" masquerade' in lines, True)
check("every drop of the cable's traffic comes before the one rule that lets replies through",
      max(lines.index(f'iifname "{ifn}" meta nfproto != ipv4 counter drop'),
          lines.index(f'iifname "{ifn}" ip saddr != 198.18.0.2 counter drop'),
          lines.index(f'iifname "{ifn}" ip daddr != @scope counter drop'))
      < lines.index(f'oifname "{ifn}" ct state established,related accept'), True)
check("no chain accepts anything from the cable (an accept here could never override a drop anyway)",
      [ln for ln in lines if ln.startswith(f'iifname "{ifn}"') and ln.endswith("accept")], [])
try:
    pn.render_rules(nid, "198.18.0.2", [])
    check("rules for an empty scope are refused", "rendered", "PnetError")
except pn.PnetError:
    check("rules for an empty scope are refused", True, True)
guard = pn.render_guard()
check("the guard forwards nothing but the private networks' traffic",
      [ln.strip() for ln in guard.splitlines() if ln.strip().startswith(("iifname", "oifname", "counter"))],
      ['iifname "agp*" return', 'oifname "agp*" return', "counter drop"])
check("the rule set parses as nftables syntax: no reserved word as a chain name (fwd is one)",
      [ln for ln in lines + [g.strip() for g in guard.splitlines()] if ln.startswith("chain fwd")], [])

print("the firewall checks")
ruleset = {"nftables": [
    {"metainfo": {"version": "1.1.7"}},
    {"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "hook": "forward", "policy": "drop"}},
    {"chain": {"family": "inet", "table": "agenti_pnet_abc", "name": "pnet_forward", "hook": "forward",
               "policy": "drop"}},
    {"chain": {"family": "inet", "table": "fw", "name": "fwd_ok", "hook": "forward", "policy": "accept"}},
    {"chain": {"family": "inet", "table": "fw", "name": "in", "hook": "input", "policy": "drop"}},
]}
check("a forward chain with a drop policy (Docker's) blocks the private networks; ours and others do not",
      pn.forward_blockers(ruleset), ["ip filter FORWARD"])
check("an empty rule set blocks nothing", pn.forward_blockers({}), [])
check("iptables-legacy: a DROP policy on FORWARD is found",
      (pn.legacy_forward_drop("-P FORWARD DROP\n-A FORWARD -j X"), pn.legacy_forward_drop("-P FORWARD ACCEPT")),
      (True, False))

print("teardown removes only its own, and gives forwarding back")
tmp = Path(subprocess.run(["mktemp", "-d"], capture_output=True, text=True).stdout.strip())
pn.BASE = tmp
ran: list[list[str]] = []
pn._sh = lambda argv, **kw: (ran.append(argv), subprocess.CompletedProcess(argv, 0, "", ""))[1]
fw = tmp / "ip_forward"; fw.write_text("1\n")
pn.FORWARD_FILE = fw
mine, other = tmp / pn.net_id(unit), tmp / pn.net_id("agenti-x-instance@bob.run-00000000.service")
for d, u in ((mine, unit), (other, "agenti-x-instance@bob.run-00000000.service")):
    d.mkdir()
    (d / "info.json").write_text(json.dumps({"unit": u, "iface": pn.iface_name(d.name), "inner": "198.18.0.2"}))
(tmp / ".forwarding").write_text("on\n")
pn.teardown(unit)
check("its folder goes, the other run's stays", (mine.exists(), other.exists()), (False, True))
check("its rules and its cable are deleted",
      [a for a in ran if a[:2] in (["nft", "delete"], ["ip", "link"])],
      [["nft", "delete", "table", "inet", pn.table_name(mine.name)], ["ip", "link", "del", pn.iface_name(mine.name)]])
check("forwarding stays on while another private network exists", fw.read_text(), "1\n")
pn._unit_state = lambda u: "active"
ran.clear()
check("the sweep leaves a running run's network alone", (pn.sweep(), other.exists()), ([], True))
pn._unit_state = lambda u: "inactive"
check("...and removes a finished run's", (pn.sweep(), other.exists()), (["agenti-x-instance@bob.run-00000000.service"], False))
check("the last one gone: forwarding back off and the guard removed",
      (fw.read_text(), ["nft", "delete", "table", "inet", pn.GUARD_TABLE] in ran, (tmp / ".forwarding").exists()),
      ("0\n", True, False))
fw.write_text("1\n"); ran.clear()
pn.teardown(unit)
check("forwarding that was on before Agenti (no marker) is never switched off", fw.read_text(), "1\n")
(tmp / "not-ours").mkdir(); (tmp / "0123456789").symlink_to(tmp / "not-ours")
check("a folder not named like ours, or a link, is never treated as a private network", pn._existing(), [])
subprocess.run(["rm", "-rf", str(tmp)])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

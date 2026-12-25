#!/usr/bin/env python3
"""test_recon_programs.py — the argument rules for recon programs
(shared/recon_programs.py) and the run_scan validator built on them.

    python3 shared/test_recon_programs.py

No root, no network, no SDK. Nothing here runs a scan: the rules are pure
text-in, text-out. What each section pins down:
  * every way audit run 1 reached a host outside the scope (F03) is refused;
  * every argument-rule bypass it found (F01: quoted, attached, abbreviated
    and unlisted options; F02: the raw string checked, a different argv run)
    is refused, because only listed options pass and the checked argv is the
    one that runs;
  * the ordinary recon commands an agent needs are still accepted;
  * every program the catalog can offer has rules, so none is left unguarded;
  * exclusions (out_of_scope) and IPv6-vs-IPv4 checks behave (F05).
"""
import ipaddress
import json
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import recon_programs as rp  # noqa: E402
import run_report  # noqa: E402
import scope_cidr  # noqa: E402
import tool_registry as tr  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


SCOPE = scope_cidr.CIDRScope("enum")
CEILING = SCOPE.ceiling_from_engagement(SimpleNamespace(in_scope=["10.0.0.0/24"], out_of_scope=[]))
NARROW = SCOPE.narrow(CEILING, "10.0.0.5", required=True)
CATALOG = json.loads((HERE / "tool-catalog.json").read_text())
ALL = {p["name"] for p in CATALOG["baseline_programs"]} | {p["name"] for p in CATALOG["programs"]}


def verdict(cmd, scope=NARROW):
    ok, reason, argv = tr.check_shell_command(
        cmd, allowed_binaries=ALL, denied_patterns=list(tr.RECON_DENIED_PATTERNS),
        scope=SCOPE, scope_ceiling=scope)
    return ok, reason, argv


section("F03: targets the old regex never saw are refused (run narrowed to 10.0.0.5)")
for cmd in ("nmap -sV 10.0.0.5.attacker.example", "nmap -sV 10.0.0.5 scanme.example",
            "nmap -sV 10.0.0.5 134744072", "nmap -sV 10.0.0.5-255", "nmap -sV 10.0.0.5,6,200",
            "nmap -sV 10.0.0.5 10.0-255.0-255.5", "nmap -6 -sV 10.0.0.5 2001:db8::1",
            "nmap -sV 10.0.0.5 -iL /etc/hosts", "curl -I http://8.8.8.8/#@10.0.0.5",
            "curl -I http://8.8.8.8/?x=@10.0.0.5", "nmap -sV 10.0.0.5 localhost",
            "nmap -sV --dns-servers=8.8.8.8 10.0.0.5", "curl -I -x8.8.8.8:3128 http://10.0.0.5/",
            "curl -I --proxy=8.8.8.8:3128 http://10.0.0.5/",
            "nmap --script=targets-asn --script-args=targets-asn.asn=15169 10.0.0.5",
            "nmap 8.8.8.8", "nmap scanme.example", "curl -I http://10.0.0.[5-6]/",
            "curl -L http://10.0.0.5/", "dig +trace example.com", "dig @8.8.8.8 example.com",
            "whatweb http://10.0.0.6/", "gobuster dns -d corp.example -w /usr/share/wordlists/x"):
    check(f"refused: {cmd}", verdict(cmd)[0], False)

section("F01/F02: option smuggling is refused because only listed options pass")
for cmd in ("netexec smb 10.0.0.5 -x whoami", "netexec smb 10.0.0.5 '-x' whoami",
            "netexec smb 10.0.0.5 -xwhoami", "netexec smb 10.0.0.5 --put-file a b",
            "netexec smb 10.0.0.5 --put a b", "netexec smb 10.0.0.5 -M spider_plus",
            "netexec smb 10.0.0.5 --sa", "netexec mssql 10.0.0.5 -q x",
            "smbclient //10.0.0.5/c -c 'put x'", "smbclient //10.0.0.5/c --command=deltree",
            "smbclient //10.0.0.5/c -Tx a.tar", "rpcclient -c 'deletedomuser x' 10.0.0.5",
            "curl -X POST http://10.0.0.5/", "curl -d a=1 http://10.0.0.5/",
            "curl -o /tmp/x http://10.0.0.5/", "curl -sx http://10.0.0.5/",
            "nmap -sI 10.0.0.9 10.0.0.5", "nmap -oN /tmp/x 10.0.0.5", "nmap --script=vuln 10.0.0.5",
            "nmap -sC 10.0.0.5", "nmap -A 10.0.0.5", "nmap -- 10.0.0.5",
            "masscan -p80 --rate 100000 10.0.0.0/24", "snmpwalk -v3 -u x 10.0.0.5",
            "ldapsearch -x -D cn=admin -w pw -H ldap://10.0.0.5", "ldapsearch -H ldap://10.0.0.5 -b ''", "ldapsearch -x -b ''",
            "smbmap -H 10.0.0.5 -x whoami", "smbmap -H 10.0.0.5 --upload a b",
            "netexec smb 10.0.0.5 -u /usr/share/wordlists/users.txt -p x",
            "/usr/bin/nmap 10.0.0.5", "python3 -c 'print(1)'", "bash -c id",
            "GetUserSPNs.py CORP/ -no-pass -dc-ip 10.0.0.10 -outputfile /tmp/x",
            "hashcat -m 1000 x"):
    check(f"refused: {cmd}", verdict(cmd)[0], False)

section("ordinary recon commands are still accepted")
GOOD = ("nmap -sV -p 22,80,443 10.0.0.5", "nmap -sV -p- 10.0.0.5", "nmap -sV -T4 -p80 10.0.0.5",
        "nmap -sn 10.0.0.5", "nmap -sV --top-ports 100 --open 10.0.0.5",
        "nmap -sV --script=http-title,ssl-cert -p 443 10.0.0.5", "ping -c 3 10.0.0.5",
        "dig @10.0.0.5 corp.example AXFR", "dig @10.0.0.5 -x 10.0.0.5 +short",
        "curl -sI http://10.0.0.5/", "curl -sk https://10.0.0.5:8443/login -H 'Accept: */*'",
        "nikto -h 10.0.0.5 -p 80", "nikto -h http://10.0.0.5:8080/",
        "gobuster dir -u http://10.0.0.5/ -w /usr/share/wordlists/dirb/common.txt -q",
        "whatweb http://10.0.0.5/", "enum4linux-ng -A 10.0.0.5", "rpcclient -U '' -N -c enumdomusers 10.0.0.5",
        "smbclient -N -L 10.0.0.5", "smbclient -N //10.0.0.5/public -c ls",
        "netexec smb 10.0.0.5 -u '' -p '' --shares", "nxc ldap 10.0.0.5 -u '' -p '' --users",
        "GetUserSPNs.py CORP.LOCAL/ -no-pass -dc-ip 10.0.0.5", "impacket-GetNPUsers CORP.LOCAL/ -dc-ip 10.0.0.5",
        "GetNPUsers.py CORP.LOCAL/j.doe -no-pass -dc-ip 10.0.0.5",
        "sslscan --no-colour 10.0.0.5:443", "sslyze --certinfo 10.0.0.5:443", "whois 10.0.0.5",
        "traceroute -n 10.0.0.5", "nbtscan 10.0.0.5",
        "showmount -e 10.0.0.5", "smbmap -H 10.0.0.5 -u '' -p ''", "snmpwalk -v2c -c public 10.0.0.5 system",
        "ldapsearch -x -H ldap://10.0.0.5 -s base -b '' namingContexts", "ike-scan -M 10.0.0.5",
        "wafw00f http://10.0.0.5/")
for cmd in GOOD:
    ok, reason, _ = verdict(cmd)
    check(f"accepted: {cmd}", (ok, reason), (True, "ok"))

section("a request the model writes only looks (audit run 4, F53)")
for cmd in ("whatweb http://10.0.0.5/admin/users/delete?id=7", "whatweb http://10.0.0.5/admin/users/delete", "whatweb http://10.0.0.5/index.php?id=7",
            "whatweb http://10.0.0.5/view/../../../etc/passwd", "whatweb http://10.0.0.5/a/%252e%252e/%252e%252e/etc/passwd",
            "curl -s 'http://10.0.0.5/view?page=..%2f..%2fetc%2fpasswd'", "curl -s 'http://10.0.0.5/shell.php?cmd=id'", "curl -s 'http://10.0.0.5/fetch?url=http://10.0.0.6/'",
            "curl -s 'http://10.0.0.5/cart?action=remove'", "curl -s --path-as-is http://10.0.0.5/", "curl -s http://10.0.0.5/ -H 'Authorization: Basic YTpi'",
            "curl -s http://10.0.0.5/ -H 'X-HTTP-Method-Override: DELETE'", "curl -s http://10.0.0.5/ -A '() { :; }; /bin/id'", "curl -s http://10.0.0.5/ -H 'Accept: ../../etc/passwd'",
            "nikto -h http://10.0.0.5/admin/reset.php", "wafw00f http://10.0.0.5/?x=1", "gobuster dir --url=http://10.0.0.5/?a=1 -w /usr/share/wordlists/dirb/common.txt"):
    check(f"refused: {cmd}", verdict(cmd)[0], False)
for cmd in ("whatweb http://10.0.0.5/shop/index.php", "curl -s 'http://10.0.0.5/search?q=printer'", "curl -s 'http://10.0.0.5/api/v1/status?format=json'",
            "curl -s http://10.0.0.5/ -H 'Host: intranet.example' -A 'Mozilla/5.0 (Linux)'", "curl -sI http://10.0.0.5/release-notes/removed-features.html",
            "curl -s http://10.0.0.5/address/"):
    check(f"still allowed: {cmd}", verdict(cmd)[0], True)
import tempfile as _tf  # noqa: E402
_wl = Path(_tf.mkdtemp())
for _n, _text, _bad in (("names", "admin\nlogin\nWanted%2e%2e%2e\ndelete\n", False), ("climb", "admin\n../../etc/hosts\n", True), ("sql", "x\n' or 1=1--\n", True), ("cmd", "a;id\n", True)):
    (_wl / _n).write_text(_text)
    check(f"a word list of {_n} is {'refused' if _bad else 'fine'}", rp._lists_attacks(str(_wl / _n)), _bad)

section("audit run 3: dig's server serves every query (F16); no netexec ssh (F46)")
for cmd, want in (("dig corp.example @10.0.0.5", ["dig", "@10.0.0.5", "corp.example"]),
                  ("dig a.corp.example @10.0.0.5 b.corp.example", ["dig", "@10.0.0.5", "a.corp.example", "b.corp.example"]),
                  ("dig -x 10.0.0.9 @10.0.0.5", ["dig", "@10.0.0.5", "-x", "10.0.0.9"]),
                  ("dig -t MX corp.example @10.0.0.5", ["dig", "@10.0.0.5", "-t", "MX", "corp.example"])):
    check(f"rewritten server-first: {cmd}", verdict(cmd)[2], want)
check("two @servers are refused", verdict("dig @10.0.0.5 a.example @10.0.0.6 b.example")[0], False)
check("a dig with no @server is refused (it would ask the host's resolver)", verdict("dig corp.example")[0], False)
for cmd in ("netexec ssh 10.0.0.5 -u a -p x", "nxc ssh 10.0.0.5 -u a -p x"):
    check(f"refused: {cmd}", verdict(cmd)[0], False)

section("what was only seen in a sweep, not assessed")
def _dev(address, *ports, top=0, every=False, silent=False):
    d = run_report.Device(address, answered=not silent, top_ports=top, port_ranges=[[1, 65_535]] if every else [])
    d.services = {f"{p}/tcp": run_report.Service(p, "tcp") for p in ports}
    return d


SWEPT = [_dev("10.0.0.1", 445, top=20), _dev("10.0.0.2"), _dev("10.0.0.3", top=1000), _dev("10.0.0.4", top=1000, silent=True)]
only = lambda *cmds, **kw: [a for a, _ in rp.only_seen(SWEPT, list(cmds), **{"all_ports": False, **kw})]  # noqa: E731
check("open ports or no port scan at all; not one with nothing open, nor one that is silent", only("nmap -sn 10.0.0.0/29"), ["10.0.0.1", "10.0.0.2"])
check("a port scan and a name lookup are not a look", only("nmap -sT --top-ports 20 10.0.0.1", "dig @10.0.0.1 -x 10.0.0.2"), ["10.0.0.1", "10.0.0.2"])
check("an SNMP object number is not an address", [rp._nets(t) for t in ("1.3.6.1.2.1.1.10.0.0.1", ".1.3.6.1.2.1", "10.0.0.5.6.7.8")], [[], [], []])
check("versions or a program made for it are", only("nmap -sT -sV 10.0.0.1", "enum4linux-ng -A 10.0.0.2"), [])
check("...not over a whole network", only("nmap -sT -sV 10.0.0.0/24"), ["10.0.0.1", "10.0.0.2"])
check("every port asked for: each that answers, until it was done", only("nmap -sV 10.0.0.1 10.0.0.2", all_ports=True), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
check("an address the target names and nobody touched", rp.only_seen([], [], all_ports=False, single=[ipaddress.ip_address("10.0.0.9")]), [("10.0.0.9", "nothing")])
check("a silent address the target names is asked about until its usual ports were looked at", [
    rp.only_seen([d], [], all_ports=every, single=[ipaddress.ip_address(d.address)]) != [] for d, every in (
        (_dev("10.0.0.7", top=20, silent=True), False), (_dev("10.0.0.7", top=1000, silent=True), False), (_dev("10.0.0.7", top=1000, silent=True), True),
        (_dev("10.0.0.7", every=True, silent=True), True))], [True, False, True, False])
check("a subagent answers for its own hosts", only(within=[ipaddress.ip_network("10.0.0.2/32")]), ["10.0.0.2"])

section("a lookup that would stop before it asked anything is refused with the way that works")
ok, reason, _ = verdict("GetNPUsers.py CORP.LOCAL/ -no-pass -dc-ip 10.0.0.5")
check("GetNPUsers without a user name but with -no-pass", (ok, "leave -no-pass out" in reason), (False, True))

section("the checked argv is exactly what runs")
check("prepended safety switches are in the argv",
      verdict("whatweb http://10.0.0.5/")[2], ["whatweb", "--follow-redirect=never", "--color=never", "http://10.0.0.5/"])
check("a quoted option is the same token as an unquoted one, and both are refused",
      [verdict(c)[0] for c in ("netexec smb 10.0.0.5 -x whoami", 'netexec smb 10.0.0.5 "-x" whoami')], [False, False])
check("values are passed as separate tokens", verdict("nmap -sV -p 22 10.0.0.5")[2],
      ["nmap", "-n", "--unprivileged", "-sV", "-p", "22", "10.0.0.5"])

section("audit run 2: every host value checked, each option once, argv as given")
for cmd in ("nikto -h 10.0.0.5 -h 10.0.0.6", "nikto -h 10.0.0.5 -host 10.0.0.6", "nikto -h 10.0.0.6",
            "nikto -h http://10.0.0.5/,10.0.0.6", "nikto -h 10.0.0.5,10.0.0.6",
            "ldapsearch -x -H 'ldap://10.0.0.5,ldap://10.0.0.6'",
            "ldapsearch -x -H 'ldap://10.0.0.5/x,ldap://10.0.0.6'", "ldapsearch -x -H 'ldap://10.0.0.5/??sub'",
            "curl -sI 'http://10.0.0.5/a;b'", "whatweb 'http://10.0.0.5/,10.0.0.6'",
            "sslscan 10.0.0.5:443 --sni-name 10.0.0.6", "sslscan --sni-name x.example 10.0.0.5:443",
            "sslscan 10.0.0.5:443 --no-colour", "sslscan 10.0.0.5:443 10.0.0.5:8443",
            "netexec smb 10.0.0.5 -u x -p ../run-config.json", "netexec smb 10.0.0.5 -u x -p a/b",
            "netexec smb 10.0.0.5 -u x -p .hidden", "netexec smb 10.0.0.5 -u .x -p ''",
            "nmap -p 22 -p 80 10.0.0.5", "nmap -sV -sV 10.0.0.5", "curl -sI -s http://10.0.0.5/",
            "gobuster dir -u http://10.0.0.5/ --url http://10.0.0.6/ -w /usr/share/wordlists/dirb/common.txt",
            "smbmap -H 10.0.0.5 --host-ip 10.0.0.6"):
    check(f"refused: {cmd}", verdict(cmd)[0], False)
for cmd in ("sslyze fd00:443::5", "sslscan fd00:443::5"):
    try:
        rp.check(cmd)
        check(f"a bare IPv6 address is refused: {cmd}", "accepted", "refused")
    except rp.ArgError as e:
        check(f"a bare IPv6 address is refused: {cmd}", "in brackets" in str(e), True)
check("a bracketed IPv6 address is the checked target", rp.check("sslyze [fd00::5]:443").targets, ["fd00::5/128"])
for cmd in ("sslscan --sni-name=www.example 10.0.0.5:443", "sslscan --timeout=5 10.0.0.5:443",
            "netexec smb 10.0.0.5 -u admin -p 'Summer2026!'", "nikto -host http://10.0.0.5/"):
    check(f"accepted: {cmd}", verdict(cmd)[:2], (True, "ok"))
check("nmap always gets -n (the run's fence blocks DNS; a lookup would hang)",
      verdict("nmap -sT -p 22 10.0.0.5")[2], ["nmap", "-n", "--unprivileged", "-sT", "-p", "22", "10.0.0.5"])
check("...and once only when the model also gives -n",
      verdict("nmap -n -sT -p 22 10.0.0.5")[2], ["nmap", "-n", "--unprivileged", "-sT", "-p", "22", "10.0.0.5"])
check("nmap always gets --unprivileged: Kali's wrapper adds --privileged, and a run has no raw sockets "
      "(a scan without -sT failed 'Operation not permitted', live test 2026-12-17)",
      (verdict("nmap -sV -p 21 10.0.0.5")[2], verdict("nmap --unprivileged -sV -p 21 10.0.0.5")[2]),
      (["nmap", "-n", "--unprivileged", "-sV", "-p", "21", "10.0.0.5"],) * 2)
check("...and --privileged is refused", verdict("nmap --privileged -sV 10.0.0.5")[0], False)
check("an attached value runs as typed", verdict("nmap -sV -p80 10.0.0.5")[2], ["nmap", "-n", "--unprivileged", "-sV", "-p80", "10.0.0.5"])
check("an --opt=value runs as typed", verdict("nmap --script=http-title 10.0.0.5")[2],
      ["nmap", "-n", "--unprivileged", "--script=http-title", "10.0.0.5"])
check("netexec --shares never write-checks", verdict("netexec smb 10.0.0.5 -u '' -p '' --shares")[2][-1],
      "--no-write-check")
check("smbmap never write-checks", "--no-write-check" in verdict("smbmap -H 10.0.0.5 -u '' -p ''")[2], True)

section("every program the catalog can offer has rules")
missing = sorted(n for n in ALL if rp.program_for(n) is None)
check("no baseline or catalog program is without a rule table", missing, [])
check("every example in the rules is accepted (inside 10.0.0.0/8)",
      [e for p in {id(p): p for p in rp.PROGRAMS.values()}.values() for e in p.examples
       if not tr.check_shell_command(e, allowed_binaries=ALL, denied_patterns=[], scope=SCOPE,
                                     scope_ceiling=[ipaddress.ip_network("10.0.0.0/8")])[0]], [])

section("F05: exclusions, and IPv6 against an IPv4 scope")
ceil = SCOPE.ceiling_from_engagement(SimpleNamespace(in_scope=["10.0.0.0/24 (lab)"],
                                                     out_of_scope=["10.0.0.9 (printer)", "10.0.0.128/25"]))
check("an excluded host is refused", verdict("nmap 10.0.0.9", ceil)[0], False)
check("an excluded subnet is refused", verdict("nmap 10.0.0.200", ceil)[0], False)
check("a range overlapping an exclusion is refused", verdict("nmap 10.0.0.0/24", ceil)[0], False)
check("a host beside the exclusion is accepted", verdict("nmap 10.0.0.10", ceil)[0], True)
check("an IPv6 target against an IPv4 scope is a clean refusal, not a crash",
      SCOPE.contains("2001:db8::1", [ipaddress.ip_network("10.0.0.0/24")])[0], False)
try:
    SCOPE.ceiling_from_engagement(SimpleNamespace(in_scope=["10.0.0.0/24"], out_of_scope=["the printer"]))
    check("an unparseable exclusion refuses the run", "allowed", "refused")
except SystemExit as e:
    check("an unparseable exclusion refuses the run", "out_of_scope" in str(e), True)
try:
    SCOPE.narrow(ceil, "10.0.0.9", required=True)
    check("-t naming an excluded host refuses the run", "allowed", "refused")
except SystemExit as e:
    check("-t naming an excluded host refuses the run", "outside the authorized" in str(e), True)

section("audit run 2: an IPv4 host written in IPv6 form is the same host")
mceil = SCOPE.ceiling_from_engagement(SimpleNamespace(in_scope=["10.0.0.0/24"], out_of_scope=["::ffff:10.0.0.9"]))
check("an exclusion written ::ffff:10.0.0.9 excludes 10.0.0.9", verdict("nmap 10.0.0.9", mceil)[0], False)
check("...and the target spelled ::ffff:10.0.0.9", verdict("nmap ::ffff:10.0.0.9", mceil)[0], False)
check("...a neighbor is still allowed", verdict("nmap 10.0.0.10", mceil)[0], True)
mceil = SCOPE.ceiling_from_engagement(SimpleNamespace(in_scope=["::ffff:10.0.0.0/120"], out_of_scope=["10.0.0.9"]))
check("an in_scope range in mapped form is the IPv4 range", [str(n) for n in mceil][:1], ["10.0.0.0/29"])
check("...and an IPv4 exclusion inside it is applied", verdict("nmap 10.0.0.9", mceil)[0], False)
check("a mapped target is checked as IPv4", SCOPE.contains("::ffff:10.0.0.5", NARROW), (True, "in scope"))

section("a built agent's program with its options unchecked (user's decision, 2026-12-17)")


def unchecked(cmd, progs=frozenset({"nmap", "mytool"})):
    return tr.check_shell_command(cmd, allowed_binaries=ALL | {"mytool"},
                                  denied_patterns=list(tr.RECON_DENIED_PATTERNS),
                                  scope=SCOPE, scope_ceiling=NARROW, unchecked=progs)


check("an option nmap's table refuses runs when its checks are off, as typed",
      unchecked("nmap --script vuln -oN out.txt 10.0.0.5"),
      (True, "ok (options not checked)", ["nmap", "--script", "vuln", "-oN", "out.txt", "10.0.0.5"]))
check("...while the same command with checks on is refused", verdict("nmap --script vuln -oN out.txt 10.0.0.5")[0], False)
check("an address outside the scope is still refused, wherever it appears",
      unchecked("mytool --target=10.0.0.6 --via http://10.9.9.9/x")[0], False)
check("...an in-scope address anywhere is fine", unchecked("mytool --target=10.0.0.5")[0], True)
check("a program by path is refused", unchecked("/usr/bin/nmap 10.0.0.5")[1], "give the program by name (nmap), not by path")
check("shell characters are still refused (nothing runs through a shell)", unchecked("nmap 10.0.0.5; id")[0], False)
check("a program not on the agent's allow-list is refused even if named unchecked",
      tr.check_shell_command("othertool 10.0.0.5", allowed_binaries=ALL, denied_patterns=[], scope=SCOPE,
                             scope_ceiling=NARROW, unchecked=frozenset({"othertool"}))[0], False)
check("a program with checks on in the same agent keeps them", unchecked("dig --bogus-option 10.0.0.5")[0], False)

# What the agent is told of its programs: it knew none of their names until 2026-12-23.
told = rp.briefing({"nmap": "port scanner.", "smbclient": "SMB client", "mytool": "an installed program", "dig": "DNS"}, frozenset({"mytool", "dig"}))
check("every program is named with its purpose", all(f"- {n}: {p}" in told for n, p in (("nmap", "port scanner. E.g. nmap"), ("smbclient", "SMB client. E.g. smbclient"), ("mytool", "an installed program\n"))), True)
check("...with no example of ours for one whose options are not checked", "- dig: DNS\n" in told, True)
check("nmap's limits and scripts are said", "-sS, -sU, -O" in told and "smb2-security-mode" in told, True)
check("a name server is asked for the others' names, by an agent with dig", ["dig @server -x" in rp.briefing({n: "x"}) for n in ("dig", "nmap")], [True, False])
check("what Windows does by design is told to an agent with netexec", ["not a weakness" in rp.briefing({n: "x"}) for n in ("netexec", "nmap")], [True, False])
check("...only to an agent that has nmap with checks", ["-sS, -sU" in rp.briefing({"nmap": "x"}, u) for u in (frozenset(), frozenset({"nmap"}))] + ["-sS, -sU" in rp.briefing({"dig": "x"})], [True, False, False])
check("only its own programs are suggested", ("(139, 445): smbclient\n" in told, "netexec" in told, "a website" in told), (True, False, False))
for name in {n for g in rp._REACH_FOR for n in g.programs}:
    check(f"a suggested program exists: {name}", rp.program_for(name) is not None, True)
from ipaddress import ip_network as _net  # noqa: E402


def _host(address, *services):
    return run_report.Device(address, services={f"{p}/tcp": run_report.Service(p, "tcp", n) for p, n in services})


HOSTS = [_host("10.0.0.5", (445, "microsoft-ds"), (80, "http"), (22, "ssh")), _host("10.0.0.6", (8443, "ssl/https-alt"), (5985, "http")),
         _host("10.0.0.7", (88, "kerberos-sec"), (2049, "nfs")), _host("10.0.0.8", (593, "http-rpc-epmap"), (22, "ssh")), _host("site.example", (80, "http"))]
HAS = {"enum4linux-ng", "smbclient", "whatweb", "GetNPUsers.py", "showmount", "nmap"}


def left(*commands, **kw):
    return [(a.rsplit(".", 1)[1], what.split(" (")[0], names[0]) for a, what, names in rp.not_looked_at(HOSTS, list(commands), HAS, **kw)]


ALL_LEFT = [("5", "Windows file sharing", "enum4linux-ng"), ("5", "a website", "whatweb"), ("6", "a website", "whatweb"),
            ("7", "a domain controller", "enum4linux-ng"), ("7", "Unix file sharing", "showmount")]
check("nothing but a port scan: all of it is left", left("nmap -sT -sV 10.0.0.0/24"), ALL_LEFT)
check("a program made for it settles it, any of them", left("smbclient -N -L 10.0.0.5", "whatweb http://10.0.0.5/ https://10.0.0.6:8443/"), ALL_LEFT[3:])
check("...on a whole network too, and under its other name", left("nxc smb 10.0.0.0/24 -u '' -p ''"), [ALL_LEFT[1], ALL_LEFT[2], ALL_LEFT[4]])
check("...not another host's", left("smbclient -N -L 10.0.0.50"), ALL_LEFT)
check("nmap's own NFS script counts", ("7", "Unix file sharing", "showmount") in left("nmap --script nfs-showmount -p 2049 10.0.0.7"), False)
check("only a subagent's own hosts", left(within=[_net("10.0.0.6/32")]), [ALL_LEFT[2]])
check("a program the run lacks is never asked for", rp.not_looked_at(HOSTS, [], {"nmap", "dig"}), [])
check("a hanging lookup is stopped sooner than a scan", [rp.program_for(n).limit_s for n in ("nmap", "nikto", "smbmap", "whatweb")], [900, 900, 300, 300])
check("...and the long ones exist", [n for n in rp._LONG_SCANS if rp.program_for(n) is None], [])
check("the checks for famous holes are offered, the ones that go further are not",
      [s in rp.NSE_SCRIPTS for s in ("smb-vuln-ms17-010", "rdp-enum-encryption", "ssl-heartbleed", "realvnc-auth-bypass", "http-shellshock", "ftp-vsftpd-backdoor", "vuln")],
      [True, True, False, False, False, False, False])
check("nmap may bound its scripts' time", rp.check("nmap -sV --script-timeout 30s 10.0.0.5").argv[-3:], ["--script-timeout", "30s", "10.0.0.5"])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

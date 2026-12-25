"""
recon_programs.py — the programs a RECON agent may run (run_scan), and the
exact arguments each one accepts.

Until 2026-10-22 run_scan allowed a program NAME, refused a few patterns in the
raw command string, and scope-checked whatever looked like a dotted-quad IP.
Audit run 1 showed that is not a boundary: a hostname, an nmap range, IPv6, a
decimal IP, -iL <file>, a proxy option or a URL with '#@' reached hosts outside
the engagement, and option spellings the patterns did not foresee (quoted,
attached, abbreviated) slipped past them (F01-F03). This module replaces that
with the shape analysis_programs.py already uses for the sandbox:

  * Each program lists the options it MAY be given. Every other option is
    refused by name, with the list of what is allowed, so the model can
    correct itself in one turn. Abbreviations, bundles and unknown spellings
    are simply not on the list.
  * Every non-option argument has a declared meaning (an IP/CIDR target, a URL,
    an SMB share, a query name ...). Anything else is refused.
  * Every argument that names a host the program will contact is returned as a
    TARGET; the caller checks each one against the run's scope (exclusions
    included) and refuses the command if any is outside it. A target must be a
    literal IP or CIDR: names are refused, because a name is resolved by the
    program, after the check, by a resolver nobody here controls.
  * Options that redirect traffic (proxies, DNS servers, redirects, target
    lists, output files, scripts that add their own targets) are absent.
  * The checked argument list is exactly the one that runs: there is no shell,
    and run_scan executes the list this module returns.

New programs are added HERE, by a developer, with their rules reviewed. An
admin may offer a catalog program to an agent (tool-catalog.json); a program
with no rules here cannot run, and the refusal says so.
"""
from __future__ import annotations

import functools
import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urlsplit

import nikto_recon
import scope_cidr

MAX_COMMAND_CHARS = 4000
MAX_VALUE_CHARS = 500
WORDLIST_DIRS = ("/usr/share/wordlists/", "/usr/share/seclists/", "/usr/share/dirb/wordlists/",
                 "/usr/share/dirbuster/wordlists/")

__all__ = ["ArgError", "Flag", "Program", "Checked", "PROGRAMS", "check", "program_for", "names"]


class ArgError(Exception):
    """The command is refused. The message says why and what is allowed."""


# --------------------------------------------------------------------------- values
_PORTS = re.compile(r"^(-|[0-9TU:,-]{1,200})$")
_INT = re.compile(r"^[0-9]{1,7}$")
_NUMBER = re.compile(r"^[0-9]{1,6}(\.[0-9]{1,3})?(ms|s|m)?$")
_WORD = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")                  # domain, workgroup
# netexec and friends read -u/-p as a FILE when one exists by that name, so a
# credential value may never name one: no '/' anywhere and no leading '.', and
# run_scan runs every program in an empty folder, so a bare name finds nothing.
_USER = re.compile(r"^([A-Za-z0-9_@$-][A-Za-z0-9_.@$-]{0,127})?$")   # a user name; empty = null session
_SECRET = re.compile(r"^([^\s/.][^\s/]{0,255})?$")                 # a password or hash (or empty)
_HEADER = re.compile(r"^[A-Za-z0-9-]{1,64}: ?[\x20-\x7e]{0,400}$")
_DNSNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
                      r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?$")


@dataclass(frozen=True)
class Flag:
    """One accepted option. kind: none | int | number | ports | choice | text
    (matching `pattern`) | target (an IP/CIDR the program contacts) | url (an
    http(s) URL whose host it contacts) | ldapurl | wordlist (a file under
    WORDLIST_DIRS) | ip (any literal IP that is only a query, never contacted)."""
    help: str
    kind: str = "none"
    choices: tuple[str, ...] = ()
    pattern: str = ""
    attached: bool = False          # also accept -X<value> / -X<value> glued to the flag

    @property
    def names_host(self) -> bool:
        return self.kind in _HOST_KINDS

    @property
    def takes_value(self) -> bool:
        return self.kind != "none"


@dataclass(frozen=True)
class Program:
    name: str
    flags: dict[str, Flag]
    positional: str                 # how plain arguments are read; see _POSITIONAL
    aliases: tuple[str, ...] = ()   # other binary names for the same program
    prepend: tuple[str, ...] = ()   # always added before the model's arguments
    min_positional: int = 1
    max_positional: int = 64
    needs_target: bool = True       # at least one checked target overall
    bundles: bool = False           # -sI = -s -I, when every letter is a listed no-value switch
    joined_values: bool = False     # the program reads only --opt=value (sslscan)
    target_last: bool = False       # the program scans its LAST argument, so the checked one must be last
    examples: tuple[str, ...] = ()
    # Run in run_scan's empty working folder just before the program starts
    # (nikto: write its recon config there). Raises to refuse the run.
    prepare: Callable[[str], object] | None = None
    # A rule of this one program about the whole command, once every option passed:
    # may rewrite the argv, or refuse with ArgError.
    finish: Callable[[Checked, Program], None] | None = None

    @property
    def limit_s(self) -> int:
        """Seconds before run_scan stops it. A lookup that hangs must not cost
        the run what a scan may take (smbmap held one for 15 minutes)."""
        return SCAN_LIMIT_S if self.name in _LONG_SCANS else LOOKUP_LIMIT_S


SCAN_LIMIT_S, LOOKUP_LIMIT_S = 900, 300
_LONG_SCANS = frozenset({"nmap", "nikto", "gobuster", "enum4linux-ng", "netexec", "snmpwalk", "sslyze", "testssl.sh"})

_HOST_KINDS = ("target", "url", "ldapurl", "target_or_url")


@dataclass
class Checked:
    argv: list[str]                 # exactly what runs
    targets: list[str] = field(default_factory=list)   # IP/CIDR strings to scope-check


# --------------------------------------------------------------------------- parsing
def _ip_target(text: str, what: str) -> str:
    try:
        return str(scope_cidr.network(text))
    except ValueError:
        raise ArgError(f"{what} {text!r} is not a literal IP or CIDR. Name the address itself "
                       f"(e.g. 10.0.0.5 or 10.0.0.0/24): host names, ranges like 10.0.0.1-20, "
                       f"lists and decimal forms are refused because they cannot be checked "
                       f"against the scope before the program resolves them.")


def _url_target(text: str, *, schemes=("http", "https")) -> str:
    # ',' and ';' are refused because nikto, ldapsearch and others read one
    # argument as a LIST of hosts, and only the first would be checked here.
    if any(c in text for c in "@\\,;") or any(ord(c) < 33 for c in text):
        raise ArgError(f"URL {text!r} is refused: give exactly one URL, with no '@', ',', ';', "
                       f"backslash, spaces or control characters.")
    try:
        u = urlsplit(text)
        host = u.hostname
        u.port                                      # raises on a malformed port
    except ValueError:
        raise ArgError(f"URL {text!r} cannot be parsed.")
    if u.scheme not in schemes or not host:
        raise ArgError(f"URL {text!r} is refused: it must be {' or '.join(s + '://' for s in schemes)}"
                       f"<ip>[:port]/path.")
    if u.scheme.startswith("ldap") and (u.path not in ("", "/") or u.query or u.fragment):
        raise ArgError(f"LDAP URL {text!r} is refused: give only ldap[s]://<ip>[:port], with the "
                       f"search base in -b.")
    if u.scheme.startswith("http"):
        _content(u.path + ("?" + u.query if u.query else ""), f"URL {text!r}")
    return _ip_target(host, "the URL's host")


def _content(sent: str, what: str) -> None:
    """What the model itself writes into a request is held to what nikto's tests
    are: nothing that climbs out of the web root, carries a command or an address
    for the target to fetch, or asks for a change (audit run 4, F53)."""
    plain = nikto_recon.unquoted(sent)
    if any(rx.search(t) for t in (sent, plain) for rx in (nikto_recon.PAYLOAD, nikto_recon.CHANGES)) or "() {" in plain:
        raise ArgError(f"{what} is refused: this agent only looks. No path outside the web root, no command, no other "
                       f"address inside it, and nothing that adds, deletes or resets.")


def _header(text: str) -> None:
    name = text.split(":", 1)[0].strip().lower()
    if name not in _HEADERS:
        raise ArgError(f"header {text!r} is refused: only {', '.join(sorted(_HEADERS))} may be set")
    _content(text.split(":", 1)[1], f"header {text!r}")


_HEADERS = {"accept", "accept-language", "host", "origin", "range"}


def _target_or_url(text: str, what: str) -> str:
    return _url_target(text) if "://" in text else _ip_target(text, what)


def _host_port_target(text: str) -> str:
    """ip, ip:port, [v6] or [v6]:port. A bare IPv6 address is refused: sslscan and
    sslyze split it at the first ':' and look the first group up as a host name."""
    m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::[0-9]{1,5})?|([0-9.]+)(?::[0-9]{1,5})?", text)
    if not m:
        raise ArgError(f"{text!r} must be an IPv4 address, optionally with :port, or an IPv6 "
                       f"address in brackets, e.g. [2001:db8::5]:443.")
    return _ip_target(next(g for g in m.groups() if g), "the target")


def _wordlist(text: str) -> str:
    if ".." in text or not text.startswith(WORDLIST_DIRS):
        raise ArgError(f"wordlist {text!r} must be a file under {', '.join(WORDLIST_DIRS)}")
    # Names to look for, not attacks to send: those folders hold both.
    if _lists_attacks(text):
        raise ArgError(f"wordlist {text!r} is refused: it holds attack strings, or is over {MAX_WORDLIST >> 20} MB. Use a "
                       f"list of names, such as /usr/share/wordlists/dirb/common.txt")
    return text


MAX_WORDLIST = 30 << 20


@functools.lru_cache(maxsize=32)
def _lists_attacks(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_WORDLIST + 1)
    except OSError:
        return False                       # not there: the program says so itself
    text = data.decode("latin-1")
    return len(data) > MAX_WORDLIST or bool(_ATTACK_LINE.search(text))


_ATTACK_LINE = re.compile(r"\.\.[/\\]|%2e%2e(?:%2f|%5c|/)|/etc/passwd|win\.ini|<script|%3cscript|['\"]\s*(?:or|and|union)\s|[;|&]\s*(?:id|cat|ls|wget|curl)\b", re.I)


def _value(flag: Flag, name: str, value: str, out: Checked) -> None:
    if len(value) > MAX_VALUE_CHARS:
        raise ArgError(f"the value for {name} is too long")
    if flag.kind not in ("ports",) and value.startswith("-"):
        raise ArgError(f"the value for {name} must not start with '-' ({value!r})")
    k = flag.kind
    if k == "int" and not _INT.fullmatch(value):
        raise ArgError(f"{name} takes a whole number, not {value!r}")
    if k == "number" and not _NUMBER.fullmatch(value):
        raise ArgError(f"{name} takes a number (optionally with ms/s/m), not {value!r}")
    if k == "ports" and not _PORTS.fullmatch(value):
        raise ArgError(f"{name} takes ports like 22,80,443 or 1-1000, not {value!r}")
    if k == "choice" and value not in flag.choices:
        raise ArgError(f"{name} must be one of: {', '.join(flag.choices)} (not {value!r})")
    if k in ("text", "header") and not re.fullmatch(flag.pattern, value):
        raise ArgError(f"the value {value!r} for {name} is refused ({flag.help})")
    if k == "header":
        _header(value)
    if name in ("-A", "--user-agent") and flag.kind == "text":
        _content(value, f"the value for {name}")
    if k == "target":
        out.targets.append(_ip_target(value, f"{name}"))
    if k == "url":
        out.targets.append(_url_target(value))
    if k == "target_or_url":
        out.targets.append(_target_or_url(value, name))
    if k == "ldapurl":
        out.targets.append(_url_target(value, schemes=("ldap", "ldaps")))
    if k == "wordlist":
        _wordlist(value)
    if k == "ip":
        _ip_target(value, name)


def _positional(prog: Program, token: str, index: int, out: Checked) -> None:
    kind = prog.positional
    if kind == "targets":
        out.targets.append(_ip_target(token, "target"))
    elif kind == "target_or_url":
        out.targets.append(_target_or_url(token, "target"))
    elif kind == "urls":
        out.targets.append(_url_target(token))
    elif kind == "hostports":
        out.targets.append(_host_port_target(token))
    elif kind == "dig":
        _dig_positional(token, out)
    elif kind == "gobuster":
        if index == 0:
            if token not in ("dir", "vhost"):
                raise ArgError("gobuster's first argument must be the mode: dir or vhost "
                               "(dns mode resolves names outside the scope check)")
        else:
            raise ArgError(f"unexpected argument {token!r} for gobuster: the URL goes in -u")
    elif kind == "netexec":
        if index == 0:
            if token not in NETEXEC_PROTOCOLS:
                raise ArgError(f"netexec's first argument must be the protocol: {', '.join(NETEXEC_PROTOCOLS)}")
        else:
            out.targets.append(_ip_target(token, "target"))
    elif kind == "impacket":
        if index > 0 or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.$-]{0,64}(:[^\s]{0,128})?", token):
            raise ArgError("give one identity as DOMAIN/user[:password] (the domain controller goes in -dc-ip)")
    elif kind == "share":
        m = re.fullmatch(r"//([^/]+)/([A-Za-z0-9_$.-]{1,80})", token)
        if index > 0 or not m:
            raise ArgError("give one share as //<ip>/<share>")
        out.targets.append(_ip_target(m.group(1), "the share's host"))
    elif kind == "snmp":
        if index == 0:
            out.targets.append(_ip_target(token, "target"))
        elif index == 1 and re.fullmatch(r"[A-Za-z0-9.:_-]{1,128}", token):
            pass                                       # an OID or MIB name
        else:
            raise ArgError("snmpwalk takes the target IP and, optionally, one OID")
    elif kind == "ldapfilter":
        if not re.fullmatch(r"[^\s]{1,400}", token):
            raise ArgError(f"ldapsearch filter/attribute {token!r} is refused")
    else:
        raise ArgError(f"unexpected argument {token!r}")


_DIG_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "SRV", "CNAME", "PTR", "ANY", "AXFR", "CAA", "HINFO")
_DIG_PLUS = ("+short", "+noall", "+answer", "+authority", "+additional", "+tcp", "+norecurse",
             "+dnssec", "+nocmd", "+nostats", "+multiline", "+nsid")


def _dig_positional(token: str, out: Checked) -> None:
    if token.startswith("@"):
        out.targets.append(_ip_target(token[1:], "the DNS server (@server)"))
    elif token.startswith("+"):
        if token not in _DIG_PLUS:
            raise ArgError(f"dig option {token!r} is not allowed. Allowed: {' '.join(_DIG_PLUS)} "
                           f"(+trace and friends are refused: they query servers outside the scope)")
    elif token.upper() in _DIG_TYPES or token.upper() == "IN":
        pass
    elif _DNSNAME.match(token):
        pass                                           # the query name: asked of @server, not contacted
    else:
        raise ArgError(f"dig argument {token!r} is not a DNS name, record type or allowed +option")


# --------------------------------------------------------------------------- tables
def _f(help: str, kind: str = "none", **kw) -> Flag:
    return Flag(help, kind, **kw)


def _many(*pairs) -> dict[str, Flag]:
    t: dict[str, Flag] = {}
    for names, flag in pairs:
        for n in names.split():
            t[n] = flag
    return t


# Read-only, and in nmap's own "safe" category but for http-server-header (only a
# version probe) and http-enum and ssl-enum-ciphers, which nmap calls intrusive for
# their many requests: they read, too (http-enum also through a few known holes).
# The ones from smb-vuln-ms17-010 on ask a service whether it has a famous hole.
# A test that only reads is fine (owner, 2026-12-25). Never: realvnc-auth-bypass
# (gets in), or anything that logs in, guesses, writes, runs or crashes.
NSE_SCRIPTS = ("banner", "http-title", "http-headers", "http-methods", "http-server-header",
               "http-robots.txt", "http-enum", "ssl-cert", "ssl-enum-ciphers", "ssh-hostkey",
               "ssh2-enum-algos", "smb-os-discovery", "smb-protocols", "smb-security-mode",
               "smb2-security-mode", "smb2-time", "nbstat", "rdp-ntlm-info", "ldap-rootdse",
               "snmp-info", "snmp-sysdescr", "ftp-anon", "ftp-syst", "smtp-commands",
               "imap-capabilities", "pop3-capabilities", "rpcinfo", "nfs-showmount", "nfs-ls",
               "mysql-info", "ms-sql-info", "vnc-info", "dns-nsid", "sip-methods", "telnet-ntlm-info",
               "smb2-capabilities", "irc-info", "rtsp-methods", "rmi-dumpregistry", "redis-info", "mongodb-info",
               "smb-vuln-ms17-010", "rdp-enum-encryption", "sslv2", "ssl-poodle", "ssl-ccs-injection",
               "ssl-dh-params", "http-git", "x11-access")
_NSE = r"^(%s)(,(%s))*$" % ("|".join(map(re.escape, NSE_SCRIPTS)), "|".join(map(re.escape, NSE_SCRIPTS)))

NMAP = Program(
    name="nmap",
    flags=_many(
        # Runs are unprivileged and have no raw packet sockets (operator decision
        # 9), so nmap scans by connecting: -sS, -sU, -O, -PE, --traceroute and
        # --badsum cannot work and are not offered.
        ("-sT -sV -sn -Pn -n -v -vv --open --reason -F -6 --version-light --version-all "
         "--system-dns --no-stylesheet --unprivileged",
         _f("a scan type or switch")),
        ("-p", _f("ports, e.g. 22,80,443 or 1-1000 or - for all", "ports", attached=True)),
        ("--top-ports", _f("scan the N most common ports", "int")),
        ("-T", _f("timing template 0-5", "choice", choices=tuple("012345"), attached=True)),
        ("--max-retries --min-rate --max-rate --min-parallelism --max-parallelism", _f("a number", "int")),
        ("--host-timeout --script-timeout --scan-delay --max-rtt-timeout", _f("a time, e.g. 30s", "number")),
        ("--script", _f("allow-listed NSE scripts, comma separated: " + ", ".join(NSE_SCRIPTS), "text",
                        pattern=_NSE)),
        ("--version-intensity", _f("0-9", "choice", choices=tuple("0123456789"))),
    ),
    positional="targets",
    # -n always: targets are literal IPs, and the run's kernel fence (scope.conf)
    # blocks the DNS server, so nmap's reverse lookups hang until run_scan's own
    # time limit (15 minutes) instead of failing.
    # --unprivileged always: Kali's /usr/bin/nmap adds --privileged for any
    # non-root caller (the binary has file capabilities a run never gets), so
    # a scan without -sT chose a SYN scan and failed "Operation not permitted"
    # (live test, 2026-12-17). This makes nmap connect, as the run must.
    prepend=("-n", "--unprivileged"),
    examples=("nmap -sT -sV -p 22,80,443 10.0.0.5", "nmap -sn 10.0.0.0/24", "nmap -sV --script=http-title,ssl-cert -p 443 10.0.0.5"),
)

PING = Program("ping", _many(
    ("-n -q -4 -6", _f("a switch")),
    ("-c", _f("number of pings", "int", attached=True)),
    ("-W -w -i", _f("seconds", "number", attached=True)),
), positional="targets", max_positional=1, examples=("ping -c 3 10.0.0.5",))

def _finish_dig(out: Checked, prog: Program) -> None:
    """dig asks a query placed before (or without) its own @server of the host's
    resolver, which no scope check sees (audit run 3, F16). The one checked
    server goes first, so it serves every query."""
    servers = [t for t in out.argv[1:] if t.startswith("@")]
    if len(servers) > 1:
        raise ArgError("give one @server; every query in the command is asked of it")
    out.argv = [out.argv[0], *servers, *(t for t in out.argv[1:] if not t.startswith("@"))]


DIG = Program("dig", _many(
    ("-4 -6", _f("a switch")),
    ("-x", _f("reverse lookup of this address (asked of @server)", "ip")),
    ("-t", _f("record type", "choice", choices=_DIG_TYPES)),
    ("-p", _f("server port", "int")),
), positional="dig", finish=_finish_dig, examples=("dig @10.0.0.53 corp.example AXFR", "dig @10.0.0.53 -x 10.0.0.5"))

# nikto's stock run uploads a file, sends Shellshock and command-execution
# probes and tries default passwords (audit run 3, F02). Every run is held to
# recon by nikto_recon: a fixed plugin list and test classes here, and a config
# (written into the run's empty folder by `prepare`) that skips each remaining
# test carrying a payload. The model cannot choose -Tuning, -Plugins or -config.
NIKTO = Program("nikto", _many(
    ("-h -host", _f("the target: an IP or http(s)://<ip>[:port]/", "target_or_url")),
    ("-p -port", _f("ports", "ports")),
    ("-ssl -nossl -nointeractive -no404", _f("a switch")),
    ("-maxtime", _f("maximum scan time, e.g. 600s", "number")),
    ("-timeout", _f("request timeout in seconds", "int")),
    ("-Display", _f("output detail", "text", pattern=r"^[1234DEPSV]{1,8}$")),
), positional="none", min_positional=0, max_positional=0,
    prepend=("-config", nikto_recon.CONFIG_NAME, "-Plugins", nikto_recon.PLUGINS,
             "-Tuning", nikto_recon.TUNING, "-ask", "no", "-nointeractive"),
    prepare=nikto_recon.write_config, examples=("nikto -h 10.0.0.5 -p 80",))

GOBUSTER = Program("gobuster", _many(
    ("-u --url", _f("the base URL, http(s)://<ip>[:port]/", "url")),
    ("-w --wordlist", _f("a wordlist under " + ", ".join(WORDLIST_DIRS), "wordlist")),
    ("-t --threads", _f("threads", "int")),
    ("-x --extensions", _f("extensions, e.g. php,txt", "text", pattern=r"^[A-Za-z0-9,]{1,80}$")),
    ("-s --status-codes -b --status-codes-blacklist", _f("status codes", "text", pattern=r"^[0-9,-]{1,120}$")),
    ("-k --no-tls-validation -q --quiet --no-error -e --expanded -n --no-status --append-domain",
     _f("a switch")),
    ("--timeout --delay", _f("a time, e.g. 10s", "number")),
), positional="gobuster", max_positional=1,
    examples=("gobuster dir -u http://10.0.0.5/ -w /usr/share/wordlists/dirb/common.txt -q",))

WHATWEB = Program("whatweb", _many(
    ("-q --quiet -v --verbose --no-errors", _f("a switch")),
    ("-a --aggression", _f("aggression level", "choice", choices=("1", "3"))),
    ("--open-timeout --read-timeout", _f("seconds", "int")),
), positional="target_or_url", prepend=("--follow-redirect=never", "--color=never"),
    examples=("whatweb http://10.0.0.5/",))

ENUM4LINUX = Program("enum4linux-ng", _many(
    ("-A -As -U -G -S -P -O -L -I -N -R -d -C", _f("an enumeration switch")),
    ("-u", _f("user name (empty for a null session)", "text", pattern=_USER.pattern)),
    ("-p", _f("password", "text", pattern=_SECRET.pattern)),
    ("-w", _f("domain/workgroup", "text", pattern=_WORD.pattern)),
    ("-t", _f("timeout in seconds", "int")),
), positional="targets", max_positional=1, examples=("enum4linux-ng -A 10.0.0.5",))

RPC_COMMANDS = ("srvinfo", "enumdomusers", "enumdomgroups", "enumalsgroups builtin", "querydominfo",
                "getdompwinfo", "lsaquery", "netshareenumall", "enumprivs", "lookupnames administrator")
RPCCLIENT = Program("rpcclient", _many(
    ("-N --no-pass", _f("no password (null session)")),
    ("-U --user", _f("user[%password]", "text", pattern=r"^[A-Za-z0-9_.\\-]{0,64}(%[^\s]{0,128})?$")),
    ("-W --workgroup", _f("workgroup", "text", pattern=_WORD.pattern)),
    ("-p --port", _f("port", "int")),
    ("-c --command", _f("one read-only command: " + ", ".join(RPC_COMMANDS), "choice", choices=RPC_COMMANDS)),
), positional="targets", max_positional=1, examples=("rpcclient -U '' -N -c enumdomusers 10.0.0.5",))

SMBCLIENT = Program("smbclient", _many(
    ("-L --list", _f("list the shares of this host", "target")),
    ("-N --no-pass -g", _f("a switch")),
    ("-U --user", _f("user[%password]", "text", pattern=r"^[A-Za-z0-9_.\\-]{0,64}(%[^\s]{0,128})?$")),
    ("-W --workgroup", _f("workgroup", "text", pattern=_WORD.pattern)),
    ("-p --port", _f("port", "int")),
    ("-m --max-protocol", _f("protocol", "choice", choices=("NT1", "SMB2", "SMB3"))),
    ("-c --command", _f("one read-only listing command", "choice", choices=("ls", "dir"))),
), positional="share", min_positional=0, max_positional=1,
    examples=("smbclient -N -L 10.0.0.5", "smbclient -N //10.0.0.5/public -c ls"))

# No ssh: netexec cannot check an SSH credential without running shell
# commands on the target (audit run 3, F46; owner decision 2026-11-16).
NETEXEC_PROTOCOLS = ("smb", "ldap", "rdp", "winrm", "ftp")


def _finish_netexec(out: Checked, prog: Program) -> None:
    if "--shares" in out.argv:
        out.argv.append("--no-write-check")    # otherwise it writes a test file to every writable share


NETEXEC = Program("netexec", _many(
    ("-u", _f("user name, not a file (empty for a null session)", "text", pattern=_USER.pattern)),
    ("-p", _f("password (not a file)", "text", pattern=_SECRET.pattern)),
    ("-H --hash", _f("NT hash", "text", pattern=r"^([0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}$")),
    ("-d --domain", _f("domain", "text", pattern=_WORD.pattern)),
    ("--port", _f("port", "int")),
    ("-t --threads --timeout", _f("a number", "int")),
    ("--local-auth --no-bruteforce --shares --users --groups --local-groups --pass-pol --sessions "
     "--loggedon-users --disks --interfaces --smb-sessions --rid-brute --get-sid --admin-count "
     "--trusted-for-delegation --password-not-required --dc-list --users-export-none",
     _f("a read-only enumeration switch")),
), positional="netexec", min_positional=2, aliases=("nxc",), finish=_finish_netexec,
    examples=("netexec smb 10.0.0.5 -u '' -p '' --shares", "netexec ldap 10.0.0.10 -u '' -p ''"))

def _impacket(name: str, example: str, finish=None) -> Program:
    return Program(name, _many(
        ("-dc-ip", _f("the domain controller's IP (the target)", "target")),
        ("-no-pass -request -k", _f("a switch")),
        ("-hashes", _f("LMHASH:NTHASH", "text", pattern=r"^[0-9a-fA-F]{0,32}:[0-9a-fA-F]{32}$")),
        ("-format", _f("hash format", "choice", choices=("hashcat", "john"))),
    ), positional="impacket", max_positional=1,
        aliases=("impacket-" + name.removesuffix(".py"),),
        finish=finish, examples=(example,))

GETUSERSPNS = _impacket("GetUserSPNs.py", "GetUserSPNs.py CORP.LOCAL/ -no-pass -dc-ip 10.0.0.10")


def _finish_getnpusers(out: Checked, prog: Program) -> None:
    """Without a user name it asks the directory as nobody, and stops at -no-pass."""
    if "-no-pass" in out.argv and "-k" not in out.argv and any(t.endswith("/") for t in out.argv[1:]):
        raise ArgError("GetNPUsers.py without a user name stops at -no-pass before it asks anything: leave -no-pass out. "
                       f"Example: {prog.examples[0]}")


GETNPUSERS = _impacket("GetNPUsers.py", "GetNPUsers.py CORP.LOCAL/ -dc-ip 10.0.0.10", _finish_getnpusers)

CURL = Program("curl", _many(
    ("-I --head -s --silent -S --show-error -k --insecure -i --include -v --verbose --compressed "
     "--http1.1 --http2 -4 -6", _f("a switch")),
    ("-m --max-time --connect-timeout", _f("seconds", "int")),
    ("-H --header", _f("one request header: Accept, Accept-Language, Host, Origin or Range", "header", pattern=_HEADER.pattern)),
    ("-A --user-agent", _f("user agent", "text", pattern=r"^[\x20-\x7e]{1,200}$")),
), positional="urls", bundles=True, examples=("curl -sI http://10.0.0.5/",))

SSLSCAN = Program("sslscan", _many(
    ("--no-colour --show-certificate --no-fallback --no-renegotiation --no-compression --no-heartbleed "
     "--tlsall --ssl2 --ssl3 --tls10 --tls11 --tls12 --tls13 --ipv4 --ipv6 --show-ciphers", _f("a switch")),
    ("--timeout --connect-timeout", _f("seconds", "int")),
    ("--sni-name", _f("server name to send", "text", pattern=_DNSNAME.pattern)),
), positional="hostports", max_positional=1, joined_values=True, target_last=True,
    examples=("sslscan --no-colour 10.0.0.5:443", "sslscan --sni-name=www.example 10.0.0.5:443"))

SSLYZE = Program("sslyze", _many(
    ("--certinfo --tlsv1_3 --tlsv1_2 --tlsv1_1 --tlsv1 --sslv3 --sslv2 --heartbleed --robot "
     "--openssl_ccs --reneg --compression --fallback --http_headers --elliptic_curves --early_data "
     "--quiet", _f("a check")),
), positional="hostports", examples=("sslyze --certinfo --tlsv1_2 10.0.0.5:443",))

TESTSSL = Program("testssl.sh", _many(
    ("-p --protocols -S --server-defaults -e --each-cipher -E --cipher-per-proto -U --vulnerable "
     "--fast --quiet --ip=one -4 -6", _f("a check or switch")),
    ("--color", _f("0-3", "choice", choices=("0", "1", "2", "3"))),
    ("--warnings", _f("batch or off", "choice", choices=("batch", "off"))),
), positional="hostports", aliases=("testssl",), examples=("testssl.sh --fast --color 0 10.0.0.5:443",))

WHOIS = Program("whois", _many(("-H", _f("hide legal disclaimers")),),
                positional="targets", max_positional=1, examples=("whois 10.0.0.5",))

TRACEROUTE = Program("traceroute", _many(
    ("-n -I -T -U -4 -6", _f("a switch")),
    ("-p --port", _f("port", "int")),
    ("-m --max-hops -q --queries", _f("a number", "int")),
    ("-w --wait", _f("seconds", "number")),
), positional="targets", max_positional=1, examples=("traceroute -n 10.0.0.5",))

NBTSCAN = Program("nbtscan", _many(
    ("-v -h -q", _f("a switch")),
    ("-t", _f("timeout in ms", "int")),
), positional="targets", max_positional=1, examples=("nbtscan 10.0.0.0/24",))

SHOWMOUNT = Program("showmount", _many(
    ("-e --exports -a --all -d --directories --no-headers", _f("a switch")),
), positional="targets", max_positional=1, examples=("showmount -e 10.0.0.5",))

SMBMAP = Program("smbmap", _many(
    ("-H --host-ip", _f("the target IP", "target")),
    ("-u --username", _f("user name (empty for a null session)", "text", pattern=_USER.pattern)),
    ("-p --password", _f("password or LM:NT hash", "text", pattern=_SECRET.pattern)),
    ("-d --domain", _f("domain", "text", pattern=_WORD.pattern)),
    ("-P --port", _f("port", "int")),
    ("-s", _f("share name", "text", pattern=r"^[A-Za-z0-9_$.-]{1,80}$")),
    ("-r", _f("a path to list (read-only)", "text", pattern=r"^[A-Za-z0-9_$./\\ -]{1,200}$")),
    ("--depth", _f("recursion depth", "int")),
    ("-R -q --no-banner --no-color --no-update", _f("a switch")),
), positional="none", min_positional=0, max_positional=0, prepend=("--no-write-check",),
    examples=("smbmap -H 10.0.0.5 -u '' -p ''",))

SNMPWALK = Program("snmpwalk", _many(
    ("-v", _f("SNMP version (v3 is not offered)", "choice", choices=("1", "2c"), attached=True)),
    ("-c", _f("community string", "text", pattern=r"^[A-Za-z0-9_.@-]{1,64}$")),
    ("-t", _f("timeout seconds", "int")),
    ("-r", _f("retries", "int")),
    ("-On -Oq -Os -Ov -Cc", _f("output switch")),
), positional="snmp", max_positional=2, examples=("snmpwalk -v2c -c public 10.0.0.5 system",))

def _finish_ldapsearch(out: Checked, prog: Program) -> None:
    if "-x" not in out.argv:
        raise ArgError("ldapsearch must use -x (anonymous simple bind)")


LDAPSEARCH = Program("ldapsearch", _many(
    ("-x", _f("simple (anonymous) bind — required")),
    ("-H", _f("ldap://<ip>[:port] or ldaps://...", "ldapurl")),
    ("-b", _f("search base DN", "text", pattern=r"^[A-Za-z0-9=,_ .-]{0,300}$")),
    ("-s", _f("scope", "choice", choices=("base", "one", "sub", "children"))),
    ("-z -l", _f("size or time limit", "int")),
    ("-L -LL -LLL", _f("output format")),
), positional="ldapfilter", min_positional=0, needs_target=True, finish=_finish_ldapsearch,
    examples=("ldapsearch -x -H ldap://10.0.0.10 -s base -b '' namingContexts",))

IKESCAN = Program("ike-scan", _many(
    ("-M --multiline -2 --ikev2 -v --verbose -q --quiet", _f("a switch")),
    ("-r --retry -t --timeout --dport", _f("a number", "int")),
    ("--trans", _f("transform spec", "text", pattern=r"^[0-9,/]{1,60}$")),
), positional="targets", examples=("ike-scan -M 10.0.0.1",))

WAFW00F = Program("wafw00f", _many(
    ("-a --findall -v --verbose", _f("a switch")),
), positional="target_or_url", prepend=("--noredirect",), max_positional=1,
    examples=("wafw00f http://10.0.0.5/",))

PROGRAMS: dict[str, Program] = {}
for _p in (NMAP, PING, DIG, NIKTO, GOBUSTER, WHATWEB, ENUM4LINUX, RPCCLIENT, SMBCLIENT, NETEXEC,
           GETUSERSPNS, GETNPUSERS, CURL, SSLSCAN, SSLYZE, TESTSSL, WHOIS, TRACEROUTE,
           NBTSCAN, SHOWMOUNT, SMBMAP, SNMPWALK, LDAPSEARCH, IKESCAN, WAFW00F):
    PROGRAMS[_p.name] = _p
    for _a in _p.aliases:
        PROGRAMS[_a] = _p


def names() -> list[str]:
    return sorted({p.name for p in PROGRAMS.values()})


def program_for(binary: str) -> Program | None:
    return PROGRAMS.get(binary)


def _allowed_list(prog: Program) -> str:
    return " ".join(sorted(prog.flags))


def check(command: str) -> Checked:
    """Parse `command` against its program's table. Returns the argv that runs
    and every target it names; raises ArgError with a usable message."""
    if len(command) > MAX_COMMAND_CHARS:
        raise ArgError("the command is too long")
    try:
        parts = shlex.split(command)
    except ValueError as e:
        raise ArgError(f"the command cannot be parsed ({e})")
    if not parts:
        raise ArgError("empty command")
    if "/" in parts[0]:
        raise ArgError(f"give the program by name ({parts[0].rsplit('/', 1)[-1]}), not by path")
    prog = program_for(parts[0])
    if prog is None:
        raise ArgError(f"'{parts[0]}' has no reviewed argument rules, so it cannot run "
                       f"(rules exist for: {', '.join(names())})")
    out = Checked(argv=[parts[0], *prog.prepend])
    args, i, pos = parts[1:], 0, 0
    seen: set[str] = set()
    host_flags: set[int] = set()

    def once(name: str, flag: Flag) -> None:
        # A program given an option twice uses one of them (nikto the last),
        # so a second copy is refused, and the spellings of one host option
        # (-h/-host, -u/--url) count as one.
        if name in seen or (flag.names_host and id(flag) in host_flags):
            raise ArgError(f"{name} is given more than once; give each option once")
        seen.add(name)
        if flag.names_host:
            host_flags.add(id(flag))

    while i < len(args):
        tok = args[i]
        if tok == "--":
            raise ArgError("'--' is not accepted")
        if tok.startswith("-") and len(tok) > 1:
            name, eq, val = tok.partition("=") if tok.startswith("--") else (tok, "", "")
            flag = prog.flags.get(name)
            if flag is None and not tok.startswith("--"):
                for n, f in prog.flags.items():          # -p80 / -T4 / -v2c
                    if f.attached and f.takes_value and tok.startswith(n) and len(tok) > len(n) and len(n) == 2:
                        flag, name, eq, val = f, n, "=", tok[len(n):]
                        break
            if flag is None and prog.bundles and re.fullmatch(r"-[A-Za-z0-9]{2,8}", tok) and all(
                    (f := prog.flags.get("-" + c)) is not None and not f.takes_value for c in tok[1:]):
                for c in tok[1:]:
                    once("-" + c, prog.flags["-" + c])
                out.argv.append(tok)
                i += 1
                continue
            if flag is None:
                raise ArgError(f"option {name!r} is not allowed for {prog.name}. "
                               f"Allowed: {_allowed_list(prog)}")
            once(name, flag)
            if not flag.takes_value:
                if eq:
                    raise ArgError(f"{name} takes no value")
                if tok not in prog.prepend:       # already there (nmap -n)
                    out.argv.append(tok)
                i += 1
                continue
            if not eq:
                if prog.joined_values:
                    raise ArgError(f"{prog.name} reads only {name}=<value> as one argument "
                                   f"(a separate value would be read as the host)")
                if i + 1 >= len(args):
                    raise ArgError(f"{name} needs a value ({flag.help})")
                val = args[i + 1]
                _value(flag, name, val, out)
                out.argv += [name, val]
                i += 2
                continue
            _value(flag, name, val, out)
            out.argv.append(tok)              # exactly as given: -p80, --opt=value
            i += 1
            continue
        if pos >= prog.max_positional:
            raise ArgError(f"too many arguments for {prog.name}: {tok!r}")
        _positional(prog, tok, pos, out)
        out.argv.append(tok)
        pos += 1
        i += 1
    if pos < prog.min_positional:
        raise ArgError(f"{prog.name} needs a target. Example: {prog.examples[0] if prog.examples else ''}")
    if prog.target_last and (not args or args[-1].startswith("-")):
        raise ArgError(f"{prog.name} scans its last argument, so the target must come last. "
                       f"Example: {prog.examples[0]}")
    # Only curl may ask with a query: no other program here needs one, and '?id=7'
    # on a page that deletes looks like any other.
    if prog.name != "curl" and any(re.search(r"https?://[^?]*\?", a) for a in args):
        raise ArgError(f"{prog.name} takes no '?query' in its URL")
    if prog.finish:
        prog.finish(out, prog)
    if prog.needs_target and not out.targets:
        raise ArgError(f"no target in the command. Example: {prog.examples[0] if prog.examples else ''}")
    return out


# --------------------------------------------------------------------------- what the agent is told
@dataclass(frozen=True)
class _Group:
    """What a host may offer, and which program answers it, the one to start with
    first. Only the ones an agent has are named to it."""
    what: str
    programs: tuple[str, ...]
    # Found by a port scan (these ports, or nmap's name for the service), it must have
    # been looked at with one of them before the host is done. Neither: only suggested.
    ports: frozenset = frozenset()
    service: str = ""
    nse_script: str = ""            # nmap's own script that reads the same


_REACH_FOR = (
    _Group("Windows file sharing (139, 445)", ("enum4linux-ng", "smbclient", "netexec", "rpcclient", "nbtscan"),
           frozenset({139, 445}), r"netbios-ssn|microsoft-ds"),
    _Group("a domain controller (88, 389, 636)", ("enum4linux-ng", "ldapsearch", "GetNPUsers.py", "GetUserSPNs.py", "netexec"),
           frozenset({88}), r"kerberos"),
    _Group("a website", ("whatweb", "curl", "nikto", "gobuster", "wafw00f"), service=r"(ssl/)?https?(-|$)"),
    _Group("encryption (443 and other TLS ports)", ("sslscan", "sslyze", "testssl.sh")),
    _Group("name service (53)", ("dig",)),
    _Group("Unix file sharing (111, 2049)", ("showmount",), frozenset({2049}), r"nfs", nse_script="nfs-showmount"),
    _Group("a printer, switch, router or server, for SNMP (udp 161, which nmap cannot see here)", ("snmpwalk",)),
    _Group("a VPN gateway (500)", ("ike-scan",)),
)
_NOT_A_SITE = {593, 5985, 5986, 47001}     # Windows' own services that speak HTTP


# What a model gets wrong about a well-kept Windows domain (live, 2026-12-23).
_WINDOWS_NOTE = (
    "Windows, as it should be, so not a weakness: a domain controller that accepts an empty login but refuses it users, "
    "groups, shares and policies; remote management on 5985, which encrypts its sessions itself although it speaks HTTP; "
    "135 and other internal services that only answer. Say in the device's notes that you saw them. "
    "netexec ldap shows whether a domain controller enforces signing: \"Enforced\" is certain, but without a login "
    "\"signing:None\" is only a sign (confidence possible).")


def _ran(commands: list[str]) -> list[tuple[Program | None, str, list]]:
    """What ran: (the program's table, the command, the networks it names)."""
    return [(program_for(argv[0]), c, [n for t in argv[1:] for n in _nets(t)]) for c in commands if (argv := c.split())]


def not_looked_at(devices, commands: list[str], programs, within: list | None = None) -> list[tuple[str, str, list[str]]]:
    """(address, what it has, the programs for it) where a port scan found a service
    and nothing made for it was run: a model told to look still often stops at
    nmap (live, 2026-12-23). `commands`: what ran; `within`: only these networks."""
    ran, out = _ran(commands), []
    for d in devices:
        if not d.inside(within):
            continue
        mine = [(p.name if p else "", c) for p, c, nets in ran if d.inside(nets)]
        for g in _REACH_FOR:
            have = [n for n in g.programs if n in programs]
            if have and any((s.port in g.ports or (g.service and re.match(g.service, s.name))) and s.proto == "tcp"
                            and s.port not in _NOT_A_SITE for s in d.services.values()) \
                    and not any(p in g.programs or (g.nse_script and g.nse_script in c) for p, c in mine):
                out.append((d.address, g.what, have))
    return out


# Programs that find or name a host without looking at what it offers.
_ONLY_FINDS = {"ping", "traceroute", "whois", "dig", "nbtscan"}
_CLOSE_LOOK_HOSTS = 4                       # a command on more hosts than this is a sweep


def only_seen(devices, commands: list[str], *, all_ports: bool, single: list = (), within: list | None = None) -> list[tuple[str, str]]:
    """(address, what was checked) of the hosts that were seen, not assessed: known
    from a sweep alone, or (`all_ports`) without the every-port scan that was asked for. A
    model at low effort stopped right after its sweep (live, 2026-12-24).
    `single`: the addresses the target names one by one: one that is silent or was never
    scanned is asked about too (a few ports of a firewalled PC say nothing)."""
    close = []
    for prog, c, nets in _ran(commands):
        if prog and prog.name not in _ONLY_FINDS and sum(n.num_addresses for n in set(nets)) <= _CLOSE_LOOK_HOSTS \
                and (prog.name != "nmap" or any(t.startswith(("-sV", "--version", "--script")) for t in c.split())):
            close += nets
    out, known = [], {str(ip) for d in devices if (ip := d.ip)}
    for d in devices:
        if not d.inside(within):
            continue
        if d.silent:
            looked = d.all_ports or (not all_ports and max(d.top_ports, d.ports_count) >= 1000)
            if d.ip in single and not looked:
                out.append((d.address, f"{d.ports_checked or 'no ports'}, and nothing came back: add -Pn"))
        elif (all_ports and not d.all_ports) or (not d.inside(close) and (d.services or not d.ports_checked)):
            out.append((d.address, d.ports_checked or "no ports"))
    return out + [(str(ip), "nothing") for ip in single if str(ip) not in known]


def _nets(token: str) -> list:
    """The addresses a word of a command names: itself, or inside a URL or //host/share."""
    out = []
    for part in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d.])|\[?[0-9a-fA-F:]*::?[0-9a-fA-F:]+\]?", token):
        try:
            out.append(ipaddress.ip_network(part.strip("[]"), strict=False))
        except ValueError:
            continue
    return out


def briefing(purposes: dict[str, str], unchecked: frozenset | set = frozenset()) -> str:
    """The run's programs, installed ones only, for the agent's instructions: name -> purpose, with an
    example each. Without it an agent knows only that run_scan takes "an
    allow-listed command": in 33 runs none reached for anything but nmap and curl."""
    L = ["===== YOUR PROGRAMS =====",
         "run_scan runs ONE of these per call, as a plain command line (no shell, so no pipes, loops or "
         "redirects). Several targets are separated by spaces. No other program is on this run's list:"]
    for name, purpose in sorted(purposes.items()):
        prog = None if name in unchecked else program_for(name)
        L.append(f"- {name}: {purpose.rstrip('.')}" + (f". E.g. {'  or  '.join(prog.examples)}" if prog and prog.examples else ""))
    if "nmap" in purposes and "nmap" not in unchecked:
        L.append("Some scripts ask for a famous hole without using it: smb-vuln-ms17-010 (Windows file sharing), rdp-enum-encryption "
                 "(3389), sslv2, ssl-poodle, ssl-ccs-injection and ssl-dh-params (encryption), http-git, x11-access. Use them where they apply.")
        L.append("nmap here scans by connecting (-sT): -sS, -sU, -O, -sC, -A and output files are refused. --script takes only: "
                 + ", ".join(NSE_SCRIPTS) + ".")
    reach = [(g.what, [n for n in g.programs if n in purposes]) for g in _REACH_FOR]
    if any(names for _, names in reach):
        L.append("A port scan is only where the work starts: it does not show what a service gives away. Before you finish a "
                 "host, run the first program below for EACH of these it has, and the others where they can add something "
                 "(only a wish for a light touch, or a host that stopped answering or began to fail, is a reason not to; "
                 "how important it looks is not):")
        L += [f"- {what}: {', '.join(names)}" for what, names in reach if names]
        if "netexec" in purposes:
            L.append(_WINDOWS_NOTE)
        if "dig" in purposes:
            L.append("If one of the hosts is a name server, ask it what each OTHER host in your scope is called (dig @server -x "
                     "address, one address per call), above all one that shows no name or does not answer, and use the "
                     "names in what you record and in your summary.")
        L.append("Read-only, with no login unless you were given one. Keep nikto and gobuster for servers: they send many "
                 "requests, too many for a phone, TV, printer or smart-home device, or when asked for a light touch.")
    return "\n".join(L) + "\n\n"

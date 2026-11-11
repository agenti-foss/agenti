"""
analysis_programs.py — the programs a FILE-ANALYSIS agent may run, and the
exact arguments each one accepts.

A recon agent is allowed a program NAME and the validator checks the target.
That is not enough here. tshark alone has options that run code (-X
lua_script:), write files (-w), sniff the network (-i) and enumerate the host
(-D); a program name on a list says nothing about those. So for each program
this module lists the options it MAY be given — every other option is
refused — and what each option's value must be.

WHAT THE RULES GUARANTEE (shared/test_analysis_programs.py pins each)
  * Only listed options are accepted; anything else is refused by name, with
    the list of what is allowed, so the model can correct itself in one turn.
  * Every option that names a file must name a file ATTACHED TO THIS RUN
    (or /in/<that name>); it is rewritten to its path inside the sandbox
    (sandbox.IN_DIR). Nothing else on the host can be named.
  * tshark must be given -r, and nothing here can write a file, capture, list
    interfaces or load a script. A tshark with no -r would start a live
    capture on the host's interface.
  * There is no shell: the command is split once (shlex) and the pieces are
    passed as an argument list. A pipe, redirect or `;` is just an unexpected
    argument and is refused as one.

This is defense in depth, not the boundary. The boundary is shared/sandbox.py
(no network, no vault, read-only input, hard limits); these rules narrow what
the agent can ASK for, so a mistake or a crafted instruction hits a clear
refusal instead of reaching the sandbox at all.

New programs are added HERE, by a developer, with their rules reviewed — never
from a form — or by a paid agent's own module through register() (plugin API
2: the cracker's cracker_programs.py adds john and hashcat, reviewed the same
way; it may add a program, never replace one). Programs that run code they
are handed (interpreters, scripting engines) do not belong here.
"""
from __future__ import annotations

import re
import shlex
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field

IN_DIR = "/in"            # where an attached file appears inside the sandbox
MAX_COMMAND_CHARS = 4000
MAX_VALUE_CHARS = 2000

__all__ = ["ArgError", "Flag", "Program", "Parsed", "PROGRAMS", "parse_command", "register",
           "names", "offered", "tool_description", "binary_path", "IN_DIR", "WORDLISTS_CONTAINER"]

# Where pre-mounted, read-only wordlists appear inside the sandbox: a "wordlist"
# option's value must be a path under it (the cracker's programs mount them).
WORDLISTS_CONTAINER = "/wordlists"

# Hash files made by the extract_hashes tool (hash_extract.py) live in the
# run's output folder, under this directory inside the sandbox.
DERIVED_HASHES_CONTAINER = "/out/hashes"


class ArgError(Exception):
    """The command is refused. The message says why and what is allowed."""


@dataclass(frozen=True)
class Flag:
    """One accepted option. `kind`: none (no value), file (an attached
    file's name), int, choice (one of `choices`), text (free text, optionally
    matching `pattern`), wordlist (a path under /wordlists/ — a pre-mounted
    read-only directory; not an attached file)."""
    help: str
    kind: str = "none"
    choices: tuple[str, ...] = ()
    pattern: str = ""
    repeat: bool = True
    value_name: str = "VALUE"
    # When True the option may appear with or without a value: --rules alone OR
    # --rules=Jumbo. The kind/pattern still apply when a value IS given.
    optional_value: bool = False

    @property
    def takes_value(self) -> bool:
        return self.kind != "none" or self.optional_value


@dataclass(frozen=True)
class Program:
    name: str
    purpose: str
    flags: dict[str, Flag]              # every spelling ("-r", "--read-file") -> Flag
    required: tuple[str, ...] = ()      # at least one of these must be present
    positional: str = "none"            # "none" | "files" (attached files)
    prepend: tuple[str, ...] = ()       # always added, before the model's arguments
    examples: tuple[str, ...] = ()
    profile: str = "analysis"           # sandbox profile
    notes: str = ""
    package: str = ""                   # the apt package that provides it, if not its own name
    no_file_flags: tuple[str, ...] = ()  # options that need no file (john --list=formats)
    # Pass a long option's value as one "--opt=value" token. john's own option
    # parser rejects "--format NT" ("Option requires a parameter"), and its
    # --wordlist takes an OPTIONAL value, so "--wordlist PATH" meant "john's
    # default list, and PATH is a hash file" — every valued john command was
    # broken this way until 2026-10-16.
    joined_long_values: bool = False
    # Its own run step, for a program that needs more than "run it on the
    # files" (mounts, a rewritten argument order): tool_registry's analyze_file
    # calls run(ctx, command, parsed, binary, agent_dir) once the arguments
    # passed the rules above. None: the plain sandboxed run.
    run: Callable | None = field(default=None, compare=False)


def _both(table: dict[str, Flag], *spellings: str, flag: Flag) -> None:
    for s in spellings:
        table[s] = flag


# Preferences tshark may be given with -o. A list, not a pattern: some
# preferences name a program for tshark to start (the Snort dissector's
# snort.binary and snort.config) or files to read, so an open "any.name:value"
# let a crafted instruction make tshark run a program of its choosing inside the
# sandbox (audit run 1, F24). These only change how packets are decoded.
TSHARK_PREFS = (
    "tcp.desegment_tcp_streams", "tcp.analyze_sequence_numbers", "tcp.relative_sequence_numbers",
    "tcp.calculate_timestamps", "tcp.check_checksum", "tcp.try_heuristic_first", "udp.try_heuristic_first",
    "udp.check_checksum", "ip.defragment", "ip.check_checksum", "ipv6.defragment",
    "http.desegment_headers", "http.desegment_body", "http.dechunk_body", "http.decompress_body",
    "http.tcp.port", "tls.desegment_ssl_records", "tls.desegment_ssl_application_data",
    "tls.ignore_ssl_mac_failed", "dns.desegment_dns_messages", "smb.trans_reassembly",
)
_TSHARK_PREF_RE = (r"^(" + "|".join(re.escape(n) for n in TSHARK_PREFS) +
                   r"):(TRUE|FALSE|true|false|[0-9,-]{1,100})$")


def _tshark_flags() -> dict[str, Flag]:
    t: dict[str, Flag] = {}
    _both(t, "-r", "--read-file", flag=Flag(
        "the attached capture to read (required)", "file", repeat=False, value_name="FILE"))
    _both(t, "-Y", "--display-filter", flag=Flag(
        "only show packets matching this Wireshark display filter, e.g. "
        "'http.request.method == \"POST\"' or 'frame contains \"pass\"'",
        "text", value_name="FILTER", repeat=False))
    _both(t, "-R", "--read-filter", flag=Flag(
        "like -Y but applied while reading (needs -2)", "text", value_name="FILTER", repeat=False))
    t["-2"] = Flag("two-pass analysis (reassembly across the whole capture)")
    _both(t, "-T", flag=Flag(
        "output format", "choice", choices=("fields", "text", "json", "jsonraw", "ek", "pdml", "psml", "tabs"),
        value_name="FORMAT", repeat=False))
    t["-e"] = Flag("a field to print with -T fields (repeat for more), e.g. -e ip.src -e tcp.port",
                   "text", value_name="FIELD")
    t["-E"] = Flag("options for -T fields: header=y, separator=, occurrence=f|l|a, aggregator=, quote=d|s|n",
                   "text", pattern=r"^(bom|header|separator|occurrence|aggregator|quote)=.{1,40}$",
                   value_name="OPTION=VALUE")
    t["-q"] = Flag("quiet: print only statistics (use with -z)")
    t["-V"] = Flag("print the full decoded packet tree")
    t["-x"] = Flag("also print a hex and ASCII dump of each packet")
    _both(t, "-O", flag=Flag("show decoded detail only for these protocols (comma separated)",
                             "text", value_name="PROTOCOLS", repeat=False))
    t["-c"] = Flag("stop after this many packets", "int", value_name="COUNT", repeat=False)
    _both(t, "-d", flag=Flag("Decode As, e.g. tcp.port==8888,http", "text", value_name="SPEC"))
    t["-t"] = Flag("timestamp format (a, ad, adoy, d, dd, e, r, u, ud, udoy)", "text",
                   pattern=r"^(a|ad|adoy|d|dd|e|r|u|ud|udoy)?(\.[0-9]?)?$", value_name="FORMAT", repeat=False)
    t["-u"] = Flag("format of seconds: s or hms", "choice", choices=("s", "hms"),
                   value_name="s|hms", repeat=False)
    t["-z"] = Flag("a statistic or tap, e.g. io,phs  conv,tcp  endpoints,ip  follow,tcp,ascii,0  "
                   "http,tree  expert  credentials", "text", value_name="STATISTIC")
    t["-o"] = Flag("override one of these preferences: " + ", ".join(TSHARK_PREFS) +
                   ", e.g. -o tcp.desegment_tcp_streams:TRUE", "text",
                   pattern=_TSHARK_PREF_RE,
                   value_name="PREF:VALUE, where PREF is one of " + ", ".join(TSHARK_PREFS))
    _both(t, "-j", "-J", flag=Flag("restrict -T json/ek/pdml output to these protocols", "text",
                                   value_name="PROTOCOLS", repeat=False))
    t["--hexdump"] = Flag("hex dump options", "choice",
                          choices=("all", "frames", "ascii", "delimit", "noascii", "time", "notime"),
                          value_name="OPTION")
    t["--enable-protocol"] = Flag("turn on dissection of a protocol", "text", value_name="PROTO")
    t["--disable-protocol"] = Flag("turn off dissection of a protocol", "text", value_name="PROTO")
    t["--only-protocols"] = Flag("dissect only these protocols", "text", value_name="PROTOCOLS", repeat=False)
    t["--disable-all-protocols"] = Flag("turn off every dissector (pair with --enable-protocol)")
    t["--enable-heuristic"] = Flag("turn on a heuristic dissector", "text", value_name="NAME")
    t["--disable-heuristic"] = Flag("turn off a heuristic dissector", "text", value_name="NAME")
    t["--no-duplicate-keys"] = Flag("with -T json: merge duplicate keys")
    return t


TSHARK = Program(
    name="tshark",
    purpose="Wireshark's engine: decode a capture and print packets, fields, conversations "
            "and statistics. The main tool for reading a pcap.",
    flags=_tshark_flags(),
    required=("-r", "--read-file"),
    prepend=("-n",),            # no name resolution; the sandbox has no network anyway
    examples=(
        "tshark -r capture.pcap -q -z io,phs",
        "tshark -r capture.pcap -q -z conv,tcp",
        "tshark -r capture.pcap -Y 'http.request' -T fields -e frame.number -e ip.src -e http.host -e http.request.uri",
        "tshark -r capture.pcap -q -z follow,tcp,ascii,3",
        "tshark -r capture.pcap -Y 'frame contains \"password\"' -x",
        "tshark -r capture.pcap -q -z credentials",
    ),
    notes="Always give -r. -q with -z prints only the statistic. Use -Y with -T fields -e to pull "
          "exactly the columns you need, and -c to cap a first look.",
)


def _capinfos_flags() -> dict[str, Flag]:
    c: dict[str, Flag] = {}
    for f, h in (("-t", "file type"), ("-E", "encapsulation"), ("-I", "interface information"),
                 ("-F", "additional file information"), ("-H", "SHA256 and SHA1 of the file"),
                 ("-k", "capture comment"), ("-p", "packet comments"), ("-c", "number of packets"),
                 ("-s", "file size"), ("-d", "total length of all packets"), ("-l", "snapshot length"),
                 ("-u", "capture duration"), ("-a", "earliest packet time"), ("-e", "latest packet time"),
                 ("-o", "whether packets are in time order"), ("-S", "start/end times as seconds"),
                 ("-y", "average data rate (bytes/s)"), ("-i", "average data rate (bits/s)"),
                 ("-z", "average packet size"), ("-x", "average packet rate"),
                 ("-n", "number of resolved addresses"), ("-D", "number of decryption secrets"),
                 ("-L", "long report (default)"), ("-T", "table report"), ("-M", "machine-readable values"),
                 ("-R", "table header record"), ("-r", "no table header record"),
                 ("-B", "tab separated"), ("-m", "comma separated"), ("-b", "space separated"),
                 ("-N", "no quoting"), ("-q", "single quotes"), ("-Q", "double quotes"),
                 ("-A", "everything (default)")):
        c[f] = Flag(f"show {h}" if f not in ("-L", "-T", "-M", "-R", "-r", "-B", "-m", "-b", "-N", "-q", "-Q", "-A")
                    else h)
    return c


CAPINFOS = Program(
    name="capinfos",
    purpose="Summarize a capture file: packet count, duration, size, time range, file hashes.",
    flags=_capinfos_flags(),
    positional="files",
    examples=("capinfos capture.pcap", "capinfos -c -u -H capture.pcap"),
    notes="Give the attached file(s) as plain arguments.",
    package="tshark",                   # capinfos ships in the tshark package
)

# Suricata is offered ONE option: -r, the attached capture. Everything else —
# the config, the rules, where logs go, that detection runs offline — is fixed
# by code (shared/suricata_offline.py). The model is not offered -c (a config
# of its choosing), --set (any config key), -l or -S (paths), -i/--af-packet/
# --pcap-buffer-size (live capture), -F (a BPF file) or anything that makes
# Suricata listen, write elsewhere or run Lua. A mistake or a crafted
# instruction therefore meets a refusal rather than the sandbox.
SURICATA = Program(
    name="suricata",
    purpose="Run an intrusion-detection engine over a capture: signature alerts, protocol anomalies "
            "and per-protocol records (dns, http, tls, smb, ssh, flows ...).",
    flags={"-r": Flag("the attached capture to analyze (required)", "file", repeat=False, value_name="FILE")},
    required=("-r",),
    prepend=("-c", "/cfg/suricata.yaml", "-l", "/out"),
    examples=("suricata -r capture.pcap",),
    profile="suricata",
    notes="Takes only -r. You get a summary (alerts grouped by signature, event counts) and the full "
          "eve.json / fast.log saved for read_output: search eve.json with pattern '\"event_type\":\"dns\"' "
          "(or http, tls, smb, flow, alert). It can take a minute. If the summary says only the package's "
          "own rules are installed, an empty alert list means nothing — say so rather than calling the "
          "traffic clean.",
    package="suricata",
)



PROGRAMS: dict[str, Program] = {p.name: p for p in (TSHARK, CAPINFOS, SURICATA)}


# Which module added each program that is not the core's own (register()).
_ADDED_BY: dict[str, str] = {}


def register(program: Program, *, by: str) -> None:
    """Add a paid agent's program (plugin API 2); `by` is the adding module's
    name (its __name__). Adding only: a name the table already has is
    refused, so a package can never quietly swap a reviewed program's rules
    for its own."""
    if not isinstance(program, Program):
        raise TypeError(f"register() takes a Program, not {type(program).__name__}")
    if program.name in PROGRAMS:
        if PROGRAMS[program.name] is program and _ADDED_BY.get(program.name) == by:
            return
        raise ValueError(f"analysis program '{program.name}' is already defined; a package may add "
                         f"programs, never replace one")
    PROGRAMS[program.name] = program
    _ADDED_BY[program.name] = by


def available_to(module: str | None) -> set[str]:
    """The programs an agent may list: the core's own, plus those its own
    programs module added (none other's, even when loaded in this process)."""
    return {n for n in PROGRAMS if _ADDED_BY.get(n) in (None, module)}


def names() -> list[str]:
    return sorted(PROGRAMS)


def binary_path(name: str) -> str | None:
    """Where the program is installed, or None. Only /usr and /bin exist
    inside the sandbox, so anything resolving elsewhere counts as missing."""
    found = shutil.which(name)
    return found if found and found.startswith(("/usr/", "/bin/")) else None


def offered() -> list[dict]:
    """What the agent builder may offer: each program, whether it is installed,
    and its purpose. Never the cracking programs: john and hashcat belong to
    the cracker agent alone (Carve-out A)."""
    return [{"name": p.name, "purpose": p.purpose, "installed": bool(binary_path(p.name)),
             "package": p.package or p.name, "examples": list(p.examples)}
            for p in PROGRAMS.values() if p.profile != "cracker"]


# ---------------------------------------------------------------------------
# the command parser
# ---------------------------------------------------------------------------
@dataclass
class Parsed:
    program: str
    argv: list[str]                     # [binary, args...] with file names mapped into the sandbox
    files: list[str] = field(default_factory=list)   # attached files this command reads


def _flag_summary(p: Program) -> str:
    seen, rows = set(), []
    for spelling, f in p.flags.items():
        if id(f) in seen:
            continue
        seen.add(id(f))
        alts = [s for s, g in p.flags.items() if g is f]
        rows.append(f"  {' / '.join(alts)}{' ' + f.value_name if f.takes_value else ''}  — {f.help}")
    return "\n".join(rows)


_WORDLIST_RE = re.compile(
    r"^/wordlists/[A-Za-z0-9][A-Za-z0-9_./-]{0,119}$"
)


def _check_value(spelling: str, f: Flag, value: str, attached: set[str],
                 derived: set[str] = frozenset()) -> tuple[str, str | None]:
    """(value to pass on, attached file used or None) or raise ArgError.
    `derived`: hash files extract_hashes made for this run (hash_extract.py),
    nameable like an attached file and mapped into the output folder."""
    if len(value) > MAX_VALUE_CHARS or "\x00" in value or "\n" in value or "\r" in value:
        raise ArgError(f"{spelling}: the value is too long or contains a control character.")
    if value.startswith("-"):
        # A value that looks like an option can become one: hashcat's --mask is
        # moved to a trailing positional, where '--outfile=...' would be read as
        # an option (audit run 1, F23). No value here ever needs a leading '-'.
        raise ArgError(f"{spelling}: the value must not start with '-' ({value!r}).")
    if f.kind == "file":
        name = value[len(IN_DIR) + 1:] if value.startswith(IN_DIR + "/") else value
        if name.startswith(DERIVED_HASHES_CONTAINER + "/"):
            name = name[len(DERIVED_HASHES_CONTAINER) + 1:]
        if name in derived and name not in attached:
            return f"{DERIVED_HASHES_CONTAINER}/{name}", name
        if name not in attached:
            have = ", ".join(sorted(attached | set(derived))) or "(none)"
            raise ArgError(f"{spelling} {value!r}: that is not a file attached to this run. "
                           f"Attached: {have}. Use list_files to see them.")
        return f"{IN_DIR}/{name}", name
    if f.kind == "wordlist":
        if not _WORDLIST_RE.match(value) or ".." in value:
            raise ArgError(
                f"{spelling} {value!r}: wordlist path must be under {WORDLISTS_CONTAINER}/ "
                f"with no '..' (e.g. {WORDLISTS_CONTAINER}/rockyou.txt or "
                f"{WORDLISTS_CONTAINER}/hashcat-rules/best66.rule). "
                f"Use list_files to see attached files; these are pre-mounted host wordlists.")
        return value, None
    if f.kind == "int":
        if not re.fullmatch(r"[0-9]{1,9}", value):
            raise ArgError(f"{spelling} needs a whole number, not {value!r}.")
        return value, None
    if f.kind == "choice":
        if value not in f.choices:
            raise ArgError(f"{spelling} must be one of: {', '.join(f.choices)} (not {value!r}).")
        return value, None
    if f.pattern and not re.fullmatch(f.pattern, value):
        raise ArgError(f"{spelling} {value!r}: not in the form {f.value_name}.")
    return value, None


def parse_command(command: str, attached: set[str] | list[str], *,
                  allowed: set[str] | None = None, derived: set[str] = frozenset()) -> Parsed:
    """Validate one command string and return the argument list to run in the
    sandbox. `attached` is the set of file names attached to this run;
    `allowed` the program names this agent may use (default: all). Raises
    ArgError with a message the model can act on."""
    attached = set(attached)
    if not isinstance(command, str) or not command.strip():
        raise ArgError("give a command, e.g.  tshark -r capture.pcap -q -z io,phs")
    if len(command) > MAX_COMMAND_CHARS:
        raise ArgError(f"the command is too long ({len(command)} characters; the limit is {MAX_COMMAND_CHARS}).")
    try:
        tokens = shlex.split(command)
    except ValueError as e:
        raise ArgError(f"the command could not be parsed ({e}). Check the quotes.")
    if not tokens:
        raise ArgError("give a command, e.g.  tshark -r capture.pcap -q -z io,phs")

    name = tokens[0]
    allowed = set(PROGRAMS) if allowed is None else set(allowed) & set(PROGRAMS)
    if name not in allowed:
        raise ArgError(f"'{name}' is not a program this agent may run. Allowed: "
                       f"{', '.join(sorted(allowed)) or '(none)'}. Give the program name alone "
                       f"(no path), then its options.")
    if not attached:
        raise ArgError("no files are attached to this run, so there is nothing to analyze. "
                       "Ask the operator to attach the file (the paperclip on this page).")
    prog = PROGRAMS[name]

    out: list[str] = list(prog.prepend)
    files: list[str] = []
    seen: dict[int, int] = {}
    present: set[str] = set()

    def take(spelling: str, value: str | None) -> None:
        f = prog.flags[spelling]
        if f.takes_value:
            if value is None and f.optional_value:
                # --rules or --incremental with no value: pass the flag alone
                out.append(spelling)
            else:
                checked, used = _check_value(spelling, f, value, attached, derived)
                if prog.joined_long_values and spelling.startswith("--"):
                    out.append(f"{spelling}={checked}")
                else:
                    out.extend([spelling, checked])
                if used and used not in files:
                    files.append(used)
        else:
            out.append(spelling)
        seen[id(f)] = seen.get(id(f), 0) + 1
        if seen[id(f)] > 1 and not f.repeat:
            raise ArgError(f"{spelling} may be given only once.")
        present.add(spelling)

    def refuse_flag(spelling: str) -> ArgError:
        return ArgError(f"{name} does not allow '{spelling}' here. The options this agent may use:\n"
                        f"{_flag_summary(prog)}")

    i, only_positionals = 1, False
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if only_positionals or not tok.startswith("-") or tok == "-":
            if tok == "-":
                raise ArgError("reading from standard input is not available; name an attached file.")
            if prog.positional != "files":
                raise ArgError(f"{name} takes no bare arguments (got {tok!r}). Pipes, redirects and "
                               f"`;` do not exist here: there is no shell. Use the options of {name} "
                               f"itself (-Y, -c, -z ...) to filter.")
            checked, used = _check_value("file", Flag("", "file"), tok, attached, derived)
            out.append(checked)
            if used and used not in files:
                files.append(used)
            continue
        if tok == "--":
            only_positionals = True
            continue
        if tok.startswith("--"):
            spelling, eq, val = tok.partition("=")
            if spelling not in prog.flags:
                raise refuse_flag(spelling)
            f = prog.flags[spelling]
            if f.takes_value:
                if not eq:
                    if f.optional_value:
                        take(spelling, None)
                    elif i >= len(tokens):
                        raise ArgError(f"{spelling} needs a value ({f.value_name}).")
                    else:
                        val = tokens[i]; i += 1
                        take(spelling, val)
                else:
                    take(spelling, val)
            else:
                if eq:
                    raise ArgError(f"{spelling} takes no value.")
                take(spelling, None)
            continue
        # a cluster of short options: -qV, -Tfields, -Eheader=y, -c10
        j = 1
        while j < len(tok):
            spelling = "-" + tok[j]
            if spelling not in prog.flags:
                raise refuse_flag(spelling)
            f = prog.flags[spelling]
            if not f.takes_value:
                take(spelling, None)
                j += 1
                continue
            rest = tok[j + 1:]
            if rest:
                val = rest
            elif i < len(tokens):
                val = tokens[i]; i += 1
            else:
                raise ArgError(f"{spelling} needs a value ({f.value_name}).")
            take(spelling, val)
            break

    if prog.required and not any(r in present for r in prog.required):
        raise ArgError(f"{name} needs {' or '.join(prog.required)} to name the attached file to read. "
                       f"Attached: {', '.join(sorted(attached))}.")
    if prog.positional == "files" and not files and not (present & set(prog.no_file_flags)):
        raise ArgError(f"{name} needs the attached file(s) to read. Attached: {', '.join(sorted(attached))}.")
    return Parsed(program=name, argv=[name, *out], files=files)


# ---------------------------------------------------------------------------
# the text the model reads
# ---------------------------------------------------------------------------
def tool_description(program_names: list[str] | set[str]) -> str:
    """The analyze_file tool's description for an agent allowed these programs."""
    lines = ["Run ONE analysis program on a file the operator attached to this run, inside a sandbox "
             "(no network, read-only input, time and memory limits). Pass the whole command as "
             "`command`, starting with the program name and naming attached files by their plain "
             "names (see list_files). There is no shell: no pipes, redirects or `;`. The full output "
             "is saved; you get a trimmed head plus a file name to search with read_output.",
             "Programs:"]
    for n in sorted(set(program_names) & set(PROGRAMS)):
        p = PROGRAMS[n]
        lines.append(f"- {n}: {p.purpose} {p.notes}".rstrip())
        lines += [f"    e.g. {e}" for e in p.examples]
    return "\n".join(lines)

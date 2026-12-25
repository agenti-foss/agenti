"""
nikto_recon.py — nikto, held to reconnaissance (audit run 3, F02).

nikto's stock run is not recon: it uploads a test file (put_del_test), sends
Shellshock headers, posts command-execution payloads (`system('id')`), tries
~170 default passwords on any login prompt (auth) and logs in to admin pages
with default credentials. A recon agent may do none of that (CLAUDE.md,
invariant 3), and the model cannot be trusted to opt out. So every nikto run
from run_scan is fixed, not chosen:

  * PLUGINS     an explicit list: no put_del_test, shellshock, auth or
                dictionary, and a plugin nikto adds in a later version is not
                in it until someone reviews it here.
  * TUNING      the test classes nikto runs: never 0 upload, 4 injection,
                6 denial of service, 7 server-wide file retrieval, 8 command
                execution, 9 SQL injection, a auth bypass, c remote inclusion.
                (nikto's reverse syntax needs an x before EACH class.)
  * SKIPIDS     nikto's class labels are not enough: ~150 tests labelled
                "interesting file" or "information disclosure" still read
                ../../Windows/win.ini, inject a command after %0a, or ask the
                target to fetch a cloud metadata URL. skip_ids() reads the
                INSTALLED test database at every run and skips each test that
                breaks a rule below, so a nikto update is filtered the same way.
  * no updates  nikto never contacts cirt.net or its version API.

write_config() puts the config, with the computed skip list, in run_scan's
empty working folder just before nikto starts; recon_programs.NIKTO passes it
with -config, and nikto then reads no other config file. Anything that cannot
be read refuses the scan (NiktoUnavailable): no filter, no nikto.
"""
from __future__ import annotations

import csv
import re
from pathlib import Path
from urllib.parse import unquote

TEMPLATE = Path(__file__).resolve().with_name("nikto-recon.conf")
CONFIG_NAME = "nikto-recon.conf"

PLUGINS = ";".join((
    "tests(report:500)", "headers", "cookies", "robots", "options", "ssl", "outdated", "msgs",
    "favicon", "multiple_index", "negotiate", "content_search", "paths", "cgi", "sitefiles",
    "apacheusers", "springboot", "optionsbleed", "ms10_070",
))
BAD_CLASSES = "046789ac"
TUNING = "".join("x" + c for c in BAD_CLASSES)
# Tests that only read: anything else (POST, PUT, DELETE, SEARCH ...) sends data,
# and so does any test with a request body (some GETs carry an SSI include).
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# A payload in a test's path, body or headers: a path that climbs out of where it
# is (../, ..\ and their encodings), a well-known file outside the web root,
# an injected script or command, a password, a whole URL (the target is asked
# to fetch another host: a proxy or remote-inclusion probe), or one of nikto's
# macros that becomes such a payload when it runs: @LFI (a file outside the web
# root: /etc/hosts, \\Windows\\win.ini), @RFIURL, @SHELLSHOCK, @JUNK (filler
# for overflow probes).
PAYLOAD = re.compile(
    r"\.\.(?:/|\\|%2f|%5c|%252f|%255c|%c0%af|%u2215)|%2e%2e|%252e|"
    r"/etc/(?:passwd|shadow|hosts)|win\.ini|boot\.ini|system32|"
    r"<script|%3cscript|javascript:|system\(|passthru|shell_exec|`|%60|%0a|%0d|"
    r"[;|&]\s*(?:id|cat|ls|uname|wget|curl|echo)\b|"
    r"pass(?:word|wd)?=|pwd=|"
    r"[a-z][a-z0-9+.-]*://|"
    r"@LFI|@RFI|@SHELLSHOCK|@JUNK",
    re.I)
# A request that asks for a change (a page or a parameter that adds, deletes, resets,
# saves) or for a command to run. Only what reads stays: enum may test whether a
# known hole is there, never change, delete or run anything (owner, 2026-12-25;
# audit run 4, F46). Pages that only show a form (install.php, addedit.php) stay.
CHANGES = re.compile(
    r"/exec/|\|\s*[a-z]|"
    r"(?:^|/)(?:del|delent|delete\w*|deleting|remove\w*|reset\w*|save_\w+|\w*(?:add|set|update)[_-]?passwd)"
    r"(?:\.(?!inc\b)\w+)?(?:[?/&]|$)|"
    r"/(?:add|new|create|insert|update|edit)\w*\.\w+\?[^|]*=|"
    r"[?&][^=&]*=(?:add|del|delete|remove|reset|drop|save|set|insert|update|create|shutdown|reboot|restart|stop|kill)\b|"
    r"[?&;](?:cmd|exec|execute|command|run|shell|pingto|ping|system)=(?!list|menu|query|status|version)",
    re.I)


def unquoted(text: str) -> str:
    """Decoded twice, the way a target behind a proxy may read it."""
    return unquote(unquote(text))


# Fixed on top of the rules: e107's db.php (POST dump_sql), OpenStage default
# password, the Cisco SSL-VPN login (also caught by the rules; kept as a floor).
ALWAYS_SKIP = ("003129", "007062", "007063", "007064", "007065", "007077")


class NiktoUnavailable(Exception):
    """nikto cannot be held to recon on this host, so it does not run."""


def _template() -> str:
    try:
        return TEMPLATE.read_text()
    except OSError as e:
        raise NiktoUnavailable(f"nikto's recon configuration ({TEMPLATE}) cannot be read: {e}")


def _setting(conf: str, key: str) -> str:
    m = re.search(rf"^{key}=(\S+)", conf, re.M)
    if not m:
        raise NiktoUnavailable(f"nikto's recon configuration has no {key}")
    return m.group(1)


def skip_ids(db_text: str) -> tuple[list[str], int]:
    """(ids to skip, tests kept) for nikto's db_tests. Columns: id, refs,
    classes, uri, method, match, message, data, headers."""
    skip, kept = list(ALWAYS_SKIP), 0
    seen = set(skip)
    for row in csv.reader(line for line in db_text.splitlines() if line.startswith('"')):
        if len(row) < 5 or not row[0].isdigit():
            continue
        classes, uri, method = row[2].lower(), row[3], row[4].upper()
        sent = " ".join([uri, *row[7:9]])
        if (not classes.strip() or any(c in classes for c in BAD_CLASSES)
                or method not in SAFE_METHODS or (len(row) > 7 and row[7].strip())
                or PAYLOAD.search(sent) or CHANGES.search(unquoted(uri))):
            if row[0] not in seen:
                seen.add(row[0])
                skip.append(row[0])
        elif row[0] not in ALWAYS_SKIP:
            kept += 1
    if not kept:
        raise NiktoUnavailable("nikto's test database holds no test that passes the recon rules")
    return skip, kept


_FILTERED: dict = {}     # one run's scans share the filtered list of the same db


def write_config(cwd: str | Path) -> int:
    """Write the run's nikto config into `cwd` (run_scan's own empty folder).
    Returns how many database tests stay."""
    conf = _template()
    db = Path(_setting(conf, "DBDIR")) / "db_tests"
    try:
        st = db.stat()
        key = (str(db), st.st_ino, st.st_size, st.st_mtime_ns)    # an updated db is filtered again
        if key not in _FILTERED:
            _FILTERED.clear()
            _FILTERED[key] = skip_ids(db.read_text(encoding="latin-1"))
    except OSError as e:
        raise NiktoUnavailable(f"nikto's test database ({db}) cannot be read, so its tests cannot be "
                               f"filtered to recon: {e}. Is nikto installed?")
    skip, kept = _FILTERED[key]
    conf = re.sub(r"^SKIPIDS=.*$", "SKIPIDS=" + " ".join(skip), conf, flags=re.M)
    if "SKIPIDS=" + " ".join(skip) not in conf:
        raise NiktoUnavailable("nikto's recon configuration has no SKIPIDS line")
    (Path(cwd) / CONFIG_NAME).write_text(conf)
    return kept

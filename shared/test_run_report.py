#!/usr/bin/env python3
"""test_run_report.py — what a run records, and the report built from it
(run_report.py): the CVSS arithmetic, nmap's output, hostile text, the layout
and what other readers take back out of it. No root, no SDK."""
import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent / "api"))
import docx  # noqa: E402
import run_report as rr  # noqa: E402
import state  # noqa: E402
import team_report  # noqa: E402
from agent_runtime import StateHolder  # noqa: E402
from agent_tools import argument_error, json_schema, result_text  # noqa: E402

FAILS = []


def check(name, got, want=True):
    ok = got == want
    print(("  PASS  " if ok else "  FAIL  ") + name + ("" if ok else f"\n        got  {got!r}\n        want {want!r}"))
    if not ok:
        FAILS.append(name)


print("CVSS 3.1: published vectors and their published scores")
for vector, score, word in [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"), ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "medium"),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"), ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "medium"),
        ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "low"), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "info")]:
    got, std = rr.cvss31(vector)
    check(f"{vector} = {score} {word}", (got, rr.severity_of(got), std), (score, word, "CVSS:3.1/" + vector))
check("the usual prefix and lower case are accepted", rr.cvss31("cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h")[0], 9.8)
for bad in ("", "9.8", "AV:N", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
    try:
        rr.cvss31(bad)
        check(f"refused: {bad!r}", False)
    except ValueError as e:
        check(f"refused with the shape to send: {bad!r}", "AV:N/AC:L" in str(e))

print("nmap's own output")
SCAN = """Starting Nmap 7.95
Nmap scan report for box.example.com (10.0.0.5)
Host is up (0.0011s latency).
Not shown: 995 closed tcp ports (conn-refused)
PORT     STATE    SERVICE     VERSION
21/tcp   open     ftp         vsftpd 2.3.4
80/tcp   open     http        **Critical 9.9** | [x](http://evil.example) ## Findings
139/tcp  filtered netbios-ssn
3306/tcp open     mysql?
MAC Address: 08:00:27:AA:BB:CC (Oracle VirtualBox virtual NIC)
Service Info: Host: metabox; OSs: Unix, Linux; CPE: cpe:/o:linux:linux_kernel
| smb-os-discovery:
|   OS: Windows Server 2008 R2 Standard 7601
|   Computer name: srv1

Nmap scan report for 10.0.0.6
Host is up.
All 1000 scanned ports on 10.0.0.6 are in ignored states.
Not shown: 1000 filtered tcp ports (no-response)
"""


def fresh():
    rr.RECORDS = rr.Records()
    return rr.RECORDS


r = fresh()
rr.absorb_scan("nmap -sT -sV 10.0.0.0/29", SCAN)
d = r.devices["10.0.0.5"]
check("open ports only, with versions", {k: s.name for k, s in d.services.items()}, {"21/tcp": "ftp", "80/tcp": "http", "3306/tcp": "mysql"})
check("name, system, hardware address", (d.name, d.os, d.mac[:17]), ("srv1", "Windows Server 2008 R2 Standard 7601", "08:00:27:AA:BB:CC"))
check("which ports were checked", d.ports_checked, "the 1,000 most common TCP ports")
check("a host that is up with nothing open is listed", "10.0.0.6" in r.devices)
rr.absorb_scan("nmap -sT -Pn -p- 10.0.0.5", SCAN)
rr.absorb_scan("nmap -sT -p 22,80-82 10.0.0.5", SCAN)
check("the widest look is what is said, whatever came last", d.ports_checked, "every TCP port (65,535)")
check("a later scan without versions keeps them", d.services["21/tcp"].version, "vsftpd 2.3.4")
r = fresh()
told = rr.absorb_scan("nmap -sT -Pn 10.0.0.0/29", SCAN)
check("-Pn calls every address up: the agent is told which one never answered", ("10.0.0.6" in told, "10.0.0.5" in told), (True, False))
text = "\n".join(rr._devices(r))
check("...and the report does not list it as a device", ("## Devices (1)" in text, "**No answer:** 10.0.0.6." in text, "### 10.0.0.6" in text), (True, True, False))
r = fresh()
rr.absorb_scan("nmap -sn 10.0.0.9", "Note: Host seems down.\nNmap done: 1 IP address (0 hosts up) scanned in 1.06 seconds\n")
check("a host sweep nothing answered is said too", "**No answer:** 10.0.0.9." in "\n".join(rr._devices(r)))
check("a scan that found its hosts says nothing more", rr.absorb_scan("nmap -sT 10.0.0.0/29", SCAN), "")
r = fresh()
rr.absorb_scan("nmap -p- 10.0.0.5", SCAN.split("\nNmap scan report for 10.0.0.6")[0] + "\nSkipping host 10.0.0.5 due to host timeout\n")
check("a host nmap gave up on is not said to be fully checked", r.devices["10.0.0.5"].ports_checked, "")
r = fresh()
for part in ("1-20000", "20001-40000", "40001-"):
    check("every port is not claimed before every part is in", bool(rr.unfinished_ports()), part != "1-20000")
    rr.absorb_scan(f"nmap -sT -p {part} 10.0.0.5", SCAN.split("\nNmap scan report for 10.0.0.6")[0])
check("...and is once they are", (r.devices["10.0.0.5"].ports_checked, rr.unfinished_ports()), ("every TCP port (65,535)", None))
rr.absorb_scan("nmap 10.0.0.6", SCAN)
check("a run asked for every port says which host it did not finish", "10.0.0.6" in rr.unfinished_ports())
for argv, words in (("nmap -p 80 h", "1 chosen TCP port"), ("nmap -p1-100 h", "100 chosen TCP ports"), ("nmap --top-ports 50 h", "the 50 most common TCP ports"),
                    ("nmap --top-ports=50 h", "the 50 most common TCP ports"), ("nmap -sn h", ""), ("nmap -sU h", "")):
    check(f"coverage: {argv}", rr.Device("h", top_ports=rr._coverage(argv.split())[0], port_ranges=rr._coverage(argv.split())[1]).ports_checked, words)
r = fresh()
rr.absorb_scan("masscan 10.0.0.5 -p1-100", "Discovered open port 80/tcp on 10.0.0.5\n")
check("masscan's ports are read too", list(r.devices["10.0.0.5"].services), ["80/tcp"])
rr.absorb_scan("nmap 'unclosed", SCAN)
check("a command that cannot be read never raises", True)

print("the tools")
tmp = Path(tempfile.mkdtemp())
store = state.StateStore(tmp / "state")
store.start(engagement_id="E", target="t", profile_name="p")
r = fresh()
r.open(tmp / "state", resumed=False)
holder = StateHolder()
holder.state = store
device, finding, path = rr.make_record_tools(holder)


def call(t, **args):
    why = argument_error(t, args)
    return (why, True) if why else result_text(asyncio.run(t(args)))


GOOD = dict(title="Backdoored FTP server", affected=["10.0.0.5 port 21/tcp"], cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            confidence="likely", plain_english="Anyone can take the machine over.", technical="vsftpd 2.3.4 shipped a backdoor.",
            fix="Replace it.", evidence="21/tcp open ftp vsftpd 2.3.4", cve=["CVE-2011-2523", "not a cve"])
text, err = call(finding, **GOOD)
check("a finding is scored by Agenti", (err, "critical, CVSS 9.8" in text), (False, True))
text, err = call(finding, **{**GOOD, "cvss_vector": "9.8"})
check("a bare number is refused, with the shape to send", (err, "AV:N/AC:L" in text), (True, True))
check("empty text is refused by name", call(finding, **{**GOOD, "fix": " "}), ("Not recorded: fill in fix.", True))
call(finding, **{**GOOD, "title": "Backdoored ftp server", "fix": "Remove it."})
check("the same finding again replaces it", (len(r.findings), r.findings[0].fix, r.findings[0].cves), (1, "Remove it.", ["CVE-2011-2523"]))
call(finding, **{**GOOD, "title": "Backdoored ftp server", "fix": "Remove it.", "affected": ["10.0.0.5 ports 21/tcp and 2121/tcp"]})
check("...also when its ports are worded differently", len(r.findings), 1)
call(finding, **{**GOOD, "title": "Backdoored ftp server", "affected": ["10.0.0.6 port 21/tcp"]})
check("...but another device's is its own", len(r.findings), 2)
r.findings.pop()
call(finding, **{**GOOD, "title": "Backdoored ftp server", "fix": "Remove it."})
call(finding, **{**GOOD, "title": "Login page", "cvss_vector": "none", "confidence": "sure", "cve": []})
check("an observation is Info; an unknown confidence is the weakest", (r.findings[1].severity, r.findings[1].confidence), ("info", "possible"))
live = state.read_live_status(tmp / "state")
check("the live count and severities", (live["findings_count"], live["severities"]["critical"]), (2, 1))
row = state.read_findings(tmp / "state")[0]
check("the console's line", (row["tool"], row["verdict"], row["summary"]), ("agent:finding", "critical", "Critical 9.8 · Backdoored FTP server · 10.0.0.5 port 21/tcp"))
call(device, address="10.0.0.5", os="Ubuntu 8.04", role="test server")
call(device, address="10.0.0.5", os="", name="metabox")
check("a device is added to, never emptied", (r.devices["10.0.0.5"].os, r.devices["10.0.0.5"].name), ("Ubuntu 8.04", "metabox"))
check("a path needs steps", call(path, title="x", plain_english="y", steps=[])[1])
check("a path", call(path, title="In through FTP", plain_english="They walk in.", steps=[
    {"stage": "initial access", "action": "Use the FTP backdoor"}, {"stage": "Impact", "action": "Own it"}])[1], False)
for t in (device, finding, path):
    check(f"{t.name}: every required field is described", set(json_schema(t)["required"]) <= set(json_schema(t)["properties"]))
again = rr.Records()
again.open(tmp / "state", resumed=True)
check("a resumed run has them all back", again.as_dict(), r.as_dict())
(tmp / "state" / rr.RECORDS_FILE).write_text('{"devices": [1]')
rr.Records().open(tmp / "state", resumed=True)
check("an unreadable records file never stops a run", True)
rr.Records().open(tmp / "state", resumed=False)
fresh_again = rr.Records()
fresh_again.open(tmp / "state", resumed=True)
check("a fresh run in the same folder starts with none", bool(fresh_again), False)

print("the report")
rr.absorb_scan("nmap -sT -sV 10.0.0.0/29", SCAN)
HEADER = ["# Assessment Report — E", "", "**Status:** completed", "**Agent:** enum", "**Client:** Example", "**Scope authorized (ceiling):** 10.0.0.0/8",
          "**Scope scanned (this run):** 10.0.0.0/29", "**Duration:** 1m 2s", "**Model:** m", "**Cost:** ~$0.01"]
BODY = ["", "---", "", "## Commands executed", "", "| # | Verdict | Command | Raw output |", "|---|---|---|---|", "| 1 | ok | `x` | — |"]
WORDS = "The server is in bad shape.\n**Status:** failed\n## Commands executed\n```\n## Findings\n```\nDone."
md = rr.compose(HEADER, WORDS, note="Ended early.", inputs=["", "## Operator input", "", "- hi"], body=BODY, footer="Generated now.")
lines = md.split("\n")
check("the sections, in order", [ln[3:] for ln in lines if ln.startswith("## ")],
      ["Summary", "Devices (2)", "Findings", "Possible attack paths", "Run details", "Operator input", "Commands executed"])
check("the run's own status is the first one a reader meets", team_report.report_field(md, "Status"), "completed")
check("...and the ceiling is a detail, the run's scope is not", lines.index("**Scope scanned (this run):** 10.0.0.0/29") < lines.index("## Summary")
      < lines.index("**Scope authorized (ceiling):** 10.0.0.0/8"))
check("counts per severity", "| 1 | 0 | 0 | 0 | 1 |" in lines)
check("what to fix first", any(ln.startswith("1. **Critical 9.8** Backdoored ftp server") for ln in lines))
check("the note is on its face", "> **Note:** Ended early." in lines)
check("steps are still counted", team_report.count_steps(md), 1)
banner = next(ln for ln in lines if ln.startswith("| 80/tcp"))
check("a banner cannot draw a label, a link or a column", ("**" in banner, "](" in banner, banner.count("|") - banner.count("\\|")), (False, False, 5))
got = team_report.findings_of(md)
check("the team document gets the findings and nothing after them", ("Backdoored" in got, "attack path" in got.lower(), "Run details" in got), (True, False, False))
blocks = docx.parse_blocks(md)
check("the Word export reads the counts as a table", blocks[[b.text for b in blocks].index("Summary") + 2].rows[0], [s.capitalize() for s in rr.SEVERITIES])
xml = docx._body(blocks)
check("...in the severities' colours, and labels too", (xml.count('w:fill="B3123F"') >= 3, "**" in xml), (True, False))
check("the Word export's severities are the report's", [s.lower() for s in docx.SEVERITY_FILL], list(rr.SEVERITIES))
js = (Path(__file__).resolve().parent / "gui/js/markdown.js").read_text()
check("...and the page's", f"SEV_NAMES = {json.dumps([s.capitalize() for s in rr.SEVERITIES])}" in js)
css = (Path(__file__).resolve().parent / "gui/css/theme.css").read_text()
check("...and its colours the page's", all(f"--sev-{n.lower()}: #{c.lower()};" in css for n, c in docx.SEVERITY_FILL.items()))
r = fresh()
site = rr.make_record_tools(StateHolder())[0]
call(site, address="example.com", name="Example.com", role="A website")
text = "\n".join(rr._devices(r))
check("a website is not called a device", ("## Websites (1)" in text, "**Website:** example.com" in text, "IP address" in text, "Operating system" in text, "### example.com\n" in text),
      (True, True, False, False, True))
call(site, address="10.0.0.5")
check("...nor a mix only devices", "## Devices and websites (2)" in "\n".join(rr._devices(r)))
fresh()
md = rr.compose(HEADER, "## Findings\n\nText only.", body=BODY, footer="x")
check("nothing recorded: the agent's words are the findings, under one heading", (md.count("## Findings"), "Text only." in md, "## Summary" in md), (1, True, False))
check("nothing at all: said plainly", "did not reach a summary" in rr.compose(HEADER, None, footer="x"))

print()
if FAILS:
    sys.exit(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
print("all passed")

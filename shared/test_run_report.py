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
check("-Pn calls every address up: the agent is told which one never answered", [a in told.split("Known trouble")[0] for a in ("10.0.0.6", "10.0.0.5")], [True, False])
check("...and in the same breath of known trouble with what it found", "10.0.0.5 port 21/tcp" in told.split("Known trouble")[1])
text = "\n".join(rr._devices(r))
check("...and the report does not list it as a device", ("## Devices (1)" in text, "**No answer:** 10.0.0.6." in text, "### 10.0.0.6" in text), (True, True, False))
PTR = ";; QUESTION SECTION:\n;{0}.0.0.10.in-addr.arpa.\tIN\tPTR\n\n;; ANSWER SECTION:\n{0}.0.0.10.in-addr.arpa. 0\tIN\tPTR\t{1}.\n"
for host, name in ((5, "other.example"), (6, "PC-01"), (7, "ghost")):
    rr.absorb_scan(f"dig @10.0.0.5 -x 10.0.0.{host}", PTR.format(host, name))
check("a name server's answer names the device that gave no name, never another or a new one",
      {a: d.name for a, d in r.devices.items()}, {"10.0.0.5": "srv1", "10.0.0.6": "PC-01"})
check("...and is shown where nothing answered", "**No answer:** 10.0.0.6 · PC-01." in "\n".join(rr._devices(r)))
r.devices["10.0.0.6"].name = ""
rr.absorb_scan("dig @10.0.0.5 -x 10.0.0.6 +short", ";; communications error to 10.0.0.5#53: timed out\n")
check("an error is not a name", r.devices["10.0.0.6"].name, "")
rr.absorb_scan("dig @10.0.0.5 -x 10.0.0.6 +short", "PC-01.\n")
check("...the short answer is", r.devices["10.0.0.6"].name, "PC-01")
r = fresh()
rr.absorb_scan("nmap -sn 10.0.0.9", "Note: Host seems down.\nNmap done: 1 IP address (0 hosts up) scanned in 1.06 seconds\n")
check("a host sweep nothing answered is said too", "**No answer:** 10.0.0.9." in "\n".join(rr._devices(r)))
check("a scan that found its hosts has no such note", "NOTE:" in rr.absorb_scan("nmap -sT 10.0.0.0/29", SCAN), False)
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
check("a path", call(path, title="In through FTP", hosts=["10.0.0.5"], plain_english="They walk in.", steps=[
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
      ["Summary", "Findings", "Possible attack paths", "Devices (2)", "Weaknesses on this device", "Attack paths through this device",
       "Open ports", "Weaknesses on this device", "Run details", "Operator input", "Commands executed"])
check("the pages: the main report, one for each device, the record", [ln[2:] for ln in lines if ln.startswith("# ")],
      ["Assessment Report — E", "Device 10.0.0.5 · srv1", "Device 10.0.0.6", "Run record"])
main_page = md.split("\n# Device ")[0]
check("the main report: a row for the serious finding, the other one counted", ("| 1 | **Critical 9.8** | Backdoored" in main_page, "**Technical detail:**" in main_page,
      "Login page" in main_page, "1 less serious finding is on the devices' pages" in main_page), (True, False, False, True))
page5 = md.split("\n# Device 10.0.0.5")[1].split("\n# ")[0]
check("the device's page: everything about it", ("**Technical detail:**" in page5, "| 21/tcp |" in page5, "2. Login page" in page5, "- **In through FTP:**" in page5), (True,) * 4)
check("the table of devices", "| 10.0.0.5 | srv1 | 3 | 2 | **Critical 9.8** |" in lines)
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
check("...and where the attack paths are", 'PATHS_SECTION = "Possible attack paths"' in js and "## Possible attack paths" in rr._paths([], expected=True))
pages_js = (Path(__file__).resolve().parent / "gui/js/report-pages.js").read_text()
check("...and the names of a report's pages", f'DEVICE = "{rr.DEVICE_PAGE[2:]}", RECORD = "{rr.RECORD_PAGE[2:]}"' in pages_js)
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
print("several devices: nothing lost, nothing mixed up")
r = fresh()
holder.state = None
tools = {t.name: t for t in rr.make_record_tools(holder)}
for n in (1, 11, 12):
    call(tools["record_device"], address=f"10.0.0.{n}", role=f"host {n}")
for n, where in ((1, ["10.0.0.1 port 21/tcp"]), (2, ["10.0.0.12 port 80/tcp", "10.0.0.11 port 80/tcp"]), (3, ["the whole network"]), (4, ["192.0.2.77 port 1/tcp"])):
    call(tools["record_finding"], **{**GOOD, "title": f"Finding number {n}", "affected": where, "cvss_vector": GOOD["cvss_vector"] if n < 3 else "none"})
check("asked for attack paths, naming the serious ones", all(w in rr.missing_paths() for w in ("Finding number 1 on 10.0.0.1", "record_attack_path")) and "number 3" not in rr.missing_paths())
md = rr.compose(HEADER, WORDS, footer="x")
page = {p.split("\n")[0].split(" · ")[0]: p for p in md.split("\n# ")[1:]}
check("a page for each device, one for the rest, the record", list(page), ["Device 10.0.0.1", "Device 10.0.0.11", "Device 10.0.0.12", "Other findings", "Run record"])
for given, short in (("web1.localdomain; IRC says irc.Web1.LAN", "web1"), ("SHATTER", "SHATTER"), ("printer, second floor", "printer"),
                     ("shop.example.com", "shop.example.com"), ("nas (Synology)", "nas"), ("tv - living room", "tv"), ("Living-Room-TV", "Living-Room-TV"),
                     ("a" * 40 + ".example.com", ""), ("mail01." + "long-part." * 5 + "example", "mail01"),
                     ("Smart television in the big living room", "Smart television in the big"), ("10.0.0.9", ""), ("", "")):
    check(f"a short name for a title: {given[:24]!r}", rr._short_name(rr.Device("10.0.0.9", name=given)), short)
check("10.0.0.1 is not 10.0.0.11", [k for k, v in page.items() if "Finding number 1" in v], ["Device 10.0.0.1"])
check("a finding on two devices is on both pages", [k for k, v in page.items() if "Finding number 2" in v], ["Device 10.0.0.11", "Device 10.0.0.12"])
check("one about no listed device is never dropped", [k for k, v in page.items() if "Finding number 3" in v or "Finding number 4" in v], ["Other findings"])
check("serious findings and no path: said", "did not work any out" in md)
check("the team document stops before the pages", ("Finding number 1" in team_report.findings_of(md), "host 11" in team_report.findings_of(md)), (True, False))
xml = docx._body(docx.parse_blocks(md))
check("the Word file starts each page on a new sheet, the first excepted", xml.count("<w:pageBreakBefore/>"), 5)
call(tools["record_attack_path"], title="t", hosts=["10.0.0.1"], plain_english="p", steps=[{"stage": "Impact", "action": "a"}, {"stage": "Impact", "action": "b"}])
check("one path: no number", "\n### In through FTP\n" in "\n".join(rr._paths([p := rr.AttackPath(title="In through FTP", plain="They walk in.", hosts=["10.0.0.1"], steps=[("Impact", "x")])])))
two = [p, rr.AttackPath(title="In through SSH", plain="They log in.", hosts=["10.0.0.11"], steps=[("Impact", "y")])]
several = "\n".join(rr._paths(two))
check("several paths: counted and numbered", ("> 2 separate paths, each on its own." in several, "### Attack path 1: In through FTP" in several, "### Attack path 2: In through SSH" in several), (True,) * 3)
dev = rr.Device("10.0.0.11")
check("...and a device's page uses the same number", "- **Attack path 2: In through SSH:** They log in." in rr._device_page(dev, [], [(t, q) for t, q in rr._numbered_paths(two) if q.touches(dev.address)]))
check("...and with one there is nothing left to ask", rr.missing_paths(), "")
fresh()
md = rr.compose(HEADER, "## Findings\n\nText only.", body=BODY, footer="x")
check("nothing recorded: the agent's words are the findings, under one heading", (md.count("## Findings"), "Text only." in md, "## Summary" in md), (1, True, False))
check("nothing at all: said plainly", "did not reach a summary" in rr.compose(HEADER, None, footer="x"))

print("audit run 4: the summary cannot leave its section, by any white space a reader knows")
import re  # noqa: E402
ODD = [chr(c) for c in (0x0b, 0x0c, 0x0d, 0x1c, 0x1f, 0x85, 0xa0, 0x1680, 0x2003, 0x2028, 0x202f, 0x3000, 0xfeff)]
fresh()
for i in (1, 2):
    rr.absorb_scan("nmap -sV 10.0.0.0/30", f"Nmap scan report for 10.0.0.{i}\nHost is up.\nPORT STATE SERVICE\n22/tcp open ssh\n")


def headings(text):
    return [(b.level, b.text) for b in docx.parse_blocks(text) if b.kind == "heading"]


plain = headings(rr.compose(HEADER, "All fine.", footer="x"))
bad = []
for w in ODD + [" ", "\t"]:
    for text in (f"#{w}Device 10.0.0.1", f"##{w}Run details\nx", f"```{w}\n#{w}Device 10.0.0.1", f"- a\n  {w}```\n# Device 10.0.0.1",
                 f"{w}```\n```\n# Device 10.0.0.1", f"| a |\n|---|\n| b |{w}```\n# Device 10.0.0.1"):
        got = headings(rr.compose(HEADER, text, footer="x"))
        if [h for h in got if h[0] < 3] != [h for h in plain if h[0] < 3]:
            bad.append((text, got))
check("no page or section is forged, whatever white space follows the #", bad, [])
fresh()
for w in ODD:
    got = [h for h in headings(rr.compose(HEADER, f"#{w}Run record\n\n```{w}x\n## Run details", footer="x")) if h[0] < 3]
    if got.count((1, "Run record")) != 1 or got.count((2, "Run details")) != 1:
        bad.append(w)
check("...also when the agent recorded nothing and its text is the findings", bad, [])

print("audit run 4: a table is at most 50 columns wide")
wide = "|" * 2000 + "\n|---|\n" + "|\n" * 2000
check("a header of 2,000 columns is ordinary text", (len(docx._body(docx.parse_blocks(wide))) < 200_000))
row = docx.parse_blocks("| a | b |\n|---|---|\n| 1 | 2 | 3, after a pipe |")
check("a row one cell longer than its header is shown whole", "3, after a pipe" in docx._body(row))
sev = "| Critical | High | Medium | Low | Info |\n|---|---|---|---|---|\n| 1 | 0 | 0 | 0 | 0 | extra |"
check("...also under the five severities (this once ended the Word file)", "extra" in docx._body(docx.parse_blocks(sev)))

print("audit run 4: one agent cannot touch another's hosts")
r = fresh()
import ipaddress  # noqa: E402
sub = {t.name: t for t in rr.make_record_tools(None, announce=lambda f, text: None, within=[ipaddress.ip_network("10.0.0.5/32")], by="sub-1")[:2]}
main_tools = {t.name: t for t in rr.make_record_tools(StateHolder())}
CRIT = dict(title="Open root shell", cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", confidence="confirmed", plain_english="p", technical="t", fix="f")
INFO = {**CRIT, "cvss_vector": "none"}
call(main_tools["record_finding"], affected=["10.0.0.6 port 1524/tcp"], **CRIT)
call(main_tools["record_finding"], affected=["10.0.0.5 port 1524/tcp"], **CRIT)
for where in ("10.0.0.6 port 1524/tcp", "10.0.0.6:1524", "10.0.0.0/24", "10.0.0.5 and 10.0.0.6", "[2001:db8::6]:22"):
    check(f"a finding on {where}: refused", call(sub["record_finding"], affected=[where], **INFO)[1])
check("...and the critical one stands", [f.severity for f in r.findings], ["critical", "critical"])
check("on its own host it cannot talk down what another agent recorded",
      (call(sub["record_finding"], affected=["10.0.0.5 port 1524/tcp"], **INFO)[1], r.findings[1].severity), (True, "critical"))
check("...but may record there", call(sub["record_finding"], affected=["10.0.0.5 port 21/tcp"], **{**CRIT, "title": "Old FTP"})[1], False)
check("its device notes: its own hosts only", [call(sub["record_device"], address=a, os="x")[1] for a in ("10.0.0.6", "srv1.example.com", "", "10.0.0.5")],
      [True, True, True, False])

print("audit run 4: a full table gives up unused addresses first, and says what is missing")
r = fresh()
for i in range(rr.MAX_DEVICES + 200):
    r.device(f"10.1.{i // 256}.{i % 256}").answered = False
said = rr.absorb_scan("nmap 10.9.9.9", "Nmap scan report for 10.9.9.9\nHost is up.\nPORT STATE SERVICE\n22/tcp open ssh\n")
check("a machine found after a sweep of unused addresses is listed", ("10.9.9.9" in r.devices, len(r.devices), len(r.left_out)), (True, 1024, 201))
check("...the agent is told", "201 are not in it" in said)
check("...and so is the reader", "at least 201 more addresses" in rr.compose(HEADER, "x", footer="x"))
r = fresh()
for i in range(rr.MAX_DEVICES + 1):
    if d := r.device(f"10.1.{i // 256}.{i % 256}"):
        d.answered = True
check("one answering machine too many is counted, an empty address is not", (r.device(""), len(r.left_out)), (None, 1))
with tempfile.TemporaryDirectory() as tmp:
    r.open(Path(tmp), resumed=False)
    again = rr.Records()
    again.open(Path(tmp), resumed=True)
    check("a resumed run still knows", again.left_out, r.left_out)

print("audit run 4: a machine full of fake services hides no other's")
r = fresh()
fake = "".join(f"{p}/tcp open ftp vsftpd 2.3.4\n" for p in range(2000, 2250))
scan = (f"Nmap scan report for 10.0.0.5\nHost is up.\nPORT STATE SERVICE VERSION\n{fake}\n"
        "Nmap scan report for 10.0.0.9\nHost is up.\nPORT STATE SERVICE VERSION\n21/tcp open ftp vsftpd 2.3.4\n")
said = rr.absorb_scan("nmap -sV 10.0.0.0/28", scan)
check("the next machine is named in the note", ("- 10.0.0.9 port 21/tcp" in said, "and 245 more" in said), (True, True))
check("...and in what is asked before it finishes", any(ln.startswith("- 10.0.0.9 ") for ln in rr.unanswered_trouble(most=15)))
check("...and on its page of the report", "no finding names.** A scan alone" in rr.compose(HEADER, "x", footer="x").split("# Device 10.0.0.9")[1])
r = fresh()
scan = "\n".join(f"Nmap scan report for 10.0.0.{i}\nHost is up.\nPORT STATE SERVICE VERSION\n21/tcp open ftp vsftpd 2.3.4\n" for i in range(1, 41))
first = rr.absorb_scan("nmap -sV 10.0.0.0/26", scan)
second = rr.absorb_scan("nmap -sV 10.0.0.0/26", scan)
named = set(re.findall(r"- (10\.0\.0\.\d+) port", first + second))
check("a cut list says so, and a later scan tells the rest: 40 of 40", ("and 10 more like these" in first, len(named)), (True, 40))

print("audit run 4: hundreds of long refused commands")
import time  # noqa: E402
import agent_runtime  # noqa: E402
t0 = time.monotonic()
for _ in range(1000):
    agent_runtime.shorten_urls("http://" * 1200)
check("1,000 of them render in under a second or two", time.monotonic() - t0 < 2)
q = "x" * 100
check("a long query is still cut, a short one kept", agent_runtime.shorten_urls(f"see https://a.example/p?{q} and http://b.example/?a=1#f"),
      "see https://a.example/p?…[100 characters of query left out] and http://b.example/?a=1#f")

print()
if FAILS:
    sys.exit(f"FAILED: {len(FAILS)}: " + "; ".join(FAILS))
print("all passed")

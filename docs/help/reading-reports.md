# Reading a report

Every run writes a report, however it ends. It opens with the result and keeps the
technical record for the end, so you can stop reading where you have what you need.
The page, the PDF and the Word file are the same report.

## What is in it

A report on several devices has a page for each, so the main report stays short:

| Page | What it tells you |
|---|---|
| **Main report** | How many problems of each severity, a few sentences in plain English and **What to fix first**. Then a list of the critical and high findings, the possible attack paths, and a table of every device. |
| **A page for each device** | Its address, name, operating system, what it seems to be for and which ports were checked. Then every weakness on it with the technical detail, the attack paths that go through it, and every open port. For a research run: a page for each website it read. |
| **Run record** | Who authorized the run, the model, every command it ran or was refused, the raw output files and the instructions it had. |

The list beside the report opens any page, with the devices that need attention first. The list and
the report each scroll on their own under the mouse; anywhere else, the whole page scrolls. On a phone
it is one button at the top. A row in the main report's tables opens that device too. The PDF and the
Word file have every page, each on a new sheet.

A report on a single device is one page with all of this, and its run record.

A run that recorded nothing shows the agent's own text under **Findings** instead.

## A finding

Each card answers the same questions: where it is, how sure the agent is, what it means **in
plain English**, the technical detail, the evidence, how to fix it, and its CVSS score.

**How sure** matters as much as the severity:

- **Confirmed:** the scan output shows it directly.
- **Likely:** the version or behaviour matches a known problem. The software may have been
  patched without its version changing, so check before you act.
- **Needs checking:** a sign of a problem, not proof.

**Used by attackers** appears when a finding's CVE is on the US agency CISA's list of holes known to
be exploited somewhere in the world. Fix those first. The list ships with Agenti, so nothing is
looked up online; the date shown is the list's own. A finding without this line isn't safe: it may
be newer than the list, or have no CVE.

## Severity and CVSS

CVSS is the common scale for how serious a weakness is, from 0 to 10:

| Severity | Score |
|---|---|
| **Critical** | 9.0 to 10 |
| **High** | 7.0 to 8.9 |
| **Medium** | 4.0 to 6.9 |
| **Low** | 0.1 to 3.9 |
| **Info** | 0: worth knowing, not a weakness |

The agent describes the weakness (can it be reached over the network, does it need a login, what
could be read or changed) and Agenti calculates the score from that, with CVSS 3.1. It is an
**estimate**: for a published problem with a CVE number, the official score is at
[nvd.nist.gov](https://nvd.nist.gov). It also doesn't know how important the device is to you.

## Possible attack paths

Each path has its own box, numbered when there are several; one path doesn't depend on another.
These are reasoning, not a test. The network enumeration agent never tries any of it: it looks,
and never exploits. Use them to see which single fix breaks the most paths. If a run found
something critical or high and the agent worked no path out, the report says so.

## Which ports were checked

**Ports checked** comes from the scans themselves, not from what the agent says. Normally that is
the common ports. To look at all 65,535, tick **Scan every port** on Launch (or add `--all-ports`
at a terminal). It takes longer, and finds services hiding in unusual places. If the run ends
before every host is done, the report names the ones left.

## A website's security checks

A research run also checks how well each website it reads protects its visitors. Agenti reads
this from what the site sends with every page, so it asks the site for nothing extra:

| Check | What it is about |
|---|---|
| **Certificate** | Whether browsers trust it, and how many days it has left. |
| **Encryption** | The TLS version used for the visit. |
| **Plain HTTP** | Whether an unencrypted visit is sent on to HTTPS. |
| **Always HTTPS (HSTS)** | Whether browsers remember to use HTTPS from the start. |
| **Script protection (CSP)** | Whether a script an attacker slips into a page would run. |
| **Framing (clickjacking)** | Whether another site can show this one inside its own page. |
| **File type guessing** | Whether a browser may run a file as something it isn't. |
| **Cookies** | Whether cookies have their protective settings. Their values are never kept. |
| **Software versions** | Whether the server announces version numbers. |

**Missing** is not the same as *broken into*: these are layers of protection, and a simple page
with no sign-in needs them less than a shop does. The checks show what one visitor is sent. They
don't see pages behind a sign-in, or whether the server would also accept an older TLS version.

## If something looks critical

The agent records it at once and keeps going, so the report has every critical problem and not
only the first. On the run's page each finding appears in its colour the moment it is recorded;
you don't have to wait for the report.

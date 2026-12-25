# The engagement

The engagement is your organization's one authorization record: the client, who authorized the
work, the dates, and the **scope** (networks and domains) agents may touch. Every network agent
works under it, and none starts without it. Admins edit it in **Settings → Engagement** (or
`sudo agenti engagement set --help`).

## The scope

![In scope: networks and domains, one per line](images/engagement-scope.webp)

Write **one entry per line**, never a range or a list: an address (`192.0.2.50`), a network (`192.0.2.0/24`) or a domain
(`example.com`), with a note after it if you like: `192.0.2.0/24 (office)`. An operator can narrow
it for a run, never widen it.

**Exceptions** below it is the **out of scope** list. It is enforced by the system: an excluded address
or domain can't be a target, a range that contains one is refused, and no command or page visit may
reach it.

## Machines that must not be touched

The scope is your decision, and agents take it at its word: an important server in scope is
assessed like any other machine, and so is a domain controller. **Put anything that must not be
touched out of scope.** Think of old printers, medical devices and industrial controllers: even an
ordinary scan can freeze some of those.

If a machine stops answering or starts failing during a run, the agent is told to leave it alone,
say so in the report and carry on with the others.

## Saving it

Press [Edit engagement](button:edit-engagement) in **Settings → Engagement**, make your changes and press **Save and close**. You confirm it's you
(password and 2FA code, or a passkey). It takes effect at once, approved by you: reports and the
history say who authorized which scope, and when.

If someone else changes it while your window is open, your save is refused, and you redo it on
the new version. **Caps, models and prices** (Operational policy) also apply at once.

## A second approver (optional)

For teams where one person should not authorize scope alone, turn on the
second-approver policy at the server:

```
sudo agenti admin set-policy engagement-second-approver on
```

It is off by default. Settings → Platform → Policies shows whether it is on.

With it on:

- **Saving submits a change.** The version in force stays in force; the change
  waits for a different admin. The engagement card gets an amber outline, and
  under **Edit engagement** you see *Engagement change submitted, pending
  approval of another admin*. Admins who can approve it also see a banner on
  their dashboard.
- **Until it is decided, a run must fit both versions.** Anything the change
  takes away (a removed host, an earlier end date, intrusive testing or payload
  capture switched off) applies at once, and stops runs it no longer covers.
  Anything it adds waits for approval.
- **Another admin decides.** In the window, **Current | Pending** switches
  between the version in force and the change; each changed field says what is
  in force now. **Approve change** puts it in force, approved by them;
  **Reject** discards it (with an optional reason for the history).
- **Its author can keep editing.** Saving again replaces the waiting change, or
  **Withdraw change** discards it. If someone else saves over it, they become its
  author, and the first author may then approve it.
- **Only one admin?** Nobody else could approve your change. The window says so
  and offers three ways out: add a second admin (Settings → Users), withdraw the
  change, or turn the policy off at the server and approve it yourself.

At the server: `sudo agenti engagement show` lists a waiting change with the
exact commands, `approve-pending`, `reject-pending` and `withdraw-pending`.
Approving at the server what someone else saved also names the version you
reviewed: `sudo agenti engagement approve --expect-digest <digest>`, with the
digest `show` prints. If the record changed in between, nothing is approved.

Dates are always written `YYYY-MM-DD`; any other spelling, such as a week date
(`2026-W01-1`), is refused.

This is a different control from **Approver can't start runs**
(`require-separate-approver`): that one stops whoever approved the engagement
from also starting a run against it. A run started under it is held to the
approval that was checked: if the engagement is approved again while it starts,
it stops and asks to be started again. You can use either, both or neither.

## Runs already going

A run keeps working as long as the engagement still covers it: a note fixed or a scope widened
doesn't disturb it. **A change that takes away its cover stops it straight away:** its target is no
longer in scope, the dates have ended, or intrusive testing was switched off for a run that needs
it. The same goes for narrowing one agent's own scope (Settings → Agents). It writes a partial
report, and the confirmation after saving names every run that was stopped and why.

After the engagement's last day a run refuses every further action, even if nobody changed
anything. A traffic capture stops at the end of that day.

## Domains, exclusions and the research agent

The research agent reads the target's own site, and it may also read other
public sites for background. It never reads anything that belongs to the
client as an "outside site":

- **Every domain of the engagement counts**, in scope or excluded, including
  one in a change still waiting for approval and one an admin narrowed out of
  this agent. Only the run's own target is read as the target.
- **Its networks count too.** If a site's name leads to an address in the
  engagement's networks, approved or excluded, the research agent doesn't connect to it.
  This applies whether the address is written out or reached by name.
- **Host names must be plain.** A web address written with look-alike
  characters (full-width letters, Unicode dots, invisible characters) is
  refused. An internationalised name works in its `xn--` form.
- **A new exclusion stops a research run** that would otherwise still read it:
  for example, a domain that wasn't in the engagement when the run started, or
  a newly excluded network. A run the new exclusion can't affect keeps going.

## Intrusive testing allowed (off by default)

**Settings → Engagement → Data handling → Intrusive testing allowed** lets
agents that can do more than look start:

- **the exploit agent** (a separate package). Every module it fires still
  waits for your approval, one at a time;
- **agents built in Settings → Agents with a program whose options aren't
  checked** (marked **Not recon-only**). Such a program may be given any
  option, for example nmap scripts that try logins. It runs in a sandbox with
  no access to Agenti's keys or files, on a private network of the run's own:
  a firewall on this machine lets through only traffic to the engagement's
  targets. See [Building agents](building-agents.md).

The agents Agenti ships, Network enumeration among them, never need it: they
only look. Switching it off stops the runs that need it at once; each writes
a partial report. From the terminal:
`sudo agenti engagement set --enable-capability exploit` (or
`--disable-capability exploit`).

## Payload capture off (the default)

With payload capture off, the Traffic monitor keeps what it saw, not what was
said: who talked to whom, names, services and alerts. Before anything reaches
the AI model or a report:

- the capture file itself is deleted, also when a run is stopped mid-capture;
- passwords, community strings and mail details from cleartext protocols (FTP,
  SMTP, SNMP...) are left out; the report says *that* a password crossed the
  network in clear, and where, never the password;
- web addresses keep the page and the names of their parameters, but not the
  values: `/reset/a1b2c3d4e5?token=...` is kept as `/reset/{redacted}?token=`.

Whatever the setting, the programs that read the captured traffic (tshark,
Suricata, Zeek) run in the same sandbox as file analysis: no network, no API
keys, no access to the run's folder beyond the capture itself. A booby-trapped
packet that crashes one of them gets nothing it could use. If the sandbox isn't
available on the machine, they don't run, and the report says so.

With payload capture **on**, the capture file is kept for you, with everything in it. The AI still
reads only the summary, never the packets.

## Redaction terms

List words that must never be kept or sent to the AI model, such as a
client's internal project name, a person or a host name: one per line, each at
least 3 characters. Every run replaces each term with `[redacted]` in
everything it stores or shows the model: its instructions, tool answers, saved scans, pages and
evidence, reports, the audit log, findings, team chat and your messages. One exception: the scope
itself is always shown to the model, or it could not know its target, also when a term is part of it.

A term matches:

- exactly as written, in any letter case (`Bluebird`, `BLUEBIRD`);
- URL-encoded, as it appears in web addresses (`Project%20Bluebird`,
  `Project+Bluebird`).

Nothing else is guessed. Other encodings (base64, HTML entities) and a term
split across two lines are **not** caught, so don't rely on redaction to hide
a secret: keep secrets out of scope instead. A change waiting for approval
counts at once: a run uses the terms of both versions. Adding a term stops the runs already going,
because they read the list when they started; start or resume them again. (A Claude run that is resumed
still has its old conversation, which may hold a word you added since: start a new one instead.) If the
list can't be read, a run doesn't start.

Some files are kept exactly as they are, because changing them would change
what they are: the files you attach to a run, a packet capture the Traffic
monitor keeps when the engagement allows payload capture, and the hash files
a cracking agent extracts (the user names inside a hash are part of it). The
text a run saves from them is redacted.

## How long run data is kept

**Keep run data for (days)** limits how long a run's working data (scans,
saved pages, evidence, files you attached, the model's conversation, what the exploit agent brought
back) stays on the machine:

- **1 to 30**: deleted after that many days. The platform keeps it 30 days at
  most whatever you set.
- **0**: kept the usual 30 days while the engagement runs, and deleted once
  its end date has passed.

Reports, the run history and each run's audit record are kept. A running run's
data is never deleted under it. A run keeps to the engagement it worked under: saving the next
client's engagement does not lengthen the last one's. `sudo agenti admin retention-sweep --dry-run` shows
which rule applies and what would go.

## Messages

| Message | What it means | What to do |
|---|---|---|
| "the engagement changed after you opened it" | Someone saved, approved or withdrew a change while your window was open. | Close the window, open it again and redo your change. |
| "another admin approves it" | The second-approver policy is on and you made this change. | Ask another admin, or withdraw it. |
| "…was made against an older version" | The version in force changed after this change was saved. | Save it again on top of the current version, or reject it. |
| "…does not start with an IP or CIDR" | An exclusion is free text. A run could not honor it. | Start it with the address, network or domain, then a note, e.g. `198.51.100.0/24 (payroll)`. |
| "…names more than one address" | Only the first address of a line counts, so `192.0.2.5 - 192.0.2.9` would leave out one machine, not five. | Give each address, network or domain its own line, and leave other addresses out of the note. |
| "is not approved as it stands" | An older record nobody approved. | Open the engagement and press **Save and close** (or, with the second approver on, another admin approves it). |
| "redaction terms must be at least 3 characters" | A term of one or two characters would black out most of what a run keeps. | Write the term out in full. |

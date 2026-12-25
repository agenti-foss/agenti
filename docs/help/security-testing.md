# How Agenti is security-tested

*For anyone deciding whether to trust Agenti, and for administrators.*

## The short version

- Before its first public release, every line of Agenti's code was reviewed by
  two full, structured security audits, then attacked on a freshly installed
  machine. Two more full audits covered everything added since.
- Problems are fixed **before** they are described here. The fourth audit's
  findings are fixed in **0.1.6**: if you run an earlier version, upgrade (below).
- No audit finds everything. Each one also checks the fixes of the one before.
- Found something yourself? See **Reporting a problem** below.

## What is checked

The audit follows Cloudflare's open-source security-audit method
(github.com/cloudflare/security-audit-skill), run in its most thorough mode.

1. **Map.** Every way information gets into Agenti (the web pages, the command
   line, the AI's tools, attached files, the network, the installer) and every
   boundary it must not cross is listed in a checklist. Every code file is on
   that checklist; nothing is skipped.
2. **Hunt.** Separate reviewers each take a few checklist items and try to break
   them, the way an attacker would: no account, an ordinary user, an admin, a
   local user on the machine, a hostile web page or scan result trying to trick
   the AI, a booby-trapped attached file.
3. **Prove it.** A problem only counts when it is shown with a small, safe test
   in a locked-down sandbox (no network, no real data, nothing installed).
4. **Try to disprove it.** A different reviewer, who did not find the problem,
   tries to knock it down. Only what survives is reported.
5. **Attack the real thing.** The installed package is then attacked on a
   disposable, freshly installed Kali machine, to settle anything the code
   alone could not answer.
6. **Fix, then check again.** Each fix gets a test so it cannot quietly come
   back, a live check on real hardware, and a second full audit afterwards.

## How problems are rated

| Rating | Meaning |
|---|---|
| Critical | Someone with no account can take over the machine or all of its data. |
| High | A safety control is fully defeated: for example, an agent reaching outside the approved scope, or one user reading another's runs. |
| Medium | A real control is weakened, with limited reach or unusual conditions. |
| Low | Minor exposure, or something that needs a lot of effort for little gain. |

"Needs checking" means the code suggests a problem but it depends on how the
machine is set up; it is settled on the test machine.

## What the fourth audit found (fixed in 0.1.6)

The fourth full audit (December 2026) covered all of Agenti again: everything added for 0.1.6
(helper agents, web search, agents with unlocked programs, OpenAI models, unlocking the vault in the
browser) and every fix of the audit before it. **Every finding below is fixed in 0.1.6, and 0.1.5 has most
of them: upgrade** (`sudo apt update && sudo apt upgrade`). Each fix has a test that keeps it fixed.
The tables sum them up.

| | Run 4 |
|---|---|
| High | 0 |
| Medium | 7 |
| Low | 73 |
| Minor observations | 6 |
| "Needs checking" leads, followed up and fixed | 6 |

Nothing was rated Critical or High. It also re-checked the third audit's 83 fixes: 51 held, and
**32 had left a gap**, which 0.1.6 closes. Those are part of the numbers above.

### Keeping agents inside their limits

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | In an agent with an unlocked program, the program ran outside its sandbox when the AI used its other name (`nxc` for netexec). | A program is judged by the file it really is, whatever it is called. |
| Medium | An exclusion typed as a range or a list was saved and approved, but only its first address was kept out. | A line that names more than one address is refused, with the reason; an old engagement that has one refuses to start runs. |
| Medium | A scanned machine could answer without end and fill the run's memory. | Output is limited while it is read, and the agent is told what was cut. |
| Low | Some checks of the enum agent went further than looking: a few nikto tests changed something or tried a command, an nmap script tried to read files, and an attack could be typed into a web address. | Those tests are off, and such addresses are refused. Checks that only read, to tell whether a known hole is there, stay. |
| Low | The research agent could open an excluded host by its address. | Exclusions count for names and addresses alike. |
| Low | Agents built before 0.1.5 kept raw network access; the private network of an agent with unlocked programs could lose its fence when the firewall was reloaded, or a moment before it was removed. | No run has raw network access any more; a reload leaves the network blocked until its fence is back, and the fence goes last. |
| Low | A run could pass its spending or step limit: after switching models, with helpers in the queue, or while waiting for an answer. | One set of limits counts for all of it. |
| Low | Blocking an option or a program, or switching intrusive testing off, missed some runs already going. | Those runs are stopped. |

### Keeping secrets out of runs and evidence

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | The Traffic monitor's evidence could hold mail (POP3) sign-ins, although recording contents was off. | Those fields are never written; a token that is a whole web address query is removed too. |
| Medium | If a hostile network packet took over Suricata, it could make the Traffic monitor copy private files into its evidence. | Its output is only ever read as plain files from its own folder. |
| Low | With recording of contents on, the AI could read raw packets, passwords included. | The AI never gets the packets, only the summary. The capture stays for you. |
| Low | Code taken over inside a Traffic monitor run could read sign-ins on the machine itself. | A small separate service records the packets, only for the approved networks. |
| Low | Your redaction terms were sent to the AI provider as part of the instructions, and a term added during a run was not used by it. | Terms stay on the machine, and a run that began without a new term is stopped. |

### Signing in and accounts

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | One-time set-up and reset links could still reach the log of a web proxy in front of Agenti. | The link's secret is sent in the body of the request, which is not logged. |
| Medium | The web server could make a set-up link for an operator account nobody had used yet, without a fresh sign-in. | Every set-up link needs a fresh sign-in by an admin. |
| Low | A sign-in under way while the password or two-factor changed still got in; a confirmation given before a reset could be used after it; a set-up link made with the setup code still worked after setup. | A change ends everything that began before it. |
| Low | Removing your only passkey could put the account back on its password alone; the "someone else must approve" rules no longer knew an admin who had been renamed. | The last one can't be removed where two-factor is required; a rename follows through everywhere. |

### The web server's limits

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | Root checked who was asking, but not whether that person may: a web server under an attacker's control could use an operator's session for things only an admin may do, or see other people's waiting approvals. | Root checks the person's role for every request itself. |
| Low | Starting a team put its instructions where other programs on the machine can read them. | They go to root through the private channel. |
| Low | Another account on the machine could take the web interface's port on IPv6, or use up the connections runs need to reach their model. | Agenti holds the port on both; only Agenti's own accounts can use that connection. |

### Records that can be trusted

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | Text from an AI model, a model server or someone without an account could still pose as Agenti's own words: a report page, an operator's message, a line in a log, colours in the terminal. | Such text is contained everywhere it is shown or logged. |
| Low | A stop at the wrong moment, a broken character or hundreds of refused commands could leave a run without a report; a scan cut off by the stop, or machines after the first 1,024, were missing from it. | A run always ends with a report, and the report says what was cut off or left out. |
| Low | A helper could overwrite findings about machines it was not given. | It can only write about its own. |
| Low | Removing an agent, a run or a team deleted its record of who did what. | The record is archived first. |
| Low | One team member under an attacker's control could freeze or end its teammates' runs, or hide the operator's messages from them. | Teammates' files are read with limits, and the operator's messages come from root only. |

### Data kept and deleted

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | "Delete the data after the engagement" left the conversation with the AI and the exploit agent's collected files; saving the next client's engagement cancelled the previous one's term; data of an agent you had uninstalled stayed for good. | All of it is deleted on time, each run by the terms it ran under. |
| Low | Work done while the vault was being turned on could be lost, and an interrupted "vault disable" could leave a readable copy. | Everything waits until the move is done, and Agenti says when a copy is left and how to remove it. |

### The advanced (paid) agents

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | The web page did not show every option of an action waiting for approval, and Metasploit could ignore an approved option and go on without it. | You see each option exactly, only that can run, and an option Metasploit does not take stops the action. |
| Low | A program taken over in the cracking sandbox could keep a run from ending. | The run no longer waits for it. |

### Installing, and our own checks

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | Package lists signed before 0.1.5 have no expiry date, so a new install could still be held on an old version. | The installer refuses a list older than 90 days. |
| Low | GitHub reported the sandbox tests as passed although it had skipped them. | They run there for real, and a skipped check counts as failed. |

### What stays as it is

- **The enum agent may read crackable password hashes** when a domain controller gives them out. It
  never cracks or uses them. Take `GetNPUsers.py` and `GetUserSPNs.py` off its programs if you do not want this.
- **While a run is going, other accounts on the machine can see its target networks**, because Linux
  shows a service's network limits to everyone. Its other settings and all its data stay private.

## What the third audit found (fixed in 0.1.5)

The third full audit (November and December 2026) covered all of Agenti as of
0.1.4: everything added since the first release (AI providers, the session
console, the engagement's second approver, API key encryption) and everything
reviewed before. It ended with test runs on a freshly installed machine,
including complete agent runs. **Every finding below was fixed in 0.1.5; 0.1.4
and earlier have them.** The fourth audit found that 32 of these 83 fixes left a
gap; 0.1.6 closes them (above).

| | Run 3 |
|---|---|
| High | 0 |
| Medium | 11 |
| Low | 58 |
| "Needs checking" leads, followed up and fixed | 14 |

Nothing was rated Critical or High: no one without an account could take over
the machine or its data, and no finding let an agent leave its approved scope.

### The web server's limits

The web server is treated as if an attacker already controls it, so the
command-line tool, running as root, re-checks everything it asks for.

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | The web server could make root write files outside an agent's own folder, by naming an agent or a message author that doesn't exist. | Every name is checked at every layer before it becomes part of a path. |
| Low | It could record whatever name it liked as the person behind some changes, clear an admin's narrowing of an agent's scope without a fresh sign-in, and reach a few sub-commands by moving options around. | Root takes who is asking from the sign-in service, never from the request; widening anything needs a fresh sign-in; options are judged the way the command line reads them. |
| Low | Engagement details and console messages were passed on root's command line, where other programs on the machine can read them. | Private text goes to root through a private channel. |
| Low ("needs checking") | A request could keep a root process running long after the web page gave up on it, for example while a slow self-hosted model server answered a byte at a time. | Every web request has a time limit on the root side too. |
| Low ("needs checking") | A huge request sent before signing in could use up the server's memory. | Oversized requests are refused before they are read, and the web server has a memory ceiling. |
| Low ("needs checking") | Another account on the machine could take the web interface's address on the IPv6 loopback, or its port while it was being moved, and collect sign-in cookies; a mistyped address setting left the interface down. | The interface holds both loopback addresses; letting its port go signs everyone out; addresses are checked before they are saved. |

### Signing in and accounts

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | After an admin reset someone's two-factor, anyone with only that person's password could enroll their own authenticator first and take the account. | A two-factor reset comes with a one-time set-up link, and only that link can enroll the new authenticator. |
| Medium | One-time sign-up and password-reset links were written in full to the web server's log. | Link tokens travel after `#`, which browsers never send to the server. |
| Low | An older set-up link stayed valid after a new one was issued; disabling an account or adding a passkey left existing sessions alive; demoting an admin took no fresh sign-in; renaming could carry over the old name's lockout state or leave its data behind, and a deleted name could be given out again with the old account's runs. | New links end old ones; disable, enable and every new factor end sessions; demoting needs a fresh sign-in; renames move everything or refuse; a deleted name is retired for good. |
| Low | The first-run setup code outlived the setup. | The code is used once, expires in 24 hours, and setup never reopens once an admin can sign in. |
| Low ("needs checking") | Another program on the same machine could receive the browser's sign-in cookie (browsers send it to every port of the same host). | Every request from a browser must also carry a value only the Agenti page knows; the cookie alone reads nothing. |

### Installing and updating

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | The install script checked the release key's fingerprint but then trusted every key in the downloaded file. | Only the release key itself is trusted. |
| Medium | The first-run setup code was printed into apt's log, which some other users can read. | The installer never prints it; `agenti setup-code` shows it to an admin. |
| Medium | A fresh install created the user database readable by everyone for a moment. | It is created private from the start. |
| Low | The signed package list had no expiry date, so whoever controls the download server could quietly keep machines on an old version. | The signed list now expires after 90 days and is renewed with each release (and in between). |

### Keeping secrets out of runs and evidence

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | The Traffic monitor's evidence could hold passwords sent in clear text on the network (for example FTP logins), which the AI model then read. | Evidence keeps only an allow-list of events and fields; passwords, tokens and keys in web addresses are removed. |
| Medium | A program in the file-analysis sandbox could read the AI provider keys. | Sandboxed programs start with an empty environment. |
| Low | Model text and notes reached the system log; a capture the engagement forbids could stay on disk after a stopped call; the engagement's "redact" and "keep data N days" terms were shown to the model but not enforced. | The log gets short fixed lines; the capture is always removed; redaction and retention are enforced by code (see Redaction terms in the engagement help). |
| Low ("needs checking") | Provider keys could end up in crash dumps; run data could reach unencrypted swap through the shared temporary folder. | Crash dumps are off for runs; each run's temporary files live in its own folder inside the data root. |

### Traffic to the AI model

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | Any account on the machine could stall the relay all runs use to reach the model; a self-hosted model address saved from the web worked for some runs without root allowing it; a self-hosted model's key could be sent to a different self-hosted server. | The relay limits connections; every run goes through it and its allow-list; a self-hosted key and its address must be set together. |
| Low ("needs checking") | A model name with two provider prefixes sent the task to the wrong provider before it was refused. | Such names are refused before anything is sent. |

### Keeping agents inside their limits

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | The enum agent's reviewed `nikto` scan uploaded a file and sent code-execution and default-password probes to the target: more than reconnaissance. | nikto runs only a fixed set of read-only checks, and every test that sends data is skipped. |
| Low | `dig` could ask an unchecked DNS server; a `netexec ssh` check ran commands on the target; a run's targets and owner were readable by every account on the machine; a run could spend almost twice its budget through follow-up questions, or keep a removed program; the research agent could read hosts the engagement excluded. | dig asks only its checked server; netexec ssh is removed; run settings are private to root; limits count for the whole run; admin changes reach live runs; the research agent refuses every engagement host and exclusion. |
| Low ("needs checking") | Recon runs had raw network privileges they didn't need (one could read other local traffic); a 32-bit program could open a packet socket. | Only the Traffic monitor kept raw network access (since 0.1.6 no run has it); runs may use native system calls only. |

### Records that can be trusted

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | Text written by the AI model or a scanned target could fake lines in a report ("Operator input", "Commands executed"), in team chat or in the console; a run could rewrite its own audit log; some refused actions and approvals were not logged, while junk sign-in attempts could fill the access log. | Model text is contained wherever it is shown; the audit log is append-only; every grant and refusal is logged; repeated junk attempts are counted in one line. |
| Medium | Downloading a hostile report as a Word file could freeze the whole web server. | The Word export reads reports in linear time and has a time limit. |
| Low | One malformed line or odd character written by a run could break its owner's dashboard, a teammate's run, or the run's own report; some patterns took very long on hostile text, in the server or in the browser. | Readers skip bad lines and odd characters; every pattern runs in linear time. |
| Low | An admin could start a run under an engagement version only they had approved, despite "require a separate approver"; an end date in an unusual format kept authorizing runs. | The approval binds the exact version; dates must be YYYY-MM-DD. |
| Low ("needs checking") | Invisible characters in a suggested memory note hid what the approve button would save. | They are refused. |

### Data kept and deleted

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | The 30-day clean-up's archive could miss very large or linked files before deleting the run, and kept the model conversation whole; turning the vault on while writes were going could lose them; cleanup could follow a link a run planted; removing an agent built in Settings could delete the runs of a paid agent that later took its name. | The archive is complete or the run is kept, and holds what the run's own records hold; vault moves hold every writer; cleanup never follows links; removal touches only what that agent owns. |

### The advanced (paid) agents

| Rating | What could happen | Fixed by |
|---|---|---|
| Low | An approved Metasploit option could carry extra console input (a trailing backslash) or be replaced by a local file's contents (`file:`); the connection check to the Metasploit service ran only once; session commands could reach the Agenti machine itself; a module that failed to load left its typed credentials set for later modules. | Option values are checked exactly; every connection is checked; session commands are a short read-only list; nothing is set unless the module loaded. |
| Low | A file left in the cracking sandbox could freeze the agent. | Only regular files are read. |

## What the first two audits found

Two full audit runs (October 2026), each followed by attacks on a freshly
installed machine. **Every finding below was fixed before the first release,
0.1.0.** No released version ever had them, so there is nothing for an
administrator to do. Each fix has a test that keeps it fixed.

| | Run 1 | Run 2 |
|---|---|---|
| High | 3 | 0 |
| Medium | 18 | 11 |
| Low | 18 | 23 |
| "Needs checking" leads, followed up and fixed | 14 | 9 |

Nothing was rated Critical: no one without an account could take over the
machine or its data in either run.

### Keeping agents inside the approved scope

The most serious findings (all three Highs) were here. Agenti checks every
command an agent wants to run, and the checker could be fooled.

| Rating | What could happen | Fixed by |
|---|---|---|
| High | A scan command could carry an out-of-scope target the checker did not recognize (a host name, a range, IPv6, a number written another way, a target hidden inside an option). | Every target must be a plain IP address or range, or a URL with one, and is checked against the scope. Anything the checker does not understand is refused. |
| High | The checker read the command as text, but the computer ran it split into words, so the two could disagree. | The command is split into words once, checked, and run exactly as checked. |
| High | Some programs' dangerous options (running modules, writing files) slipped past a text filter. | Each program has a reviewed list of allowed options. Anything not on it is refused by name. |
| Medium | Hosts marked "out of scope" inside an allowed range were not actually blocked. | Exclusions are cut out of the allowed scope everywhere: at launch, for every command, and in the kernel's network fence. |
| Medium | A run kept going after the engagement ended or its approval was withdrawn. | Root stops runs that are no longer covered, and every scan, capture and exploit step re-checks the dates and approval. |
| Medium | The research agent's check of a website's address could be dodged (DNS rebinding), and its "outside sites" tool could reach engagement hosts. | The connection goes to the exact address that was checked, and outside-site tools refuse every engagement host. |
| Medium | Repeating an option (nikto `-h`, a list inside a URL, sslscan's `--sni-name`) sent the scan somewhere other than the address that was checked. | Each option may appear once, every host value is checked, and URLs may hold only one host. |
| Medium | A netexec user-name or password value could name a file on the Agenti machine. | Credential values must be typed out literally, and scans run in an empty folder. |
| Low | `netexec --shares` (meant to be read-only) wrote a test file to the target's shares; other small gaps (IPv6 written without brackets, IPv4-mapped addresses, a capture length with no limit). | `--no-write-check` is always added; the other gaps are closed; a capture cannot outlast the engagement. |

### Signing in and accounts

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | An account with only a passkey could sign in with its password alone, skipping two-factor. | Two-factor is required for every password sign-in. |
| Medium | The 5-try lockout could be outrun with many guesses at once, or reset by typing the correct password. | Each attempt is counted before it is checked, and the count survives a correct password. |
| Medium | The web server could create or take over an admin account without anyone re-entering their password. | Creating accounts and giving or restoring authority always needs a fresh sign-in by an admin, every time. The 60-second "grace" window is gone. |
| Low | One-time links and codes could be used twice at the same moment; a password-reset link survived renaming the account; removing a passkey left its sessions open. | Every one-time item is spent exactly once; renames and credential changes end old links and sessions. |

### Keeping users and runs apart

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | A program on the machine could take over the web interface's port during a restart or after `gui stop`, and collect sign-in cookies. | systemd holds the ports from boot, and `gui stop` ends every session. |
| Medium | An agent could leave a booby-trapped link in its own folder that tricked an administrator's command into reading or deleting other files. | Root reads anything a run wrote through one link-safe reader. |
| Low | A live view kept streaming someone else's run after access was removed; a teammate's run could crash team chat or fake a "done" vote; a reused user name could see the old owner's logs. | Streams re-check access; team messages are validated; logs show only the current owner's runs. |

### The web tier's limits

The web server runs as its own low-privilege account and may only ask the
command-line tool to do things. Several findings let it ask for more than it
should.

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | The web server could approve engagement changes in an admin's name, mark them as typed at the console, or approve different content from what the admin reviewed. | Approvals are bound to the exact content reviewed, record who and how from the system rather than the request, and refuse abbreviated options. |
| Medium | It could reach console-only commands (vault, logs, export, set-key, creating folders) through option tricks. | Those commands refuse the web server outright. |

### The machine itself

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | Admin commands could load Python code from whatever folder they were run in. | Root-run code loads only from Agenti's own folder. |
| Medium | Installing or upgrading the package followed links planted in a service's folder. | The installer refuses links in every folder it changes. |
| Low | Other programs could read a run's instructions from the process list, squat the model-traffic relay's port, or see raw scan and session output in the system log. | Instructions go through a private file; systemd holds the relay's port; the log gets one short line per step. |
| Low | The file-analysis sandbox's network filter could be sidestepped, and two analysis programs had options that could run other programs. | The filter is fixed, and those options are removed. |
| Low | The release process would have signed any package file found in the build, not only its own. | Only the exact packages the build made, matched by checksum, are signed. |

### The advanced (paid) agents

The exploit and hash-cracking agents are sold separately, but were audited the
same way.

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | A line break inside an approved Metasploit option became extra commands nobody approved. | Option values may not contain line breaks or control characters. |
| Low | Approvals could be used by another operator, or fire after the engagement ended; a callback from outside the scope could be kept as a session; the Metasploit service could be impersonated. | Approvals are bound to the run and checked when they fire; a session is kept only if both the target and the connecting address are in scope; the service is checked before every connection. |
| Low | A compromised cracking program could reach files outside its sandbox through links. | Results are read through link-safe readers. |

### Found in review, fixed in 0.1.4

Found while reviewing the engagement and sign-up screens (November 2026), and
fixed in 0.1.4. Each fix has a test.

| Rating | What could happen | Fixed by |
|---|---|---|
| Medium | Unticking "allow the exploit agent" or "capture payload contents" in Settings → Engagement did not switch it off: the setting stayed on. | The page sends every setting on every save, so taking a permission away really removes it. |
| Low | Switching payload capture off did not stop a capture already running with it on; a run still starting could miss an engagement change. | Running captures that started with payloads are stopped at once, and runs still starting are checked too. |
| Low | A password the server refused (too short) still used up the sign-up or reset link. | The password is checked before the link is used. |
| Low | A refused field (for example a password starting with "-") was repeated back in the error message. | Error messages name the field, never its value. |
| Low | A free-text exclusion was accepted, then refused every run of its kind. | Exclusions are checked when the engagement is saved. |
| Medium | With the vault off, the AI provider keys were plain files: anyone with a copy of the disk could read them. | Keys are always encrypted, sealed by the machine's TPM, the vault or a key passphrase; unlocked, they live only in memory (see API key encryption). |

## Reporting a problem

Please do not open a public issue for a security problem. Report it privately
through GitHub's security advisories for the project, with the version, steps
to reproduce and the impact. Remove any real client data or credentials first.

# Building your own agent

*For global admins (Settings → Agents).*

## The short version

- **Settings → Agents → Build an agent** creates a new agent in four
  steps: basics, programs, instructions, review. No code is involved.
- **It's ready straight away.** Operators see it on their
  Launch page.
- **You choose a kind** on the first step:
  - **Network recon** does what Network enumeration does: it runs
    command-line programs against a target, checked on every command against
    the engagement's scope. It can only run the programs you tick. While every
    program keeps its option checks (the default), it can't exploit anything:
    the option rules, denied patterns and scope check are fixed. If you switch
    a program's option checks off, the agent is **not recon-only** (see
    **Programs whose options aren't checked**).
  - **File analysis** analyzes files an operator attaches, such as a packet
    capture, with `tshark`, `capinfos` and `suricata` in a sandbox. It has no target, no
    network and needs no engagement. See **Analyzing a file**.
  The kind is fixed once the agent is built.
- **Only global admins** can build or remove agents. Both actions ask for your
  password and a fresh 2FA code (or a passkey).

## The four steps

1. **Basics.**
   - **Kind:** Network recon or File analysis.
   - **Name:** what people see, e.g. *Web server check*.
   - **Short name:** filled in from the name as you type, e.g.
     `web-server-check`. It's used in commands and links and can't be changed
     later.
   - **What it does:** one sentence.
2. **Programs.** Tick the programs it may run. Start typing to search, as in
   the Kali menu: `nma` finds `nmap`, best matches first, and **Enter** ticks
   the top one. A program that belongs to the other kind of agent (`nmap` while
   building a file-analysis agent) is shown with a **Switch to …** button. A
   program that isn't installed on the server is grayed out and shows the
   `sudo apt install …` command. For network recon the list is the baseline
   recon set and the program catalog (see below); searching also finds **any
   other program installed on the server**, except shells, interpreters,
   system tools and the programs kept for the exploit and cracker agents. Such
   a program has no reviewed option rules, so it is marked **Options not
   checked**; the (i) beside the mark says what that means. A reviewed
   program you tick shows a **Check options** switch, on by default. For file analysis the list is the short one a developer has
   written option rules for (`tshark`, `capinfos`, `suricata`); the catalog
   and installed programs don't apply to it.
3. **Instructions.** This is the agent's *system prompt*: what it's for, the
   steps, what to produce, and what it must not do. A template is filled in
   from your earlier answers. Replace the line `<describe the job, step by
   step>` with the real steps.
4. **Review.** Check the summary, then press **Build agent** and confirm with
   your password and 2FA code.

## What a built agent can and can't do

| It can | It can't |
|---|---|
| Run the programs you ticked, one command at a time, against a target inside the scope | Run any other program, a shell, or an interpreter |
| Use any option of a program whose option checks you switched off | Use an option outside a reviewed program's list while its checks are on |
| Save raw output and read it back | Chain commands, redirect output or substitute commands (always refused) |
| Ask the operator a question, message a team | Widen its own scope, programs or limits |

Scope, approval and the model/caps limits come from the organization's
engagement and policy, exactly as for Network enumeration. Nothing typed into
the builder can change them.

An admin can also narrow an agent's own scope (Settings → Agents → Controls).
Narrowing saves at once. A change that widens it (an added entry, a removed
exclusion, or clearing the narrowing) asks for your password and a fresh 2FA
code, or a passkey, first.

## Changing a built agent

- **Name, description, programs:** press **Edit** on its card. The wizard opens
  filled in; the short name is fixed. It skips the instructions step. A run
  already going keeps what it started with; the next run uses the changes.
- **Instructions:** edit them in the **Agent control center** further down the
  same page. Every edit is kept and can be reverted.

## Removing a built agent

Press **Remove** on its card. You'll be shown what will be deleted, then asked
to type `DELETE` and confirm with your password and 2FA code.

- Removal is **permanent**. It deletes the agent's runs, reports and history in
  everywhere.
- **Kept files (Outputs) are not touched.**
- You can't remove an agent while it is running anywhere, or while a team still
  lists it as a member. The message tells you which runs or teams.
- Hand-built agents (OSINT research, Traffic monitor) have no Remove button.
  They're retired from a terminal.

## The program catalog

The list of programs comes from the **program catalog**, which an admin keeps
in **Controls → Edit this agent's tool allow-list** (the same catalog serves
every agent).

**Runs already going.** Switching a program off for an agent, or adding a
blocked-argument pattern to a program, stops that agent's runs that started
with the old rules. Each writes a partial report, and the confirmation names
them. Switching a program on doesn't stop anything; the next run gets it.

- **Add a program:** press **Add a program**. The server checks, as you type,
  that it is installed and allowed. Shells, interpreters, privilege and system
  tools (bash, python, sudo, find, rm, ssh, sqlite3, git …) can **never** be added,
  under any name: a version or variant of one (python3.14, vim.basic, nc.openbsd)
  is refused too, and so is a name that is really a link to one. A program
  can only be added if Agenti has **reviewed rules** for it: a list of the
  options it may be given (see below). You can also add blocked-argument
  patterns (regular expressions) as an extra net.

### Programs whose options aren't checked

Option checks are what keep a recon agent to looking. Without them a program
can do whatever its options allow: nmap can run any of its scripts, including
ones that try passwords or exploits, and write files it then reads back. So an
agent with even one such program:

- **is not recon-only.** Launch shows it with a **Not recon-only** label, the
  builder's review step says so, and its report lists every command that ran
  without option checks.
- **starts only while the engagement allows intrusive testing** (Settings →
  Engagement → Data handling → **Intrusive testing allowed**, the same switch
  the exploit agent needs). Switch it off and runs of such agents stop.
- **runs those programs in a sandbox, on a private network:** each command
  gets an empty file system with the system's programs read-only, a fresh
  working folder, no access to Agenti's settings or keys and its own process
  space. Its network is the run's own: one virtual cable to this machine,
  where a firewall only root controls lets through traffic to the
  engagement's addresses and nothing else. Inside it a program may build its
  own packets, so masscan and nmap's SYN scans and OS detection work. However a
  packet is made, it still has to pass that firewall, and every address a
  command names is still checked against the scope. Two limits: there is no
  name lookup on the private network (give addresses, not host names), and no
  IPv6. The network is made when the run starts and removed when it ends;
  `sudo agenti verify` checks that this machine can make one.
- **still can't run a shell or an interpreter**, chain commands or redirect
  output, and programs kept for the exploit and cracker agents (`msfconsole`,
  `hydra`, `sqlmap`, `john`, `hashcat` and the like) can't be added at all.

The agents Agenti ships, Network enumeration among them, always keep their
option checks: they can never be switched off for them.

### Every command is checked option by option

A recon agent can't hand a program just anything. For each program Agenti keeps
a reviewed list of the options it may use; any other option is refused by name,
and the refusal lists what is allowed. Every address a command names must be a
plain IP address or range (`192.0.2.5`, `192.0.2.0/24`) or a web address whose
host is one (`http://192.0.2.5:8080/`), inside the engagement's scope and not on
its **out of scope** list. Host names, ranges like `192.0.2.1-20`, proxies,
target-list files and anything that follows redirects are refused, because they
could reach a machine the scope check never saw. The command that was checked
is exactly the command that runs.

Some programs do more than look unless told otherwise, so Agenti always adds
the switches that keep them to reconnaissance. The agent can't remove them:

- **netexec `--shares`** always gets `--no-write-check`, so it never writes a
  test file to a share.
- **nikto** runs only a reviewed set of its checks: known files,
  misconfigurations, headers, server versions and SSL. It never uploads a test
  file, sends Shellshock or command-injection probes, tries default passwords,
  reads files outside the web root, or asks the target to fetch another
  address. Its test classes are fixed, and the agent can't set `-Tuning`,
  `-Plugins` or `-config`. Before every scan Agenti reads nikto's installed
  test list and skips every test that would send data or a payload, so a nikto
  update is filtered the same way. If that list can't be read, nikto doesn't
  run. It also never contacts its update server.

Underneath that, Linux itself fences every run of an IP-scoped agent (enum,
exploit, trafficmon): the run can only exchange traffic with its approved
addresses and this machine, whatever any program in it does. Recon runs also
have no raw network access: programs use ordinary connections (nmap runs
connect scans; `ping` and `traceroute` use the unprivileged ICMP sockets Linux
offers every user). Only trafficmon's capture keeps raw access. Other people
on the machine can't read a run's settings files, but `systemctl show` on a
running run still lists the addresses it may reach. The agent reaches
Anthropic through a small local relay, **agenti-relay**, that forwards to the
Anthropic API and nowhere else. It starts with the first such run.
- **Edit or remove:** only programs an admin added. A removal is refused while
  an agent still has the program switched on. Every change is kept in history.
- **Not installed?** An admin installs the program on the server (for example
  `sudo apt install whois`), then adds it here. The website never installs
  software.

## From a terminal

```
sudo agenti admin agent-build tools               # the programs on offer
sudo agenti admin agent-build check  < spec.json  # validate without building
sudo agenti admin agent-build create < spec.json  # build it
sudo agenti admin agent-build preview <name>      # what removing would delete
sudo agenti admin agent-build remove  <name>      # asks you to type the name
```

`spec.json` looks like:

```json
{"kind": "recon", "name": "web-server-check", "title": "Web server check",
 "description": "Looks at a web server's headers and open ports.",
 "programs": ["nmap", "curl", "whatweb"],
 "system_prompt": "You are Web server check. ..."}
```

Add `"unchecked": ["nmap"]` to switch a recon program's option checks off (a
program with no reviewed rules is unchecked whatever you send). `check` prints
the spec as it will be built, with every unchecked program listed.

For a file-analysis agent use `"kind": "analysis"` and `"programs": ["tshark",
"capinfos", "suricata"]`; leave `"kind"` out and it is a recon agent.

## Messages you may see

| Message | What it means |
|---|---|
| *An agent called "x" already exists* | Pick another short name. |
| *'x' is reserved* | The CLI or web address already uses that word. Pick another. |
| *'x' is not a program a built agent may run* | It isn't installed, or it is a shell, interpreter or system tool, or it is kept for the exploit or cracker agent. The message says which. |
| *the engagement does not allow intrusive testing* (a run refuses to start or stops) | The agent has programs whose options aren't checked. An admin switches on **Settings → Engagement → Intrusive testing allowed**, or edits the agent to switch the checks back on. |
| *Agenti has no reviewed argument rules for 'x'* (adding to the catalog) | The catalog only holds programs whose options have been reviewed. Build an agent and search for the program instead: it runs without option checks (see above). To ask for reviewed rules, open an issue; a developer adds them in `shared/recon_programs.py`. |
| *option '-x' is not allowed for <program>* | The agent tried an option outside that program's reviewed list. The message lists the allowed ones; the agent usually corrects itself. |
| *target 'name' is not a literal IP or CIDR* | Commands must name addresses, not host names or ranges, so the scope check sees exactly what the program will contact. |
| *'x' is not a program a file-analysis agent may run* | File analysis only offers programs with reviewed option rules. A developer adds one in `shared/analysis_programs.py`. |
| *its kind cannot be changed* | A recon agent can't become a file-analysis agent or the reverse. Build a new one. |
| *'x' is not installed on this server* | Run the `sudo apt install x` command shown, or leave it out. |
| *Can't remove it yet: it is running in …* | Stop those runs first. |
| *…these teams list it as a member* | Remove it from those teams first. |
| *'enum' was not built in Settings → Agents* | Hand-built agents can't be removed here. |
| *…'s program settings cannot be applied* (a run refuses to start) | The agent's tool allow-list or the program catalog could not be read, so the run stops rather than ignore an admin's changes. An admin opens **Controls → Edit this agent's tool allow-list** and saves it again. If it says the catalog is missing, reinstall: `sudo apt install --reinstall agenti`. |

## Writing an agent in code

If you need something a program list can't express (a different scope kind, a
custom tool, a protocol client), write a hand-built agent. `agenti new <name>`
scaffolds one; see `docs/contributing-agents.md`.

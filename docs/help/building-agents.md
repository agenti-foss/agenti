# Building your own agent

*For admins (Settings → Agents).*

## The short version

- [Build an agent](button:build-agent) in **Settings → Agents** makes a new agent in four steps. No code is involved.
- Operators see it on Launch straight away.
- It can run only the programs you tick, and every command is checked against the scope.
- Building, editing and removing one asks for your password and a 2FA code (or a passkey).

## The two kinds

![Choose the kind of agent](images/builder-kind.webp)

- **Network recon** works like Network enumeration: programs against a target inside the scope.
- **File analysis** reads files an operator attaches, offline, in a sandbox
  ([Analyzing a file](analysing-files.md)).

The kind can't be changed later.

## The four steps

1. **Basics.** The kind, a name people see, a short name used in commands (it can't be changed later),
   and one sentence on what it does.
2. **Programs.** Tick what it may run. Type to search; **Enter** ticks the top result. A grayed-out
   program isn't installed, and shows the command that installs it.
3. **Instructions.** What the agent is for, the steps to follow, and what it must not do. Replace the
   line `<describe the job, step by step>` in the template with the real steps.
4. **Review.** Check the summary and press **Build agent**.

## What a built agent can and can't do

| It can | It can't |
|---|---|
| Run the programs you ticked, one command at a time, inside the scope | Run any other program, a shell or an interpreter |
| Use the reviewed options of each program | Use any other option, unless you switched that program's checks off |
| Save raw output and read it back | Chain commands or redirect output |
| Ask the operator a question, message a team | Widen its own scope, programs or limits |

Scope, approval, models and limits come from the engagement, as for every agent. You can narrow
one agent's scope in **Controls** on its card. Widening it again asks you to confirm it's you.

## Changing or removing one

- **Edit** on its card changes the name, description and programs. **Instructions** are edited in the
  **Agent control center** further down the page; every edit is kept and can be reverted. A run
  already going keeps what it started with.
- **Remove** deletes the agent with its runs and their data, for good. Each run's audit record and reports are
  archived first, where only an administrator on the server can read them (`org/archive/<agent>/`). Files kept in Outputs
  stay. It is refused while the agent is running, or while a team lists it.
- The agents that came with Agenti have no Remove button.

## Programs whose options aren't checked

For most programs Agenti has a **reviewed list** of safe options. You can also pick any other
program installed on the server, or switch a reviewed program's checks off. It is then marked
**Options not checked**, because it may do whatever its options allow: nmap, for example, has
scripts that guess passwords. An agent with even one such program:

- **is not recon-only,** and is labelled so on Launch and in its reports;
- **has no list of forbidden options** you can rely on: Agenti still refuses a few well-known
  dangerous ones, but can't know every way to write them;
- **starts only while the engagement allows it:** Settings → Engagement → **Intrusive testing
  allowed**. Switch that off, and its runs stop;
- **runs those programs in a sandbox on a private network** that reaches the engagement's
  addresses and nothing else. masscan and nmap's fast scans work there. There is no name lookup
  and no IPv6: give addresses, not host names.

Shells, interpreters, system tools and the programs of the exploit and cracker agents can't be picked
at all. The agents that came with Agenti always keep their option checks.

## How commands are checked

- **Option by option.** An option that isn't on the program's list is refused by name, and the agent
  is told which ones are allowed.
- **Address by address.** A command must name plain addresses (`192.0.2.5`, `192.0.2.0/24`) or a web
  address with one (`http://192.0.2.5:8080/`), inside the scope and not on the **out of scope** list.
  Host names, ranges like `192.0.2.1-20`, proxies and target lists are refused.
- **What was checked is what runs.** There is no shell in between.
- **Safer switches are added.** `netexec --shares` never writes a test file, and `nikto` leaves
  out its tests that would change or run something.
- **What other accounts on the machine can see.** A run's settings files are private to root, but `systemctl
  show` tells any local account which networks a running run may reach.
- **Linux fences the run too.** Whatever a program does, it can reach only the approved addresses
  and this machine. It reaches its AI model through Agenti's own relay, which goes to AI providers only.

## The program catalog

**Controls → Edit this agent's tool allow-list** switches reviewed programs on or off for one agent.
The list of programs is shared by every agent.

- **Add a program** works for installed programs Agenti has reviewed options for. You can add
  patterns that are always refused, as an extra net.
- **Switching a program off** stops the runs that started with it; each writes a partial report.
  Switching one on applies from the next run.
- Only programs an admin added can be edited or removed. Every change is kept in a history.
- The website never installs software. Install a program on the server first, for example
  `sudo apt install whois`.

## From a terminal

```
sudo agenti admin agent-build tools               # the programs on offer
sudo agenti admin agent-build check  < spec.json  # validate without building
sudo agenti admin agent-build create < spec.json  # build it
sudo agenti admin agent-build preview <name>      # what removing would delete
sudo agenti admin agent-build remove  <name>      # asks you to type the name
```

```json
{"kind": "recon", "name": "web-server-check", "title": "Web server check",
 "description": "Looks at a web server's headers and open ports.",
 "programs": ["nmap", "curl", "whatweb"],
 "system_prompt": "You are Web server check. ..."}
```

`"unchecked": ["nmap"]` switches a program's option checks off. For file analysis, use `"kind":
"analysis"` and programs from `tshark`, `capinfos` and `suricata`.

## Messages you may see

| Message | What it means |
|---|---|
| *An agent called "x" already exists* / *'x' is reserved* | Pick another short name. |
| *'x' is not a program a built agent may run* | It isn't installed, is a shell or system tool, or is kept for the exploit or cracker agent. The message says which. |
| *the engagement does not allow intrusive testing* | The agent has programs whose options aren't checked. An admin allows it in **Settings → Engagement**, or switches the checks back on. |
| *Agenti has no reviewed argument rules for 'x'* | The catalog holds only reviewed programs. Pick it in the builder instead: it then runs without option checks. |
| *option '-x' is not allowed for <program>* | The agent usually corrects itself. |
| *target 'name' is not a literal IP or CIDR* | Commands must name addresses, not host names or ranges. |
| *'x' is not a program a file-analysis agent may run* | File analysis offers only `tshark`, `capinfos` and `suricata`. |
| *'x' is not installed on this server* | Run the `sudo apt install x` command shown, or leave it out. |
| *Can't remove it yet: it is running in …* / *…these teams list it as a member* | Stop those runs, or remove it from those teams, first. |
| *…'s program settings cannot be applied* | The agent's allow-list or the catalog could not be read, so the run stops. Open **Controls → Edit this agent's tool allow-list** and save it again, or reinstall: `sudo apt install --reinstall agenti`. |

## Writing an agent in code

For something a program list can't express, such as another kind of target or a custom tool,
developers can write one: see `docs/contributing-agents.md` in the source code.

# Launching a run

*For everyone who runs agents.*

## The short version

Press [Launch agent](button:launch) on your dashboard, pick an agent, give it a
target, pick a model, and press [Run](button:run). Everything else is optional.

## 1. Pick an agent

![The agents that come with Agenti](images/launch-agents.webp)

| Agent | You give it | What it does |
|---|---|---|
| **Network enumeration** | Addresses | Finds devices, open ports and weaknesses. Never changes anything. |
| **OSINT research** | A domain | Reads the public website and searches the web. |
| **Traffic monitor** | Addresses | Listens to network traffic and sends nothing. |
| **Pcap analyzer** | A packet capture | Reads the file offline, in a sandbox. |

[What each agent does](launching-a-run.md#what-each-agent-does), in more detail, is below. To start several that
work together, choose **Team of agents** at the top ([Teams](teams.md)):

[Single agent / Team of agents](button:team-switch)

## 2. Give it a target

![Click an address from the approved scope, or type a smaller part of it](images/launch-target.webp)

Click one to use all of it, or type a part of it, such as `192.0.2.50`. Anything outside the
approved scope is refused. The Pcap analyzer takes a file instead.

## 3. Pick the AI

![The provider and the model](images/launch-model.webp)

Open the model box to choose another model, or how hard it thinks (**Effort**):

![The model menu](images/model-menu.webp)

A stronger model or more effort finds more, takes longer and costs more. **Auto** is fine to start with.
[More about models and cost](choosing-a-model.md).

## 4. Options, if you need them

![Two options for network enumeration](images/launch-options.webp)

- **Scan every port** checks all 65,535 ports of each device, not only the common ones. Slower,
  and finds services in unusual places.
- **Launch subagents if necessary** lets the agent give devices to helpers when there are several.
  Shown when the target covers more than one address.

![Files, and your own instructions](images/launch-extras.webp)

- **Files** give the agent something to work with, such as a list of devices.
- **Anything specific you want?** is part of its first instructions: *"start with the web
  servers"*, *"go easy on the printers"*. It steers the work and never widens the scope.

![Advanced: lower limits for this run](images/launch-advanced.webp)

- **Max turns** is the number of steps, **Max budget** the money, **Timeout** the working time.
  Left empty, your organization's own limits apply. You can only go lower.

## 5. Press Run

You land on the run's page, where you can watch it work ([The agent page](agent-page.md)). The run also
gets a card on your dashboard:

![A running agent's card](images/card-running.webp)

## What each agent does

### Network enumeration

It finds the devices, their open ports and what runs on them. Then it uses a program made for each
service: shared folders, websites, name servers, Windows domains, encryption, printers.

- **It looks and tests, it never changes anything.** It may test whether a known hole is there,
  and that can make a target show something it shouldn't: a file, a bit of its memory, or a
  scrambled password (hash) from a Windows domain controller. It is built never to change, delete
  or run anything on a target, and it never guesses passwords. What a test turned up is kept in
  the run's scan files, so treat those as confidential.
- **Known holes** that attackers already use are marked, from a list shipped with Agenti.
- **Important machines are assessed like any other.** Put anything that must not be touched on
  the **out of scope** list ([how](engagement.md#machines-that-must-not-be-touched)).
- **It is held to the whole job.** Before it may finish, Agenti asks about devices it only saw
  in passing, ports it skipped and known holes it didn't mention.
- **It works without a login,** so problems that only show once you are signed in are not covered.

### OSINT research

It reads the target's public pages, searches the web, and checks how well the site protects
its visitors. It never signs in or sends a form. A run reads at most 40 pages of the target and
30 elsewhere, and makes at most 20 searches.

### Traffic monitor

It records for five minutes (`--window` at a terminal changes that). The AI then reads a summary
of the traffic, never the raw packets. A computer normally sees only its own traffic: to watch other
devices, connect Agenti to a **mirror port** (SPAN) on your switch.

### Pcap analyzer

See [Analyzing a file](analysing-files.md).

### More agents

Admins can [build their own](building-agents.md). The **Hash cracker** and the **exploit agent** are
separate packages, sold separately.

## From a terminal

```
sudo agenti enum start -t 192.0.2.0/24 --model sonnet
sudo agenti enum start -t 192.0.2.50 --model openai:gpt-6.2-sol --all-ports --budget 2 --follow
sudo agenti research start -t example.com --model sonnet --say "Start with the login page"
```

`--dry-run` checks everything and starts nothing. `sudo agenti --help` lists every option.

## If it won't start

| What's wrong | What to do |
|---|---|
| The target is outside the engagement | Pick one inside it, or ask an admin to add it. |
| No model provider is configured | An admin adds a key in **Settings → AI providers**. |
| The vault or the API keys are locked | An admin unlocks them ([The vault](the-vault.md), [API keys](api-keys.md)). |
| The provider refused the run | See [When the provider refuses a run](choosing-a-model.md#when-the-provider-refuses-a-run). |

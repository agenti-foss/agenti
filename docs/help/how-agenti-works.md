# How Agenti works

*Start here.*

## The short version

Agenti runs AI agents that do security work for your team. **You** decide what may be touched,
the **agent** does the work with real security programs, and **Agenti** checks every command
before it runs. Every run ends with a report.

| Step | Who | What happens |
|---|---|---|
| 1 | An admin | Writes down what may be tested: the **engagement** |
| 2 | An operator | Picks an agent and a target, and launches a **run** |
| 3 | The agent | Works on its own, step by step |
| 4 | You | Watch, steer or stop it at any time |
| 5 | Agenti | Writes the **report** |

## 1. The engagement says what may be touched

![The scope: the networks and domains agents may work on](images/engagement-scope.webp)

It holds the client, who authorized the work, the dates and the scope. No network agent starts
without it. [More about the engagement](engagement.md).

## 2. You launch a run

![Pick an agent, then give it a target](images/launch-agents.webp)

Each launch is its own **run**, kept apart from every other. You can have several going at
once. [How to launch one](launching-a-run.md).

## 3. The agent works on its own

![The console shows every step as it happens](images/run-console.webp)

The AI decides what to do next, and asks Agenti to run a program such as `nmap`. Agenti checks
the command, runs it and gives back the result. This repeats until the work is done or a limit is
reached.

## 4. You stay in control

![Send a message, add a note, attach a file, pause, interrupt or stop](images/run-message.webp)

A message changes what the agent works on, never what it may touch.
[What each button does](agent-page.md).

## 5. You get a report

![The number of problems of each severity, at the top of every report](images/report-counts.webp)

It says what to fix first in plain words, with the technical detail behind it.
[How to read one](reading-reports.md).

## What keeps a run within bounds

- **The scope is enforced by the system, not by the AI.** A command for an address outside it is
  refused before it runs. For agents that work on addresses, Linux itself blocks the traffic as
  well; the research agent, which works on websites, has only the first check.
- **Agents have no command line.** They can only ask for programs on a reviewed list.
- **Limits end a run:** steps, money and time.
- **Everything is recorded:** every command, refusal, message and file.

An AI can still be wrong, and even an ordinary scan can disturb a fragile device. Agenti is
**auditable and bounded**, not "safe".

## Words you will see

| Word | Meaning |
|---|---|
| **Engagement** | The record of what your organization may test, and until when |
| **Scope** | The addresses and domains in it |
| **Operator** | Someone who launches runs |
| **Admin** | Someone who also manages the engagement, users, keys and agents |
| **Run** | One launch of one agent, from start to report |
| **Turn** | One step of the agent |
| **Finding** | One weakness or observation in a report |
| **Subagent** | A helper the agent starts for part of the work |

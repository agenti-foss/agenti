# The agent page

The page you see when you open one of your runs. Its title is the run's name,
with the kind of agent under it in italics; the pencil beside it renames the
run (display only). Its parts, from top to bottom:

## Console

It reads like a Claude Code session: everything the run did, in order.

- What the agent says appears as text beside a gray dot. A long message is folded
  with **Show more**; the closing message of a finished run is its **Summary**, with
  a link to the full report.
- Every step it takes has its own line: what it ran (for example
  `Run scan nmap -sT --top-ports 10 192.0.2.50`) and, beneath it, the first line of
  what came back. A green dot means it ran, a red one that it failed, and an amber
  one that the allow-list or the scope refused it. Click a step to see its whole
  recorded result. The full output of a scan is in the run's outputs and report.
- While the run is working, the last line says **Working…** and how long since its
  last step.
- What you or a teammate said to the agent appears as a highlighted prompt.
- The chip at the top right names the run's model, for example **Claude · haiku**.
  On a run you can steer, tapping it opens a list of the models you may switch to.
- The live feed keeps checking that you may still see it: if you sign out, your
  session ends, or an admin's access to someone else's run is removed, it stops
  within half a minute and says why. You can have up to six live feeds open at
  once (one per tab); a seventh tab says so instead of opening.
- A tab you are not looking at pauses its live feed, and picks up where the
  run is when you come back. A paused feed does not count toward the six.
- The page follows the run without reloading: when you pause, resume or stop
  it, or it ends on its own, the buttons, the message box and the report
  section change in place. Once the run has finished writing its report, the
  report and **Mark complete** appear.

- **Send** puts your message in the agent's queue. It arrives after the agent's
  next step. A message never interrupts a step that is running, so a scan is
  never left half-done. What you typed on Launch under **Anything specific you
  want?** is different: it is part of the agent's first instructions, so it
  shapes the very first step (`start --say "…"` at a terminal).
- **The run's limits cover its whole life.** Turns and spend add up over the
  first task and every message after it. When a reply to your message would
  take the run past a limit, the agent stops there, and you can start a new run
  to carry on.
- **Note** is saved in the run's record and its report. It never reaches the agent.
- Messages and notes are passed to Agenti privately: other accounts on the
  machine cannot read them from its list of running programs.
- **Attach** gives the run a file. A run that is going gets it after its current
  step; a finished run's file goes with your next run. See
  [Attaching files](attaching-files.md).
- Neither one can widen what the agent may do. The tool allow-list and the scope
  are enforced outside the conversation, where nothing you type can change them.
- The agent's narration is its own account of what it's doing. It is useful, but it
  is not a trace of how the agent actually reached its answer.

Type `/` in the message box for commands. The list shows only the ones you can
use right now; keep typing to narrow it, use the arrow keys to move, and press
Enter or Tab to choose.

| Command | What it does |
|---|---|
| `/model` | Switches the model. It lists the models your organization allows from the run's provider; pick one, or type `/model` and a name. |
| `/note <text>` | Adds a note, like **Note**. |
| `/pause`, `/resume`, `/stop`, `/interrupt` | The same as the buttons below. |
| `/attach` | Attaches a file, like **Attach**. |
| `/help` | Lists the commands. |

The message box is not a terminal: nothing typed there runs on the machine.

The buttons beside the message box:

| Button | What it does |
|---|---|
| Pause | Freezes the run where it is. Resume continues it. |
| Resume | Continues a paused run, or restarts a stopped one with the same conversation. |
| Interrupt | Stops the step in progress now and ends the run. A partial report is still written. Before the agent has started (for example during trafficmon's capture), it ends the capture the same way and the run is recorded as interrupted. |
| Stop | Ends the run once the step in progress finishes. A partial report is written. |

If the agent asks you a question, a yellow banner shows it. Answer with **Send**.
The agent waits for your answer for up to 24 hours, and the time it spends waiting does
not use up the run's time limit (that limit counts only the time the agent is working).
If nobody answers within 24 hours the run ends as incomplete, and its report names the
question that was left unanswered.
If the agent asks to use an extra program, **Allow for this run** applies to this
run only. Scope and safety checks still apply to every command. Allowing it asks
for your password and a fresh 2FA code (or a passkey), because it widens what
the run may do; **Decline** is one click.

## Subagents

For a target of several addresses, the agent may hand hosts to **subagents**: helpers with their
own fresh memory, so one long run doesn't have to remember everything about every host. You
allow it on Launch with **Launch subagents if necessary** (ticked by default, shown once the
target covers more than one address); whether it is worth it is the agent's call. They use the
same model as the agent unless you choose another there.

Once a run has any, a **Subagents** button sits above the console and says how many are working.
Click it for the list: each one's name, its addresses and what it has found, the working ones
first. Click a subagent, there or where the console says it started, to see its own console and
the task it was given. **Main agent** takes you back. **Stop sub-1** ends that one only; the run
goes on. Your messages always go to the main agent, which passes on what matters.

- Each subagent can reach **only the targets it was given**, never more than the run may.
- Money and time are **shared by the whole run**. The turn limit counts for each agent by itself.
- Three work at a time and the rest wait; a run has at most twelve.
- Everything they find is in the run's one report, which also lists them and says who ran
  each command.
- Pause, Stop and Interrupt act on the whole run, subagents included.

At a terminal: `--no-subagents` or `--subagent-model <model>` when you start,
`sudo agenti enum findings --subagent sub-1` to read one's steps, and
`sudo agenti enum stop-subagent sub-1` to end it. A team's members don't start subagents: the
team already splits the work.

## Report and marking a run complete

**Report** shows this run's report ([Reading a report](reading-reports.md) explains it), and lets you open it full-page, save it as PDF or
download it as a Word file. A Word file is built on its own, with a time limit, so
a huge or odd report can never slow Agenti down for anyone else: if it is too large
(over 4 MB) or takes too long, you are told so; open it full-page or save it as PDF
instead. When the run has finished, **Mark complete** moves it
to **Task History** on the dashboard, which lists every run you have completed.
This page is about one run only; there is no list of earlier runs here.

## Tools & permissions

Each tool and program is listed by name, with a short description of what it does.

- **Scope boundary** (for example `CIDRScope`) is the kind of target the agent works
  on. A target you give it can only narrow the engagement's authorized scope, never
  widen it.
- **Tools** are the actions the agent itself can take.
- **Programs it may run** is the agent's command-line allow-list. It can run these
  programs and no others, and every command is checked against the scope first.
  Each program has a reviewed list of options: an option may be given once, every
  value that names a machine is checked, a username or password option takes plain
  text (never a file), and an IPv6 address goes in brackets (`[2001:db8::5]:443`).
  The command runs exactly as checked, in an empty folder.
- **Always refused** lists patterns that are blocked even inside an allowed program,
  such as shell chaining or redirection.

The agent never gets a raw shell.

## Engagement

Your organization's authorization record: the client, who authorized the work, the dates,
and the scope this agent may use. Every agent shares it. Admins edit and approve
it under **Settings → Engagement**.

## My preferences

Notes the agent reads at the start of each run you launch, for example how you like
reports laid out. They affect style only, never scope, tools or limits. Each user has
their own preferences, and an admin can view yours but not change them.

The agent may suggest something to remember. Nothing is saved unless you choose
**Add to my preferences**. A suggestion containing characters you couldn't see
(zero-width or direction-changing characters) is never shown for approval, so
what you approve is exactly what you read.

## Team chat

See [Teams](teams.md). On a team page, **Send** reaches every member after its next
step. A team member's page has a **Team** link back to the group chat.

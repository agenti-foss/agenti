# The agent page

*Watching a run, talking to it, and what each button does.*

Open a run from its card on your dashboard. The pencil beside its name renames it; the name is
only a label.

## The console

![Every step of the run, in order](images/run-console.webp)

- **A gray dot** is the agent talking. **Green** means a program ran, **red** that it failed, and
  **amber** that Agenti refused it.
- **Click a step** to see its whole result.
- **Findings** appear in their colour the moment they are recorded.
- When the agent is about to finish, Agenti may ask it to look at something it left out. The run
  then goes on for a while.

The agent's own words are its account of what it is doing. The steps are what actually ran.

## Talking to the agent

![The message box and its buttons](images/run-message.webp)

| Button | What it does |
|---|---|
| [Send](button:send) | Sends your message to the agent. It reads it after its current step. |
| [Note](button:note) | Saves a note in the report. The agent never sees it. |
| [Attach](button:attach) | Gives the run a file ([Attaching files](attaching-files.md)). |
| [Pause](button:pause) | **Pause:** freezes the run where it is. |
| [Resume](button:resume) | **Resume:** carries on a paused run, or restarts a stopped one where it left off. |
| [Interrupt](button:interrupt) | **Interrupt:** ends the run now, in the middle of a step. |
| [Stop](button:stop) | **Stop:** ends the run once the current step is done. |

Interrupt and Stop both still write a report with what was found so far.

- **A message never widens the scope** or the programs an agent may use.
- **Limits cover the whole run,** your messages included. At a limit the agent stops; start a new
  run to carry on.
- **Messages are private:** other accounts on the machine can't read them.

Type `/` for commands: `/model`, `/note`, `/pause`, `/resume`, `/stop`, `/interrupt`, `/attach` and
`/help`. Nothing you type there runs on the machine.

## Changing the model

![The run's model](images/model-chip.webp)

Click it at the top of the console and pick another, or type `/model`. The switch comes after the
current step. A run keeps its provider: Claude can switch to another Claude model, not to ChatGPT.

## When the agent asks you something

A yellow banner shows the question. Answer with **Send**. The agent waits up to 24 hours, and
waiting doesn't use up its time limit. With no answer by then, the run ends and the report says so.

If it asks to use an extra program, **Allow for this run** allows it for this run only, after your
password and a 2FA code (or a passkey). Every command is still checked.

## Subagents

![The Subagents button above the console](images/btn-subagents.webp)

For several addresses, the agent may give devices to helpers, each with a fresh memory. Click
the button for the list, and a name to see that one's own console:

![The helpers of a run, and what each has found](images/run-subagents.webp)

- Each can reach **only the addresses it was given**.
- Money and time are **shared by the whole run**. The turn limit counts for each by itself.
- Three work at a time, and a run has at most twelve.
- Your messages go to the main agent. **Main agent** takes you back to it, and **Stop sub-1** ends only
  that helper.

At a terminal: `--no-subagents` or `--subagent-model <model>` when you start,
`sudo agenti enum findings --subagent sub-1` to read one's steps, and
`sudo agenti enum stop-subagent sub-1` to end it. A team's members don't start subagents.

## When it has finished

| Button | What it does |
|---|---|
| [Mark complete](button:complete) | Moves the run to **Task History** on your dashboard. Nothing is deleted. |
| [Show report here](button:show-report) | Opens the report on this page ([Reading a report](reading-reports.md)). |
| [Open full page](button:open-report) | Opens it in a page of its own. |
| [Save as PDF](button:save-pdf) | Opens the print window: choose *Save as PDF* there. |
| [Download .docx](button:docx) | Gives you a Word file. A report over 4 MB is too large for Word: use PDF. |
| [Send output to another agent](button:send-output) | Hands the results to another agent ([Sending output](sending-output.md)). |

## Further down the page

| Section | What it shows |
|---|---|
| **Tools & permissions** | Every tool and program the agent may use. Anything else is refused, and so is any option that hasn't been reviewed. |
| **Engagement** | The authorization this run works under ([The engagement](engagement.md)). |
| **My preferences** | Notes the agent reads at the start of each of your runs, for example how you like reports laid out. They change style only. If the agent suggests one, nothing is saved until you press **Add to my preferences**. |

## Good to know

- You can have six live pages open at once. A tab you aren't looking at pauses and catches up when
  you return.
- If you sign out, or lose access to a run, its live view stops within half a minute.

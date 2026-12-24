# Your dashboard

*For everyone who signs in to Agenti.*

## The short version

- **Only you see the runs you launch:** their live view, history, reports and kept files.
- **An admin can look, but can't act for you.** They can stop a run, mark it complete, and
  download or delete kept files. They can't launch, send messages, pause, or switch your model.

## A card for every run

![A running agent: what it said last, and a box to message it](images/card-running.webp)

A running card has a moving light along its top. You can message the agent, add a note or
interrupt it right there. Click the name to open the run's page ([The agent page](agent-page.md)).

![A finished run waits for your review](images/card-finished.webp)

A finished card says how the run ended: **Completed**, **Stopped**, **Turn limit** and so on.

| Button | What it does |
|---|---|
| [Open](button:card-open) | Opens the run's page, with its report |
| [Send output](button:card-send) | Hands the results to another agent ([Sending output](sending-output.md)) |
| [Mark complete](button:complete) | Moves the run to **Task History** |

With two or more cards, **Sort** orders them; *Needs me first* puts questions and finished runs on
top. Your choice is remembered in this browser.

## Task History and Outputs

- **Task History** lists the runs you marked complete.
- **Outputs** holds the reports you chose to keep. They stay until you delete them
  ([Keeping a report](keeping-reports.md)).

## Runs are kept apart

Every launch is a run of its own, and nothing carries over from one to the next. You can have as
many going as you like, also of the same agent. Linux itself keeps them apart: a run can't read
another run's files, settings or messages.

## Who can open whose dashboard

| You are… | You can open the dashboard of… |
|---|---|
| an operator | nobody but yourself |
| an admin | any operator |
| anyone | **never** an admin's dashboard |

An admin opens one with **View dashboard** in **Settings → Users**. An admin's dashboard stays
private even while their account is disabled.

## Teams

A team belongs to the person who starts it and appears only on their dashboard. An agent on a team
can read and post only in that team's chat.

## Common questions

**My dashboard is empty. Where did my runs go?** A new account starts with nothing. Runs you
launch appear under **Active Agents**, then in **Task History** once you mark them complete.

**What happens to someone's runs when they are renamed?** They move along: dashboard, history,
reports and teams. A rename is refused while one of their agents is running, and while the vault is
locked. A deleted user's name can never be given to a new account.

## Messages you may see

| Message | What to do |
|---|---|
| *you may not open …'s dashboard — runs are private to the user who launched them…* | Ask an admin. |
| *you may not open …'s dashboard — an admin's dashboard is private to them* | Nothing. This is by design. |
| *team '…' already exists — it's yours.* | Open it from your dashboard, or start it again. |
| *the team name '…' is taken — pick another.* | Choose a different name. |
| *No reports yet.* | A report is written when a run ends: finished, stopped or interrupted. |

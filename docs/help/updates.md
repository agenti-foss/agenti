# Updates and model prices

*For admins.*

## The short version

- **Settings → Platform → Updates → Check for updates** tells you whether a newer
  Agenti has been released. It only reports. **Nothing is downloaded or installed.**
- It is **off by default**. Until you allow it, Agenti never contacts GitHub, and the
  button just shows you the command to allow it.
- To install an update, run on the host: `sudo apt update && sudo apt install --only-upgrade agenti`.

## Turning it on or off

On the host: `sudo agenti admin set-policy update-check on` (or `off`). It is a host
command, not a button, on purpose: the web interface can never change this setting.

## What is sent

One plain request to GitHub's public releases page when you click the button. No
installation id, hostname, version or account name is sent. GitHub sees the server's
IP address, like any web request.

## From a terminal

`sudo agenti admin update-check` (add `--json` for scripts).

## If it says it couldn't check

It names the reason: no release published yet, or GitHub unreachable. Check the
server's internet access and try again.

## Model prices (daily, off by default)

Agenti works out what each run cost from the token counts the AI provider reports
and each model's price, and stops a run when it reaches its budget. It ships the
providers' list prices, updated with each release. **Settings → Platform → Model
prices** shows which price list is in force and, once the daily update is on, when it
last checked and which allowed models have no price yet.

The **daily price update** keeps those prices current between releases:

- Once a day the server downloads Agenti's price list from GitHub
  (agenti-foss/model-prices). Nothing is sent: GitHub sees the server's IP address,
  like any web request.
- The list is **signed**. Agenti checks the signature against the key it ships with
  and refuses a list that doesn't match, or one older than the list it already has.
  A download that fails or is refused changes nothing: runs keep the prices they had.
- It also asks each AI provider (with your organization's own keys) which models it
  offers, and lists the allowed ones with no price yet. Their runs still work, held to
  their turn and time limits, with the cost shown as **not tracked** until a price
  list has them or an admin adds a price (Settings → Engagement → Advanced: model prices).
- If no signed list has arrived for a week, Settings → Platform says so.

It is **off by default**, like the update check. On the host:
`sudo agenti admin set-policy price-update on` (or `off`). Then **Check now** in
Settings → Platform, or `sudo agenti admin prices --update`, checks at once.
`sudo agenti admin prices` shows the state at a terminal.

These prices never change what you pay: your provider bills your account as usual.

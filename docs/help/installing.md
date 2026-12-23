# Installing and setting up

*For whoever installs and looks after the Agenti server.*

## The short version

```
curl -fsSL https://apt.agenti-foss.org/install.sh | sudo sh
```

It ends by printing the address to open and a **setup code**. Open that
address in a browser on the Agenti machine or any computer on its network
(`https://<its address>:8420`), accept the certificate warning, enter
the code and create the first admin. Then fill in the engagement in
**Settings → Engagement** and press **Save and close**. You can now launch an agent.

## What you need

- Kali Linux (supported), Debian 13 or Ubuntu 24.04, on a regular PC (`amd64`)
  or an ARM board such as a Raspberry Pi 5 (`arm64`).
- A cloud API key (Anthropic or OpenAI), or your own compatible model server.
  See [Choosing a model](choosing-a-model.md). You can add a Claude key during
  setup or later.
- Written permission for every target you will scan.

## Installing

The command above adds Agenti's package repository to `apt` and installs
Agenti. `apt` picks the right package for your CPU and installs the tools the
agents use (nmap, tshark, suricata and others). A tool your system does not
have is skipped without stopping the install. The packages are signed: the
installer takes from the downloaded key file only the key whose fingerprint is

```
2D6F 55F9 385B 8C76 0C2E 95BD 8111 66F5 1B2D AE49
```

**Prefer to do it by hand?** These are the same steps:

```
export GNUPGHOME=$(mktemp -d)     # an empty, throwaway key folder
curl -fsSL https://apt.agenti-foss.org/agenti-release-key.asc | gpg --import
gpg --armor --export --export-options export-minimal \
    2D6F55F9385B8C760C2E95BD811166F51B2DAE49 > agenti.asc
gpg --show-keys agenti.asc        # exactly one key, with the fingerprint above
sudo install -m 0644 agenti.asc /usr/share/keyrings/agenti-archive-keyring.asc
sudo tee /etc/apt/sources.list.d/agenti.sources >/dev/null <<'EOF'
Types: deb
URIs: https://apt.agenti-foss.org
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/agenti-archive-keyring.asc
EOF
sudo apt update && sudo apt install agenti
```

Two packages arrive:

| Package | What it is |
|---|---|
| `agenti-runtime` | Agenti's own Python and libraries, bundled. Installing downloads one more file: Anthropic's Claude Code program, from PyPI, checked against its pinned SHA-256 (it is Anthropic's, so it is fetched rather than shipped). |
| `agenti` | Agenti itself: the command line, the agents and the web interface. |

The installer shows its progress on one line and keeps `apt`'s own output in
`/var/log/agenti-install.log` (only root can read it); if a step fails, it prints the
end of that log. For plain lines instead, put `AGENTI_PLAIN=1` after `sudo`.

When it finishes, the web interface is already running and reachable from
your network over HTTPS (port 8420), and nobody can sign in until setup is
done. The last lines it prints are the address to open and the setup code.

**The certificate warning.** Agenti makes its own certificate at install, so
each browser warns the first time ("not private" / "not secure"). The
installer prints the certificate's SHA-256 fingerprint: check that the browser
shows the same one, then accept. Sign-in with a password and an authenticator
app works on this address; **passkeys** need a real domain name
(`sudo agenti gui configure --hostname agenti.example.com`, see
`sudo agenti gui configure --help`).

**Only this machine?** `sudo agenti gui configure --bind 127.0.0.1 --no-tls`
keeps the web interface off the network. An upgrade never changes this
setting.

If the installer says **this machine's clock is wrong**, fix the clock
(`sudo timedatectl set-ntp true`, check with `date -u`) and run it again. A
restored virtual machine or a dual-boot PC often has the wrong time.

## First-run setup in the browser

1. Open the address the installer printed (`agenti gui status` shows it
   again), on the Agenti machine or another computer on its network. The
   setup page is not offered through a tunnel or proxy, so nobody on the
   internet can reach it; on your network, only someone with the setup code
   can claim the server.
2. Enter the **setup code** the installer printed. To see it again:
   `sudo agenti setup-code`. (Installed with plain `apt install`? The package
   prints only that command, never the code: apt keeps its output in a log
   other accounts can read.) A code lasts 24 hours and works once; twenty
   wrong tries cancel it. `sudo agenti setup-code` makes a new one.
3. Choose the admin's username, then a password, and scan the QR code with an
   authenticator app. **Save the recovery codes** it shows.
4. Sign in. Setup then offers two optional things, both also in
   **Settings**, and a **Skip for now** button straight to the dashboard:
   - **An AI provider key.** Click the Claude or ChatGPT logo (hover to see
     its name) and paste its key; you confirm it's you, and it is stored on the
     server and never shown again. On a machine with no TPM security chip, a
     key passphrase is asked for once you type the key. The third logo, a
     self-hosted model server, opens **Settings → AI providers**.
   - **The vault.** An encrypted folder for Agenti's data, one link away.
     Read **The vault** first.

Both can wait: until a key is saved, the dashboard and the Launch page say
*No model provider is configured yet*, with a link to add one. Closing
the dashboard's notice hides it until you next sign in.

The setup code stops working as soon as an admin can sign in, and from then on
setup never opens in the browser again. If every admin is ever locked out, make
a new one at the terminal with `sudo agenti setup`. For the same reason Agenti
refuses to demote, disable or delete the last admin who can sign in.

## First-run setup in a terminal: `sudo agenti setup`

The same setup, one question at a time, plus the choice of how the web
interface is reached. You can run it again whenever you like; a step that is
already done says so and is skipped.

1. **The first admin.** The name defaults to your Linux username. Keep it:
   runs you start from the terminal then appear on that account's dashboard.
   Type a password twice, then scan the QR code with an authenticator app.
   **Save the recovery codes** it prints. You can add a passkey later in
   **Settings → Security**.
2. **The vault (optional, default no).** It is asked before the API key so the
   key is stored inside it from the start.
3. **The Anthropic API key (optional).** Paste it at the prompt. Nothing appears
   as you type, and it never lands in a log or your shell history.
4. **Opening the web interface.** Other computers on your network (the
   default, with a self-signed certificate); only this machine; or from
   anywhere through a tunnel or proxy such as Cloudflare Tunnel. Press Enter to
   keep it as it is. Change it any time with `sudo agenti gui configure --help`.

## Checking the installation

```
sudo agenti verify
```

It tests every safety boundary by trying the forbidden thing (for example, the
web server trying to read the user database), and changes nothing. It also
builds a pretend run's private network (the one agents with unchecked options
use; nothing is sent), checks it and removes it again. A **FAIL**
line names the fix. On a new install it warns that no engagement exists yet;
that goes away once you save one.

## Before the first run: the engagement

Agents only work inside an approved engagement: the client, the scope
(addresses or domains), the dates and who authorized it.

Fill it in under **Settings → Engagement** (or `sudo agenti engagement set
--help`) and press **Save and close**: saving approves it, so agents can start.
An optional second-approver policy makes each change wait for another admin;
see [The engagement](engagement.md).

**Runs already going when the engagement changes.** A run keeps working as long
as the new version still covers it (a note fixed, a scope widened and waiting
for approval). A run the change takes cover from is **stopped straight away**,
and writes its partial report: its target is no longer in scope or is now
excluded (for a research run, also when a new exclusion lands inside its target,
e.g. `payroll.acme.example` under a run on `acme.example`), the engagement's dates have ended, or exploitation was switched off for
an exploit run. The same goes for narrowing one agent's own scope (Settings →
Agents). The confirmation after saving names every run that was stopped and why.
A run also refuses every further action once the engagement's last day has
passed, even if nobody changed anything: an exploit approved before then does not
fire after it, a traffic capture stops at the end of that day, and resuming a run
gets the same checks as starting one (including *require a separate approver*).

Saving asks you to confirm it's you (password and 2FA code, or a passkey). If
someone changes the engagement while your window is open, your save is refused
and you redo it on the new version.

Anything on the engagement's **out of scope** list is enforced, not just shown
to the agent: an excluded address or domain can't be a run's target, a range
that contains one is refused, and no command or page fetch may reach it. Start
each exclusion with the address, range or domain itself, then a note, e.g.
`198.51.100.0/24 (payroll)`; an entry that doesn't start that way stops every run
until it is fixed. An IPv4 address written in IPv6 form (`::ffff:198.51.100.7`) is the same
address, in scope lists, exclusions and targets alike. A research agent will not
read an excluded site, or any other site of the engagement outside its own
target, as "background" either.

## Updating

```
sudo apt update && sudo apt upgrade
```

Agenti updates with the rest of the system. Your users, settings and data are
kept. The web interface restarts on the new version; a run already going
finishes on the code it started with.

To replace the API key: **Settings → AI providers**, or at the
server `sudo /usr/lib/agenti/set-secret.sh` (it asks before replacing the old one).

**Separate keys, separate spend caps.** Besides the one shared key you can give
one agent its own key (`sudo agenti <agent> set-key`) or one user their own
(`sudo agenti admin set-user-key <user>`), for example so each has its own
spending limit in the Anthropic Console. A run uses the most specific key there
is: the user's own, then the agent's, then the organization's, then the shared
one. Each provider's key resolves independently: a user's Anthropic key does
not hide an OpenAI key at the organization or shared level. An explicitly
exported environment value takes priority over files. Every secrets file
that is read must still have restricted permissions.
Before creating a run, Agenti checks that its provider has a key (if required)
and that a self-hosted provider has an HTTP or HTTPS address. A refusal
includes the command to fix the setting. Prices are built in for well-known
models; a model without one runs with its cost not tracked (see
[Choosing a model](choosing-a-model.md)).
Renaming a user takes their key (and their memory notes) with them; deleting
a user deletes their key. These per-agent and per-user keys are set only at the
server's terminal; the web interface sets only the shared one.

## Removing Agenti

| Command | What goes | What stays |
|---|---|---|
| `sudo apt remove agenti` | the program, its services, its sudo rule; running agents are stopped; the vault, if on, is **locked** | settings, users, all data |
| `sudo apt purge agenti` | the above and the settings; then it **asks** whether to delete all data too (default: no) | the data, unless you answer yes |

**To delete everything**, run `sudo apt purge agenti agenti-runtime` in a
terminal and answer **Yes**. That removes every report, scan, attached file,
API key, the user database, the vault and Agenti's service accounts. It cannot
be undone.

Without a terminal (a script), purge keeps the data and prints the exact
commands to delete it yourself. A script can answer yes in advance:
`echo "agenti agenti/purge-data boolean true" | sudo debconf-set-selections`.

## Messages you may see

| Message | What to do |
|---|---|
| The sign-in page says *Agenti isn't set up yet* | You opened it through a tunnel or proxy. Open Agenti at its own address (`agenti gui status` shows it) and enter the setup code (`sudo agenti setup-code`), or run `sudo agenti setup` on the server. |
| The setup page says *setup isn't offered through a tunnel or proxy* | The same: use the machine's own address on your network, or `sudo agenti setup`. |
| The browser can't reach the address at all | Check the GUI listens on the network: `agenti gui status`. If it shows `127.0.0.1`, run `sudo agenti gui configure --bind 0.0.0.0 --tls`. A firewall on the machine must allow TCP port 8420. |
| The browser says the connection is *not private* | Expected the first time: Agenti made its own certificate. Compare the fingerprint (`sudo agenti setup-code` while setup is pending, or `openssl x509 -in /var/lib/agenti/tls/api.crt -noout -fingerprint -sha256`), then accept. |
| *that setup code is not right* | `sudo agenti setup-code` shows the current one. |
| *there is no setup code right now* | Too many wrong tries canceled it, or it was used: `sudo agenti setup-code --new`. |
| *the setup code expired* | A code lasts 24 hours: `sudo agenti setup-code` shows a new one. |
| *this machine's clock is wrong* (installer) | `sudo timedatectl set-ntp true`, check with `date -u`, then run the installer again. |
| *this identity store is from an older Agenti (schema v1…)* | Agenti supports fresh installs only. Move the old store aside (the message gives the exact command) and run `sudo agenti setup`. |
| *no Anthropic API key reached this run* | No key is set at any level. **Settings → AI providers**, or `sudo agenti setup`, or set one for the agent or the user (above). |
| The web interface does not load | `agenti gui status`, then `sudo agenti gui logs -n 40` |
| *the vault is locked* | An admin unlocks it in the browser, or `sudo agenti vault unlock` (see **The vault**) |
| *…is not approved as it stands* | An admin opens Settings → Engagement and presses **Save and close** (with the second approver on, another admin approves it). |
| *REFUSING: target … is outside the authorized engagement scope* | The target isn't in the engagement. Pick one inside it, or have an admin add it. |
| *…the engagement change by … does not cover it* | A change waits for another admin; until it is decided, a run must fit both versions. See [The engagement](engagement.md). |
| *this machine's firewall drops forwarded traffic* (an agent whose options aren't checked) | Its programs run on a private network that reaches the targets through this machine, and a firewall here (Docker sets one) drops that. Let it forward traffic to and from the interfaces named `agp*` (Agenti's own rules still hold them to the scope), or switch the program's option checks back on. |
| *the engagement does not allow intrusive testing* | The agent can do more than look. An admin switches on **Intrusive testing allowed** ([The engagement](engagement.md)). |
| A run's report says *Invalid API key* | The key was revoked or mistyped. Replace it in **Settings → AI providers**, or `sudo /usr/lib/agenti/set-secret.sh` |
| A run started from the terminal doesn't show on your dashboard | It belongs to your Linux username. Start it with `--owner <your Agenti name>`, or use the same name for both. |
| The installer stopped with *installing agenti failed* | The lines above it are `apt`'s own reason; all of it is in `/var/log/agenti-install.log`. Fix the cause, then `sudo apt install agenti`. |
| A report has no summary | The run hit its turn, budget or time limit first. What it had recorded, the commands it ran and their output are still in the report. |
| Anything else | `sudo agenti verify`: each FAIL line names the fix. |

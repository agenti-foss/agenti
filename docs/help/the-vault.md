# The vault

*For whoever looks after the Agenti server. Optional, and off unless you turn it on.*

## The short version

- The vault keeps Agenti's data (reports, scan data, attached files) in an
  **encrypted file**. (API keys are encrypted whether the vault is on or not;
  with the vault on, unlocking it unlocks them too: see API key encryption.) When it is locked, the data can't be read without
  your passphrase.
- **The cost:** after **every** restart of the server, an admin must unlock it
  with the passphrase, in the browser or at the server's terminal, before anyone
  can start an agent or open a report. Signing in still works while it is locked.
- **There is no recovery if the passphrase is lost.**
- If you already have an API key passphrase, **the vault's passphrase replaces
  it**. You never have two to remember.
- If the machine already has full-disk encryption (Kali's installer offers it),
  you don't need the vault. That is the better choice where you can have it.
- **With neither, agents still run**, but every dashboard, `sudo agenti verify`
  and `sudo agenti setup` say *"Data from agents is currently not encrypted"*,
  with a link to turn the vault on.

## Who should use it

A machine that may be stolen or seized while switched off and has no full-disk
encryption, for example a small device left on a client's network.

It does **not** protect a machine that is running and unlocked (root can read
the data until it is locked or switched off). It doesn't protect Agenti's code
or the operating system either; full-disk encryption does.

## The two passphrases

Agenti can ask for two different passphrases. They protect different things,
and **only one of them is ever in use at a time**.

| | API key passphrase | Vault passphrase |
|---|---|---|
| Protects | your AI provider keys only | reports, scan data and attached files, **and** the AI provider keys (unless a TPM chip holds them) |
| You have one if | the server has no TPM security chip and the vault is off | you turned the vault on |
| You choose it when | you save the first AI provider key | you turn the vault on |
| You type it | after every restart, in Settings → Platform or with `sudo agenti keys unlock` | after every restart, in the browser (**Unlock the vault**) or with `sudo agenti vault unlock` |
| If you lose it | you enter your AI provider keys again; no reports are lost | **everything in the vault is gone for good** |
| Change it with | `sudo agenti keys passphrase` | `sudo agenti vault passphrase` |

Neither is your sign-in password, and Agenti stores neither of them.

### What happens to them when you turn the vault on

**If you have an API key passphrase:**

1. You choose the vault's passphrase. It can be the same one or a new one, but
   you have to type it: Agenti can't fill it in, because it never stored it.
2. Your AI provider keys stay saved. What unlocks them moves into the vault.
3. **The API key passphrase stops being used.** From then on, unlocking the
   vault unlocks the data and the API keys together.
4. Keep the vault passphrase somewhere safe, such as a password manager. You
   can forget the old one, unless you chose the same one again.

**If the server has a TPM security chip,** you never had an API key passphrase,
and that doesn't change: the API keys still unlock by themselves. The vault
passphrase unlocks the data.

**If you turn the vault off later,** the data is no longer encrypted by Agenti.
Without a TPM chip, Agenti asks you to choose a new API key passphrase; the one
from before the vault doesn't come back.

## Turning it on

```
sudo agenti vault enable            # an 8 GB vault; --size 16G for more
```

Or say yes during `sudo agenti setup`. You choose a passphrase (typed twice,
then once more to open it).

The API keys must be unlocked when you turn the vault on. If they are locked,
Agenti says so and changes nothing.

Admins can also do it in the web interface: Settings → Platform → Vault →
**Turn on the vault**. Pick a size, type the passphrase twice (at least 12 characters), tick the
box saying you have stored it, then confirm it's you (password and 2FA code, or a
passkey). It takes a few minutes; keep the page open. The passphrase goes from
your browser straight to the server's encryption tool: it is never written on a
command line or in a log, and Agenti stores it nowhere.

Either way, Agenti then:

1. creates the encrypted file `/var/lib/agenti/vault.img`;
2. copies the data into it and **checks** the copy;
3. **deletes the unencrypted original**;
4. opens the vault where the data used to be, so nothing else changes.

If anything fails before step 3, nothing is lost: the data stays exactly as it
was.

If an API key was saved unencrypted before (an install older than 0.1.4),
Agenti encrypts it and tells you to replace it at the provider, because deleted
files can linger on the disk until overwritten.

While the data moves (turning the vault on or off), nothing else may start or
write: runs and changes wait, and a second vault command is refused until the
first finishes. Team chats and run audit logs stay append-only in the copy. If
the unencrypted original can't be fully deleted afterwards, Agenti says so and
prints the command that finishes the job.

A run's scratch files (temporary scan folders, packet-analysis output) are
kept in its own run folder, so with the vault on they are encrypted too. The
folder is emptied at every start.

## After a restart

The vault is locked after every restart of the server. Until an admin unlocks it,
no agent can start and no report can be opened. Everyone who signs in sees **The
vault is locked** at the top of every page.

- **In the browser (admins):** choose **Unlock the vault** in that message (or in
  Settings → Platform → Vault), type the vault passphrase, then confirm it's you
  with your password and a 2FA code, or a passkey. The page reloads and Agenti is
  ready. Operators see the message without the button.
- **At the server's terminal:** `sudo agenti vault unlock`

Either way the API keys unlock with it, unless a TPM chip already unlocked them.

**After five wrong passphrases in 15 minutes,** unlocking from the browser pauses.
The terminal always works, and unlocking there ends the pause. Every attempt from the browser is recorded in the
server's log with the admin's name, never the passphrase:
`sudo journalctl -t agenti | grep VAULT_UNLOCK`.

**Is the browser as safe as the terminal?** Almost. A stolen session isn't enough:
it takes an admin's password and second factor, and the passphrase. But someone who
had already taken over the web server itself could capture the passphrase as it is
typed. If that matters to you, unlock it at the terminal.

## At the terminal

| What | Command |
|---|---|
| Unlock it after a restart | `sudo agenti vault unlock` |
| Lock it now (data unreadable until unlocked) | `sudo agenti vault lock` |
| Is it locked? | `sudo agenti vault status` |
| Change the passphrase | `sudo agenti vault passphrase` |
| Turn it off (moves the data back out; asks first) | `sudo agenti vault disable` |

The web interface can turn the vault on and unlock it. Locking it, changing the
passphrase and turning it off are terminal-only on purpose.

## Common questions

**Why does the dashboard say my data is not encrypted?** There is no vault and
the disk Agenti's data sits on is not encrypted (no full-disk encryption). Agenti
checks the disk itself, so this is accurate. Turn the vault on (above), or move to
a machine with full-disk encryption; the message goes away on its own.

**What happened to my API key passphrase?** The vault's passphrase replaced it
when the vault was turned on. Unlocking the vault now unlocks both.

**Turning it on from the web failed. Did I lose anything?** No. If anything goes
wrong before the copy is checked, the data stays exactly where it was. The message
says what failed (most often: a run is still going, or there is not enough free
disk for the container plus a copy of the data).

While it is locked, the data folder is empty and nothing can write to it, so no
agent can quietly save data to the unencrypted disk. Agents refuse to start,
and pages that need data say *the vault is locked*.

## Uninstalling with the vault on

`sudo apt remove agenti` **locks** the vault. Nothing is deleted. To read the
data again, reinstall Agenti and run `sudo agenti vault unlock`, or, without
Agenti, with your passphrase:

```
sudo cryptsetup open /var/lib/agenti/vault.img agenti_vault
sudo mount /dev/mapper/agenti_vault /mnt
```

Close it again with `sudo umount /mnt && sudo cryptsetup close agenti_vault`.

To delete the vault along with everything else, see **Installing and setting
up → Removing Agenti**.

## Messages you may see

| Message | What to do |
|---|---|
| *the vault is locked* | An admin unlocks it: **Unlock the vault** in the browser, or `sudo agenti vault unlock` |
| *That isn't the vault passphrase* | It was mistyped. Try again: it is case-sensitive, and spaces count. |
| *Too many wrong passphrases* | Wait 15 minutes, or unlock it at the server: `sudo agenti vault unlock` |
| *the API keys are locked; unlock them first …* (when turning the vault on) | `sudo agenti keys unlock` with the key passphrase, then turn the vault on again. |
| *No key available with this passphrase* | The passphrase was mistyped. Try again; there is no other way in. |
| *an UNENCRYPTED copy of the data from before the vault is still at …* (from `agenti verify`) | Delete it with the command shown, then replace the API key. |
| *cannot unmount — something is using …* | Stop the running agents first, then lock again. |
| *not enough free disk for …* | Free some space, or choose a smaller `--size`. |

# Signing in, two-factor codes and recovery codes

*For everyone who signs in to Agenti.*

![The sign-in page](images/sign-in.webp)

## The short version

- Sign in with your **username and password**, then the **6-digit code** from your
  authenticator app — or, if your admin has turned it on, with a **passkey** (your
  device's own fingerprint, face or PIN check), which needs no password at all.
- **If your only second factor is a passkey, sign in with the passkey.** Your
  password alone is not enough on an account that has one, just as it is not
  enough on an account with a code app.
- **Lost your phone?** Use one of the **recovery codes** you saved when you set
  up two-factor authentication. Click *Lost your device? Use a recovery code*
  under the code field, type one code (it looks like `a1b2c-3d4e5`), and you're
  in. Each recovery code works once.
- Wherever the site asks you to **confirm it's you** before a sensitive action
  (changing your password, creating an account or granting someone access,
  building an agent), the same popup appears: your password and a 2FA code, or a
  passkey — and the same *Lost your device?* link accepts a recovery code there too. It asks every time, even
  for two actions a few seconds apart: a session that someone else got hold of
  can never ride your last confirmation.
- **Admins: creating an account** ends with that popup every time, and one
  confirmation creates the account with the role you picked. Cancel it and nothing
  is created.

## Common questions

**I typed my username with a capital letter and it didn't work.**
Usernames are lowercase. The sign-in page now lowercases what you type, so
`Alex` and `alex` are the same account.

**The code field only shows a number keypad on my phone. How do I type a
recovery code?** Tap *Lost your device? Use a recovery code* first — the
field switches to a normal keyboard and accepts the `xxxxx-xxxxx` format,
with or without the dash.

**I've used all my recovery codes / I never saved them.** An admin has to reset
your two-factor authentication: ask them to run
`sudo agenti admin user reset-2fa <your-username>` on the host, or to use
*Reset MFA* in your user's security settings (a lost passkey: `reset-passkeys`
instead of `reset-2fa`). Where 2FA is required and no second factor is left,
the reset gives them a **one-time link** to send you (valid 48 hours). Open it, type your
current password (it stays the same) and set up an authenticator app; then sign
in as usual. Until you use the link, your password alone does not sign you in:
otherwise someone who knew it could set up their own 2FA on your account first.
Link expired? Ask an admin for a new one (Settings → Users → *New set-up link*; they
confirm it's them first, because whoever opens a link sets the password).

**My set-up link stopped working.** A link works once and for 48 hours. It also
ends when an admin sends a newer one, or disables the account. Ask an admin for a
new link.

**Why was I signed out after changing my password, my 2FA or a passkey?**
Changing how you sign in ends every session, including the one you did it from,
so a session someone else might hold can never outlive the old credentials.
Adding or removing a passkey counts too: a session opened with only your password
must not carry on once the account has a second factor, and removing one is what
you do when it is lost. Sign in again with the new details.

**How do I change my password?** Settings → Security → *Change password*.
Confirm it's you first (your password and a 2FA code, or a passkey); then the box
appears, already filled with a strong generated password. The eye shows it in
full, wrapped onto as many lines as it needs. Press *Save new password* within
two minutes of confirming; after that the box closes and you confirm again.

**My password-reset link stopped working.** A link works once, for one day, and
only for the account it was made for. It also ends when an admin sends a newer
one, when the password is changed another way, or when the account is renamed.
Ask an admin for a new link.

**What does "You've signed out." mean on the sign-in page?** Exactly that: you
pressed *Log out*, the server ended your session, and the cookie is dead
everywhere. It's confirmation, not an error.

**How short can a password be?** At least 8 characters, on every page that sets
one (first-time set-up, a reset link, and Settings → Security).

## What an error means

| Message | What it means | What to do |
|---|---|---|
| "Too many attempts — this account is temporarily locked." | Several wrong passwords or codes in a row. Signing in with the right password again does not reset the count; only a complete sign-in does. | Wait 15 minutes, then try again. The lock clears on its own. |
| "this account's second factor is a passkey…" | Your account has a passkey and no code app, so the password alone is not a sign-in. | Use *Sign in with a passkey* (or the passkey button in a confirm popup). Lost it? An admin can reset your 2FA. |
| "this is your only second factor, and 2FA is required for this account" | Without it, anyone who knew your password could add their own authenticator first. | Add another passkey or an authenticator app, then remove this one. |
| "this account's sign-in details changed a moment ago" | Your password, 2FA or role changed while you were signing in or confirming something. | Sign in again with the new details. |
| "setup is already done, so this set-up link no longer works" | The link was made during first-run setup, which has since been finished. | Ask an admin for an account. |
| "an admin reset this account's two-factor authentication, so the password alone is not enough" | Your 2FA was reset and 2FA is required for your account. | Open the one-time link your admin sent, type your password and set up an authenticator app. No link, or it expired? Ask an admin for a new one. |
| "that is not this account's current password" (on a set-up link) | The link that sets 2FA up again checks your existing password; it never changes it. | Type the password you sign in with. Forgot it too? Ask an admin to reset the password as well. |
| "too many link attempts from this address" | An enrollment or password-reset link was tried many times from your address in a few minutes. | Wait five minutes, then open the link again. |
| "2FA code can't be used more than once · new code in 12 s" | A 2FA code works once, so two confirmations within 30 seconds (or signing in and confirming straight away) need two codes. | Type the next code when your app shows it: the popup confirms by itself. Or use a passkey. |
| "Enter one of your recovery codes (xxxxx-xxxxx)." | What you typed isn't a recovery code. | Check for a missing character; the dash is optional. |
| "Passkeys need the real domain…" | You opened the site by its IP address or an old bookmark. | Open the address shown in the message and try again. |
| "the request body is larger than the 1024 KB limit…" | Every request except a file upload is capped at 1 MB, checked before anything is read, signed in or not. A normal page never sends that much. | Attach files with the attach button (up to 100 MB each). A script calling the API: send smaller requests. |

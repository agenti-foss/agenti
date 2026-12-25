# Keeping a report, and re-enabling a user

## Keep a report

After 30 days a finished run's working data is cleared: its scan output, the
files attached to it, the model's conversation (so it can't be resumed any more)
and its Task History row. Its report stays with the run.
To keep a copy you manage yourself, open the report and press **Keep this
report**. A copy goes into your **Outputs** (Dashboard → Task History →
Outputs), where it stays until you delete it.

A run that left no report is archived once its working data is cleared: its
audit log, step ledger and start record go into one file only an administrator
can read on the server (`org/archive/<agent>/` in the data folder), and
the run's folder is removed. Every file goes in whole, whatever its size. The
model's conversation transcript is left out (it is not the audit record). If
anything in the folder can't be archived exactly, the folder is kept instead
and the sweep says why.

- You can only keep reports from **your own** runs. An admin looking at someone
  else's dashboard does not see the button.
- If your storage is nearly full, the page says so. Delete old outputs to make room.

## Disable or re-enable a user (admins)

In Settings → Users, the faint **lock** next to an active user's green dot
disables the account: every session ends at once and they cannot sign in (any
unused set-up link stops working too). A disabled user has a red ring and a faint
**check mark** next to it, which re-enables them with whatever access the account
kept. They start with no sessions and sign in again. Both ask for your
password and a 2FA code (or a passkey). Only admins can do this, and nobody
can disable their own account or the last admin. The pencil next to a name
renames the account.

## Things the server now refuses

| Message | Why |
|---|---|
| "you cannot disable the account you are currently using" | Ask another admin. |
| "…is the only active admin who can sign in" | Give someone else admin first, and let them finish their set-up link. |
| "password must be at least 8 characters" | Applies everywhere a password is set. |

"""
run_secrets.py — reading the API-key files a run (or the launch precheck) uses.

Moved out of agent_runtime.py unchanged so the root precheck (run_coverage.py)
can read keys without importing the whole run harness. Stdlib only. keystore.py
says which files to read (tier_paths); this reads them, refusing any file the
wrong account could read.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path


def extract_slot_user(slot_dir: Path) -> str | None:
    """Extract the username from a slot directory name.

    Slot names are ``<username>.run-<8hex>`` or ``<username>.team-<name>``.
    Returns None when the name does not match either pattern (e.g. a plain
    agent dir used in tests).
    """
    name = slot_dir.name
    for sep in (".run-", ".team-"):
        if sep in name:
            return name.split(sep)[0]
    return None


def secrets_path_list(
    slot_dir: Path,
    agent_name: str,
    org_dir: Path,
    shared_dir: Path,
) -> list[Path | None]:
    """Return the priority-ordered list of secrets file paths.

    Resolution order (first match wins):
      1. Per-user  — ``org/users/<username>/secrets.env``
      2. Per-agent — ``org/<agent>/secrets.env``
      3. Org-wide  — ``org/secrets.env``
      4. Shared    — ``shared/secrets.env``

    None entries (when username cannot be determined) are skipped by
    load_secrets.
    """
    username = extract_slot_user(slot_dir)
    return [
        org_dir / "users" / username / "secrets.env" if username else None,
        org_dir / agent_name / "secrets.env",
        org_dir / "secrets.env",
        shared_dir / "secrets.env",
    ]


# What a program a run starts may see of the run's environment. The run holds
# every provider key from every tier (systemd's EnvironmentFile= and
# load_secrets put them there), and the programs it starts parse hostile input
# (a target's replies, live packets): a copy of the keys in such a program is
# one crash dump, or one parser bug, away from leaving (audit run 3, N09). So a
# child gets this allow-list and nothing else; HOME is set by the caller.
CHILD_ENV_KEYS = ("PATH", "LANG", "LANGUAGE", "TZ", "TERM", "TMPDIR")


def child_env(home: str | None = None, environ=None) -> dict[str, str]:
    """The environment for a program a run starts: PATH, locale, time zone,
    terminal and temp folder from this process, HOME as given (or this
    process's), and never a key, AGENTI_* or PYTHONPATH."""
    src = os.environ if environ is None else environ
    env = {k: v for k, v in src.items() if k in CHILD_ENV_KEYS or k.startswith("LC_")}
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    if home is not None or "HOME" in src:
        env["HOME"] = home if home is not None else src["HOME"]
    return env


def load_secrets(paths: list[Path | None]) -> None:
    """Apply per-key tier resolution without overriding exported values."""
    os.environ.update(read_secrets(paths, os.environ))


def read_secrets(paths: list[Path | None], inherited=None) -> dict[str, str]:
    """Load KEY=VALUE pairs, taking the first value found for each key.

    Lookup is ordered — per-user wins over per-agent over org-wide over
    shared — independently for each key, so a narrower provider key does
    not hide another provider's key in a broader tier.

    Two deliberate behaviors:
      * REFUSES to read a file any account outside the intended readership
        could read. Two legitimately secure shapes exist: owner-only 0600,
        OR root-owned 0640 with THIS process a genuine member of the owning
        group (the platform-shared tier). Anything else is refused: a secret
        the wrong account can read is not a secret.
      * Values in `inherited` win over files. The run passes its environment;
        the root launch precheck uses the same resolver without exporting keys.
        Root may also read private tiers owned by agenti-run before launch;
        an unprivileged reader must belong to their owning group.
    """
    values = dict(inherited or {})
    import pwd
    trusted_uids = {os.getuid()}
    if os.getuid() == 0:
        try:
            trusted_uids.add(pwd.getpwnam("agenti-run").pw_uid)
        except KeyError:
            pass
    for path in paths:
        if path is None:
            continue
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        with os.fdopen(fd) as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                sys.exit(f"REFUSING: {path} is not a regular secrets file")
            mode = stat.S_IMODE(st.st_mode)
            if st.st_uid not in trusted_uids or mode & 0o077:
                other_denied = (mode & 0o007) == 0
                group_read_only = (mode & 0o070) in (0o040, 0o000)
                root_owned = st.st_uid == 0
                in_group = os.getuid() == 0 or st.st_gid in (*os.getgroups(), os.getgid())
                if not (root_owned and other_denied and group_read_only and in_group):
                    sys.exit(f"REFUSING: {path} is mode {oct(mode)} owned by uid {st.st_uid} — "
                             f"not readable as this process's own file (0600) nor as the "
                             f"platform-shared tier (root-owned 0640, this process a member "
                             f"of the owning group gid {st.st_gid}).")
            text = stream.read(65537)
        if len(text) > 65536:
            sys.exit(f"REFUSING: {path} exceeds the secrets file size limit (64 KiB)")
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    return values

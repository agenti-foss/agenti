"""
iam.py — identity, credentials and authorization for Agenti.

THE ONE IMPLEMENTATION of the schema, the two roles, credentials and the
grants. The root CLI (`agenti admin ...`) and agenti-authd (shared/authd.py)
import it; the web tier never opens either store.

TWO STORES, SPLIT ALONG A PRIVILEGE BOUNDARY
--------------------------------------------
  iam.db      users, roles, keys, password hashes, TOTP secrets, passkeys
              0640 root:agenti-authd — root (the CLI) writes it, authd reads it
  runtime.db  sessions, lockout counters, replay records, grants, key
              last-used, the authz audit log — agenti-authd's own 0700 folder

A compromised web tier can therefore neither create an account nor grant or
restore authority: those are root's, through the CLI, and from the web only
behind a re-authenticated single-use grant authd mints (invariant 9). Both
stores live outside the vault, so sign-in works and can say "the vault is
locked" while it is.

The CLI is the AUDITED root break-glass path: root could rewrite iam.db
directly, so the CLI records who acted ($SUDO_USER) rather than enforcing RBAC
on root. This is an application-layer boundary, weaker than the OS-level
isolation beneath it.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import json
import hmac
import os
import re
import secrets
import sqlite3
import stat
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import paths  # noqa: E402  (where Agenti's files live; beside this file)

# ---------------------------------------------------------------------------
# Locations (paths.py). Overridable by env for testing; the defaults are what
# configure.sh provisions and what the systemd units point at.
# ---------------------------------------------------------------------------
IAM_DB_PATH = paths.iam_db()
# runtime.db sits in its OWN directory, owned by agenti-authd: a session store
# the web tier could write would be one a compromised web tier could forge.
# SQLite in WAL mode creates -wal/-shm sidecars beside the database, so the
# writing account needs the directory. Root (the CLI) writes here too, which
# is why authd holds one connection open for its whole life: so the sidecars
# are created by its account, not root's.
RUNTIME_DB_PATH = paths.runtime_db()

SCHEMA_VERSION = 2


class IAMError(Exception):
    """Every way an IAM operation can legitimately fail. Carries a message
    written to the same bar as the rest of this project: what went wrong, and
    what to do about it."""


# ---------------------------------------------------------------------------
# The permission catalog — the complete set of things a role can grant.
#
# Adding a verb to the CLI or a route to the API does NOT automatically create a
# permission: the mapping is explicit in shared/api/rbac.py, and an unmapped
# route fails closed. That is deliberate — a new endpoint should require a
# decision about who may call it, not inherit one.
# ---------------------------------------------------------------------------
PERMISSIONS: tuple[str, ...] = (
    "agent:read",           # status, show, engagement, reports, scans, report, findings, approval, logs
    "agent:start",
    "agent:stop",
    "agent:pause",
    "agent:resume",
    "agent:chat",           # send a STEERING message into a live run
    "agent:note",           # annotate a run; never reaches the model
    "output:promote",       # keep one of YOUR OWN run's reports in the permanent
                            # Outputs store. Quota-gated by outputs_check(); the
                            # file is always the caller's own — an admin viewing
                            # a dashboard cannot promote.
    "output:delete",        # remove a promoted output you own (an admin, any).
                            # Ownership is enforced inside delete_output() /
                            # resolve_output_path(), not by holding this
                            # permission alone.
    "engagement:approve",
    "engagement:manage",    # AUTHOR the organization's engagement — client,
                            # scope, validity window, policy. Deliberately NOT
                            # held by `operator`: it defines the boundary every
                            # other enforcement layer checks against, so it is
                            # admin-only by default.
    "iam:read",
    "iam:manage",
    "team:manage",          # create/delete a team, add/remove members
)

# Built-in roles. Seeded at bootstrap, and editable afterwards like any other
# role — "built-in" marks their origin, it does not freeze them. Kept as a
# starting bundle rather than a hard-coded special case so that custom roles
# and built-in roles go through exactly the same resolution path.
#
# There are two roles. An operator launches and runs agents; their runs are
# private to them. An admin does that and also manages users, the engagement,
# agents and the platform. There is no read-only role: runs are private to the
# user who launched them, so a role whose whole purpose was watching other
# people's agents has nothing left to show.
BUILTIN_ROLES: dict[str, tuple[str, ...]] = {
    "operator": (
        "agent:read", "agent:note",
        "agent:start", "agent:stop", "agent:pause", "agent:resume", "agent:chat",
        "team:manage",
        "output:promote", "output:delete",
    ),
    "admin": PERMISSIONS,
}

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def validate_name(value: str, kind: str = "name") -> str:
    if not NAME_RE.match(value or ""):
        raise IAMError(
            f"invalid {kind} {value!r}: lowercase letters, digits, '-' or '_', "
            f"starting with a letter or digit, max 64 characters")
    return value


# ---------------------------------------------------------------------------
# The one resource
# ---------------------------------------------------------------------------
ORG_RESOURCE = "org"

# Where the organization's data lives.
ORG_ROOT = paths.data_root()


def org_dir() -> Path:
    return ORG_ROOT / "org"


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------
_IAM_SCHEMA = """
CREATE TABLE IF NOT EXISTS principals (
    name            TEXT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK(kind IN ('user','service')),
    active          INTEGER NOT NULL DEFAULT 1,
    role            TEXT NOT NULL DEFAULT 'operator',
    password_hash   TEXT,
    password_set_at REAL,
    must_change     INTEGER NOT NULL DEFAULT 0,
    totp_secret     TEXT,
    totp_enrolled_at REAL,
    created_at      REAL NOT NULL,
    created_by      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    prefix     TEXT PRIMARY KEY,
    principal  TEXT NOT NULL,
    key_hash   TEXT NOT NULL,
    created_at REAL NOT NULL,
    created_by TEXT NOT NULL,
    expires_at REAL,
    revoked_at REAL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    principal TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at   REAL,
    PRIMARY KEY (principal, code_hash)
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- WebAuthn/passkey credentials. One row per registered device, not one
-- column on principals (like api_keys, not like totp_secret): a real person
-- has a phone AND a laptop. Only the STABLE registration record lives here
-- (written once, by root, after agenti-authd has cryptographically verified
-- the attestation — see passkey_commit()/webauthn_register_action() below).
-- x/y are the raw P-256 coordinates, base64url TEXT — iam.py never decodes
-- them to bytes itself; only webauthn_lite.py (imported by authd, not by
-- this module) does that. The MUTABLE per-login state (the replay-defeating
-- signature counter) deliberately does NOT live here — see passkey_state in
-- _RUNTIME_SCHEMA for why.
CREATE TABLE IF NOT EXISTS passkeys (
    credential_id TEXT PRIMARY KEY,
    principal     TEXT NOT NULL,
    alg           TEXT NOT NULL,
    pubkey_x      TEXT NOT NULL,
    pubkey_y      TEXT NOT NULL,
    name          TEXT,
    created_at    REAL NOT NULL,
    created_by    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_keys_principal   ON api_keys(principal);
CREATE INDEX IF NOT EXISTS idx_passkeys_principal ON passkeys(principal);
"""

_RUNTIME_SCHEMA = """
-- The first-run setup code (first_run_setup below): its hash only, and how
-- many wrong tries it has had. One row at most; gone once an admin can sign in.
CREATE TABLE IF NOT EXISTS setup_code (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    code_hash    TEXT NOT NULL,
    created_at   REAL NOT NULL,
    failures     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    principal    TEXT NOT NULL,
    csrf         TEXT NOT NULL,
    created_at   REAL NOT NULL,
    expires_at   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    revoked_at   REAL,
    pending_totp INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS login_attempts (
    principal    TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL DEFAULT 0,
    locked_until REAL,
    last_failure REAL
);
CREATE TABLE IF NOT EXISTS login_attempts_addr (
    addr         TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL DEFAULT 0,
    locked_until REAL,
    last_failure REAL
);
CREATE TABLE IF NOT EXISTS recovery_used (
    principal TEXT NOT NULL,
    code_id   INTEGER NOT NULL,
    used_at   REAL NOT NULL,
    PRIMARY KEY (principal, code_id)
);
CREATE TABLE IF NOT EXISTS totp_used (
    principal TEXT NOT NULL,
    counter   INTEGER NOT NULL,
    used_at   REAL NOT NULL,
    PRIMARY KEY (principal, counter)
);
CREATE TABLE IF NOT EXISTS enrolment_tokens (
    token_hash TEXT PRIMARY KEY,
    principal  TEXT NOT NULL,
    created_at REAL NOT NULL,
    created_by TEXT,
    expires_at REAL NOT NULL,
    used_at    REAL
);
-- Same shape as enrolment_tokens, for the opposite case: an ALREADY-enrolled
-- account whose admin has chosen the "send a one-time link" mode of
-- reset_principal_password rather than typing a value directly (see
-- mint_password_reset_link's own docstring for why minting this is safe
-- here but _refuse_if_enrolled forbids the identical shape for an
-- enrollment token). Resets ONLY the password when consumed — 2FA/passkeys
-- are a deliberately separate action, reset_principal_mfa.
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    token_hash TEXT PRIMARY KEY,
    principal  TEXT NOT NULL,
    created_at REAL NOT NULL,
    created_by TEXT,
    expires_at REAL NOT NULL,
    used_at    REAL
);
CREATE TABLE IF NOT EXISTS action_grants (
    id          TEXT PRIMARY KEY,
    principal   TEXT NOT NULL,
    action_hash TEXT NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    used_at     REAL
);
-- WebAuthn ceremony challenges. Same single-use/short-TTL shape as
-- enrolment_tokens/action_grants above: only the HASH of the challenge is
-- stored, never the challenge itself. `principal` is set for a registration
-- challenge (bound to the account that's mid-ceremony) and NULL for a login
-- challenge (unknown until the assertion names a credential_id).
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    challenge_hash TEXT PRIMARY KEY,
    principal      TEXT,
    purpose        TEXT NOT NULL,
    created_at     REAL NOT NULL,
    expires_at     REAL NOT NULL,
    used_at        REAL
);
-- The MUTABLE half of a passkey: the signature counter and last-used time.
-- Lives here, not in iam.db's passkeys table, specifically so agenti-authd
-- can update it on every successful login WITHOUT iam.db write access,
-- which it must never have. Exactly the same split as totp_used below —
-- the stable secret/credential is root-owned; the per-login replay state
-- is authd-owned.
CREATE TABLE IF NOT EXISTS passkey_state (
    credential_id TEXT PRIMARY KEY,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    last_used_at  REAL
);
CREATE TABLE IF NOT EXISTS key_usage (
    prefix    TEXT PRIMARY KEY,
    last_used REAL NOT NULL,
    uses      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS authz_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    principal  TEXT,
    permission TEXT,
    resource   TEXT,
    decision   TEXT NOT NULL,
    reason     TEXT,
    via        TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_principal ON sessions(principal);
CREATE INDEX IF NOT EXISTS idx_authz_ts           ON authz_log(ts);
"""


def _connect(path: Path, *, readonly: bool, wal: bool) -> sqlite3.Connection:
    if readonly:
        # mode=ro, and deliberately NOT immutable=1. immutable would let SQLite
        # assume the file never changes and cache accordingly — which means a
        # key revoked by the CLI would keep working in an already-open API
        # process. Revocation that does not take effect is worse than a little
        # extra I/O. Callers open read-only connections per request for the
        # same reason (see rbac.py).
        try:
            return sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        except sqlite3.OperationalError as e:
            raise IAMError(
                f"cannot open the identity store at {path} ({e}).\n"
                f"If this is a fresh install, set it up:\n"
                f"  sudo agenti setup")
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    # WAL only where the SAME account both reads and writes (runtime.db).
    # iam.db is written by root and read by agenti-api, and a WAL reader must
    # be able to read -wal/-shm next to the database — files root would own.
    # Rollback journaling keeps iam.db a single self-contained file that any
    # reader with read access to it can open, with no sidecar permissions to
    # get wrong.
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _check_schema(conn: sqlite3.Connection, *, writable: bool) -> None:
    """Fresh installs only (operator decision 4, audit run 1): an identity
    store from before the two-role model (schema v1: custom roles, groups and
    bindings) is refused, never migrated. The old migration turned unbound
    and deny-bound accounts into operators and kept deny-overridden admins
    as admins (F34)."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(principals)")}
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if (cols and "role" not in cols) or "bindings" in tables:
        raise IAMError(
            "this identity store is from an older Agenti (schema v1: custom roles and "
            "bindings) and is not migrated: Agenti supports fresh installs only. Move it "
            "aside and start a new one:\n"
            f"  sudo mv {IAM_DB_PATH} {IAM_DB_PATH}.v1\n"
            "  sudo agenti setup")
    if writable and conn.execute("SELECT 1 FROM schema_meta").fetchone() is None:
        conn.execute("INSERT INTO schema_meta(version) VALUES (?)", (SCHEMA_VERSION,))
        conn.commit()


def open_iam(*, readonly: bool = True, path: Path | None = None) -> sqlite3.Connection:
    """Read-only by default: agenti-authd is the common caller and must never
    be able to widen anyone's authority. The root CLI passes readonly=False."""
    conn = _connect(path or IAM_DB_PATH, readonly=readonly, wal=False)
    conn.row_factory = sqlite3.Row
    try:
        _check_schema(conn, writable=False)     # before any CREATE touches an old store
    except IAMError:
        conn.close()
        raise
    if not readonly:
        conn.executescript(_IAM_SCHEMA)
        _check_schema(conn, writable=True)      # stamps a fresh store's version
    return conn


def _runtime_files_check(path: Path) -> os.stat_result:
    """The folder holding runtime.db belongs to agenti-authd. Root opening it
    must not follow a link authd planted there (runtime.db -> /etc/shadow,
    audit run 1, F18): the folder and every SQLite file in it must be the real
    thing. Returns the folder's stat (its owner is whom root opens it as)."""
    try:
        dst = os.lstat(path.parent)
    except FileNotFoundError:
        raise IAMError(f"the runtime store's folder {path.parent} does not exist. It is "
                       f"created at install; recreate it with: sudo dpkg-reconfigure agenti")
    if not stat.S_ISDIR(dst.st_mode):
        raise IAMError(f"refusing to open the runtime store: {path.parent} is not a plain "
                       f"folder (a link?). Move it aside first")
    for suffix in ("", "-wal", "-shm", "-journal"):
        f = Path(f"{path}{suffix}")
        try:
            st = os.lstat(f)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise IAMError(f"refusing to open the runtime store: {f} is not a plain file "
                           f"(a link?), so root will not touch it. Move it aside first")
    return dst


@contextlib.contextmanager
def _as_owner_of(dst: os.stat_result):
    """Root works on runtime.db as the folder's owner, so even a link swapped
    in after the check above opens nothing that account could not already."""
    if os.geteuid() != 0 or dst.st_uid == 0:
        yield
        return
    groups = os.getgroups()
    os.setgroups([dst.st_gid])
    os.setegid(dst.st_gid)
    os.seteuid(dst.st_uid)
    try:
        yield
    finally:
        os.seteuid(0)
        os.setegid(0)
        os.setgroups(groups)


def open_runtime(path: Path | None = None) -> sqlite3.Connection:
    path = path or RUNTIME_DB_PATH
    dst = _runtime_files_check(path) if path.parent.exists() else None
    # SQLite opens the database, -wal and -shm during the first transaction
    # and keeps them open for the connection's life, so this window covers
    # every file it touches.
    with _as_owner_of(dst) if dst else contextlib.nullcontext():
        conn = _connect(path, readonly=False, wal=True)
        conn.row_factory = sqlite3.Row
        conn.executescript(_RUNTIME_SCHEMA)
        conn.commit()
    return conn


# ---------------------------------------------------------------------------
# Credentials
#
# Two different hashes on purpose, because the two secrets are different kinds
# of thing:
#   - API keys are 256 bits of CSPRNG output. There is no dictionary to slow
#     down, so a KDF buys nothing; plain SHA-256 is correct and fast.
#   - Passwords are human-chosen and low-entropy. They get scrypt (stdlib —
#     no third-party dependency for the most security-sensitive primitive here)
#     with per-user salt and deliberately expensive parameters.
# ---------------------------------------------------------------------------
KEY_PREFIX_LEN = 8
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
# scrypt needs 128 * N * r bytes = exactly 32 MiB at these parameters, and
# OpenSSL's DEFAULT maxmem is also 32 MiB — so the call fails with an opaque
# "[digital envelope routines] memory limit exceeded" unless maxmem is raised
# explicitly. The headroom keeps a future parameter bump from hitting the same
# wall.
_SCRYPT_MAXMEM = 96 * 1024 * 1024


def hash_key(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def generate_key() -> tuple[str, str, str]:
    """Returns (full_key, prefix, key_hash). The full key is shown to the
    operator exactly once and never stored; only the hash and the prefix
    persist, so a key is identifiable in `list-keys` without being recoverable."""
    prefix = secrets.token_hex(KEY_PREFIX_LEN // 2)
    secret = secrets.token_urlsafe(32)
    return f"agk_{prefix}_{secret}", prefix, hash_key(secret)


def split_key(presented: str) -> tuple[str, str] | None:
    """agk_<prefix>_<secret> → (prefix, secret). None if malformed — callers
    must treat that as an authentication failure, never as an error to report
    in detail (it would confirm key-format details to an unauthenticated
    caller)."""
    parts = (presented or "").split("_", 2)
    if len(parts) != 3 or parts[0] != "agk" or not parts[1] or not parts[2]:
        return None
    return parts[1], parts[2]


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R,
                        p=_SCRYPT_P, dklen=32, maxmem=_SCRYPT_MAXMEM)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


# A fixed scrypt hash (of a public dummy string, with the same parameters as
# hash_password), spent by verify_login()'s missing-principal branch so it
# costs exactly the same ONE scrypt call as the real-principal-wrong-password
# branch. A constant, not computed per process: the CLI is a fresh process
# every call, where computing it would cost a second scrypt and make a
# nonexistent name answer measurably slower (an enumeration oracle).
_DUMMY_PASSWORD_HASH = ("scrypt$32768$8$1$4CSq90wCACi/MH6p63iVGg==$"
                        "LszmsRAWksWFuCwEsm671ujTlY88Qi6yJCcP9a9AmFE=")


def _dummy_password_hash() -> str:
    return _DUMMY_PASSWORD_HASH


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        algo, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64),
                            n=int(n), r=int(r), p=int(p),
                            dklen=len(base64.b64decode(dk_b64)), maxmem=_SCRYPT_MAXMEM)
        return secrets.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# TOTP (RFC 6238) and recovery codes
#
# Implemented against the standard library rather than a dependency, for one
# decisive reason: RFC 6238 publishes official test vectors, so this can be
# PROVEN correct (see shared/test_iam.py) instead of trusted. "Don't roll your
# own crypto" is about designing primitives; HOTP is a documented truncation of
# an HMAC the stdlib already provides, and a wrong implementation fails the
# vectors loudly rather than silently weakening anything.
# ---------------------------------------------------------------------------
TOTP_STEP_S = 30
TOTP_DIGITS = 6
# One step of drift tolerated either way. Larger windows are a real weakening:
# each extra step is another 30 seconds in which a shoulder-surfed or phished
# code still works.
TOTP_WINDOW = 1
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_RE = re.compile(r"[0-9a-f]{5}-[0-9a-f]{5}")


def _hotp(key: bytes, counter: int, digits: int = TOTP_DIGITS,
          algo: str = "sha1") -> str:
    """RFC 4226 HOTP. sha1 is not a weakness here: HMAC-SHA1 is unbroken, and it
    is what every authenticator app implements."""
    mac = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp_generate_secret() -> str:
    """160 bits, the RFC 4226 recommended length, base32 for authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_uri(secret: str, principal: str, issuer: str = "Agenti") -> str:
    """The otpauth:// URI an authenticator app consumes. Returned as text so the
    GUI renders the QR code CLIENT-side — no server-side QR dependency, and the
    secret never has to be turned into an image on disk."""
    from urllib.parse import quote
    label = quote(f"{issuer}:{principal}")
    return (f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_S}")


def totp_code(secret: str, at: float | None = None,
              digits: int = TOTP_DIGITS, step: int = TOTP_STEP_S,
              algo: str = "sha1") -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    return _hotp(key, int((time.time() if at is None else at) // step), digits, algo)


def totp_verify(secret: str, code: str, at: float | None = None) -> int | None:
    """Returns the matched time-step counter, or None.

    Returning the COUNTER rather than a bool is what makes replay protection
    possible: the caller records it and refuses that counter again, so a code
    observed in transit cannot be reused inside its remaining validity window.
    A bool would quietly make that impossible."""
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != TOTP_DIGITS:
        return None
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    now = int((time.time() if at is None else at) // TOTP_STEP_S)
    for drift in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        if secrets.compare_digest(_hotp(key, now + drift), code):
            return now + drift
    return None


def generate_recovery_codes(n: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Shown once at enrollment. Grouped with a dash purely so a human can read
    one off a printout without losing their place."""
    out = []
    for _ in range(n):
        raw = secrets.token_hex(5)
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Decision:
    """The result of one permission check, with enough detail to EXPLAIN it.

    `agenti admin whoami-can` prints this verbatim. An authorization system
    nobody can debug is one people work around, so "why" is part of the
    return value, not something to reconstruct from logs afterwards."""
    allowed: bool
    principal: str
    permission: str
    resource: str
    reason: str
    matched: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "allowed": self.allowed, "principal": self.principal,
            "permission": self.permission, "resource": self.resource,
            "reason": self.reason, "matched": list(self.matched),
        }


def check(conn: sqlite3.Connection, principal: str, permission: str,
          resource: str) -> Decision:
    """The single authorization entry point. Fails closed at every step."""
    if permission not in PERMISSIONS:
        return Decision(False, principal, permission, resource,
                        f"unknown permission {permission!r} — not in the catalog "
                        f"(this is a bug in the caller, not a policy decision)")
    row = conn.execute("SELECT active, role FROM principals WHERE name=?",
                       (principal,)).fetchone()
    if row is None:
        return Decision(False, principal, permission, resource,
                        f"no user named {principal!r}")
    if not row["active"]:
        return Decision(False, principal, permission, resource,
                        f"user {principal!r} is disabled")
    role = row["role"]
    if permission in BUILTIN_ROLES.get(role, ()):
        return Decision(True, principal, permission, resource,
                        f"granted by role {role!r}", (f"role={role!r}",))
    return Decision(False, principal, permission, resource,
                    f"role {role!r} does not include {permission!r}",
                    (f"role={role!r}",))


def context_text_sha256(text: str) -> str:
    """The hash an 'edit-context' grant is bound to: SHA-256 of the text
    exactly as context_store will store it (CRLF and a lone CR folded to LF). The API
    computes the same value before asking for approval; the root CLI computes
    it again from the file it was handed — they must agree or nothing is
    saved. Pinned against context_store in test_context_store.py."""
    return hashlib.sha256(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")).hexdigest()


# The web tier's own account. Every call it makes reaches iam.py with this as
# --actor (the CLI passes $SUDO_USER, set by sudo itself, not by the caller).
API_ACCOUNT = os.environ.get("AGENTI_API_USER", "agenti-api")


def _consume_admin_grant(conn, runtime, grant_id: str, action: dict, resource: str, *,
                         perm: str = "iam:manage", named: bool = False,
                         nothing: str = "Nothing was changed.") -> str:
    """Spends a single-use grant for exactly `action`, then re-checks, fresh,
    that its approver holds `perm` on `resource` (invariant 9). Returns the
    approver."""
    approver = consume_action_grant(runtime, grant_id, action)
    if not check(conn, approver, perm, resource).allowed:
        if perm != "iam:manage":
            who = f"does not hold {perm}"
        else:
            who = f"does not hold iam:manage on {resource}" if named else "is not an admin"
        raise IAMError(f"{approver!r} approved this but {who} — refusing. {nothing}")
    return approver


def web_approve_create_user(conn, runtime, action: dict, grant_id: str) -> str:
    """Consumes a 'create-user' grant for exactly `action` (name, kind and
    role, rebuilt by the CLI from its own arguments) and re-checks, fresh,
    that the approver holds iam:manage. Returns the approver, who is recorded
    as the account's creator (operator decision 2026-10-22: creating an
    account from the web needs a fresh re-authentication every time)."""
    if action.get("op") != "create-user":
        raise IAMError("not a create-user action")
    return _consume_admin_grant(conn, runtime, grant_id, action, action["resource"],
                                nothing="No account was created.")


# What each engagement grant's approver must hold, re-checked fresh when the
# root CLI spends it. Rejecting or withdrawing a pending change lifts the
# restrictions it put on runs, so those need a grant too (invariant 9).
ENGAGEMENT_GRANT_PERMS = {
    "engagement-set": "engagement:manage",
    "engagement-approve": "engagement:approve",
    "engagement-approve-pending": "engagement:approve",
    "engagement-reject-pending": "engagement:approve",
    "engagement-withdraw-pending": "engagement:manage",
}


def web_approve_engagement(conn, runtime, action: dict, grant_id: str) -> str:
    """Consumes an engagement grant for exactly `action` (the CLI rebuilds it:
    the SHA-256 of the change it received, or the digest the approver
    reviewed — the record's, or the pending change's) and re-checks, fresh,
    that the approver holds the permission ENGAGEMENT_GRANT_PERMS names.
    Returns the approver, who is recorded as the author or approver (audit
    run 1, F13)."""
    perm = ENGAGEMENT_GRANT_PERMS.get(action.get("op"))
    if perm is None:
        raise IAMError("not an engagement action")
    return _consume_admin_grant(conn, runtime, grant_id, action, action["resource"], perm=perm,
                                nothing="The engagement was not changed.")


def web_approve_context_edit(conn, runtime, action: dict, grant_id: str) -> str:
    """Consumes an 'edit-context' grant for exactly `action` (the CLI rebuilds
    it from its own arguments) and re-checks, fresh, that the approver holds
    iam:manage on the action's resource. Returns the approver; writing the
    file is context_store's job."""
    if action.get("op") != "edit-context":
        raise IAMError("not an edit-context action")
    return _consume_admin_grant(conn, runtime, grant_id, action, action["resource"], named=True)


def web_approve_agent_build(conn, runtime, action: dict, grant_id: str) -> str:
    """Consumes a 'build-agent' or 'remove-agent' grant for exactly `action`
    (the CLI rebuilds it — for a build, from the SHA-256 of the spec it was
    handed) and re-checks, fresh, that the approver holds iam:manage. Returns
    the approver; agent_builder.py does the work."""
    if action.get("op") not in ("build-agent", "remove-agent", "update-agent", "edit-catalog"):
        raise IAMError("not an agent build/update/remove or catalog-edit action")
    if action.get("resource") != ORG_RESOURCE:
        raise IAMError("building or removing an agent is an organization-wide action")
    return _consume_admin_grant(conn, runtime, grant_id, action, action["resource"])


def web_approve_vault_enable(conn, runtime, size: str, grant_id: str) -> str:
    """Consumes a 'vault-enable' grant for exactly this container size and
    re-checks, fresh, that the approver is an admin (decision 6, audit run 1).
    Returns the approver; vault.sh does the work."""
    action = {"op": "vault-enable", "size": size, "resource": ORG_RESOURCE}
    return _consume_admin_grant(conn, runtime, grant_id, action, ORG_RESOURCE)


KEYS_OPS = ("keys-unlock", "keys-seal")


def web_approve_keys(conn, runtime, op: str, grant_id: str) -> str:
    """Consumes a 'keys-unlock' or 'keys-seal' grant (Settings → Platform →
    API key encryption) and re-checks, fresh, that the approver is an admin.
    Unlocking restores the runs' ability to start, so it is behind a grant
    like every other restoration of authority (invariant 9). Returns the
    approver; keystore.py does the work, the passphrase never comes here."""
    if op not in KEYS_OPS:
        raise IAMError(f"not a key-encryption action: {op!r}")
    action = {"op": op, "resource": ORG_RESOURCE}
    return _consume_admin_grant(conn, runtime, grant_id, action, ORG_RESOURCE)


def web_approve_api_key(conn, runtime, sha256: str, grant_id: str) -> str:
    """Consumes a 'set-api-key' grant for exactly this key (its SHA-256: the
    key itself never reaches authd) and re-checks, fresh, that the approver is
    an admin. Returns the approver; set-secret.sh writes the key."""
    action = {"op": "set-api-key", "sha256": sha256, "resource": ORG_RESOURCE}
    return _consume_admin_grant(conn, runtime, grant_id, action, ORG_RESOURCE, nothing="No key was saved.")


# ---------------------------------------------------------------------------
# First-run setup from the browser (operator decision 2026-10-26: a one-time
# setup code). Until an admin can sign in, whoever opens the GUI could claim
# the organization, so the setup page asks for a code only someone at the
# host's terminal can read (sudo agenti setup-code). agenti-authd checks the
# code against its hash in runtime.db and mints an ordinary single-use grant
# for exactly one name; the root CLI spends it to create that admin, with an
# enrollment link the page then uses for the password and 2FA. The plaintext
# stays in a root-only file so the terminal can show it again; it is deleted,
# with the hash, the moment an admin can sign in.
# ---------------------------------------------------------------------------
SETUP_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O, 1/I: read off a screen
SETUP_CODE_GROUPS = 4                                       # XXXX-XXXX-XXXX-XXXX, 80 bits
SETUP_CODE_MAX_FAILURES = 20                                # then it is burned
SETUP_ACTOR = "setup-code"                                  # the "approver" of the first admin


def setup_code_file() -> Path:
    return paths.state() / "setup-code"


def setup_needed(conn) -> bool:
    """True until some active admin can sign in (has a password or a
    passkey). An admin an earlier attempt left without a credential does not
    count, so a setup abandoned halfway can be finished."""
    row = conn.execute(
        "SELECT 1 FROM principals p WHERE p.kind='user' AND p.active=1 AND p.role='admin'"
        " AND (p.password_hash IS NOT NULL"
        "      OR EXISTS (SELECT 1 FROM passkeys k WHERE k.principal = p.name)) LIMIT 1").fetchone()
    return row is None


def setup_action(principal: str) -> dict:
    return {"op": "setup-first-admin", "principal": principal, "resource": ORG_RESOURCE}


def normalize_setup_code(code: str) -> str:
    return re.sub(r"[\s-]", "", code or "").upper()


def _hash_setup_code(code: str) -> str:
    return hashlib.sha256(f"agenti-setup:{normalize_setup_code(code)}".encode()).hexdigest()


def read_setup_code() -> str | None:
    """Root only: the code as last issued, or None."""
    try:
        return setup_code_file().read_text().strip() or None
    except FileNotFoundError:
        return None


def issue_setup_code(runtime, *, renew: bool = False) -> str:
    """Root only. Returns the current code, making one if there is none (or
    always, with renew). The plaintext goes to a 0600 root file; runtime.db
    keeps only its hash, which is all agenti-authd ever sees."""
    code = None if renew else read_setup_code()
    row = runtime.execute("SELECT code_hash FROM setup_code WHERE id=1").fetchone()
    if code and row is not None and secrets.compare_digest(row["code_hash"], _hash_setup_code(code)):
        return code
    raw = "".join(secrets.choice(SETUP_CODE_ALPHABET) for _ in range(4 * SETUP_CODE_GROUPS))
    code = "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))
    f = setup_code_file()
    tmp = f.with_name(f".setup-code.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(code + "\n")
    os.replace(tmp, f)
    runtime.execute("INSERT OR REPLACE INTO setup_code(id, code_hash, created_at, failures)"
                    " VALUES (1,?,?,0)", (_hash_setup_code(code), time.time()))
    runtime.commit()
    return code


def clear_setup_code(runtime) -> None:
    runtime.execute("DELETE FROM setup_code")
    runtime.commit()
    with contextlib.suppress(FileNotFoundError):
        setup_code_file().unlink()


def check_setup_code(runtime, code: str) -> bool:
    """agenti-authd: is this the current setup code? A wrong one counts
    against it; after SETUP_CODE_MAX_FAILURES the code is burned and the
    terminal must issue a new one. Raises IAMError when there is no code."""
    row = runtime.execute("SELECT code_hash, failures FROM setup_code WHERE id=1").fetchone()
    if row is None:
        raise IAMError("there is no setup code right now (too many wrong tries, or it was never "
                       "made). On the Agenti machine run:  sudo agenti setup-code --new")
    if secrets.compare_digest(row["code_hash"], _hash_setup_code(code)):
        return True
    if row["failures"] + 1 >= SETUP_CODE_MAX_FAILURES:
        runtime.execute("DELETE FROM setup_code")
    else:
        runtime.execute("UPDATE setup_code SET failures = failures + 1 WHERE id=1")
    runtime.commit()
    return False


def setup_first_admin(conn, runtime, name: str, grant_id: str) -> str:
    """Root CLI: spend a 'setup-first-admin' grant for exactly `name`, make
    that admin (or finish the same one an abandoned attempt left without a
    credential) and return its one-time enrollment token."""
    consume_action_grant(runtime, grant_id, setup_action(name))
    if not setup_needed(conn):
        raise IAMError("setup is already done: an admin can sign in. Nothing was created. "
                       "New accounts are made by an admin in Settings → Users.")
    row = conn.execute("SELECT role, kind, active FROM principals WHERE name=?", (name,)).fetchone()
    if row is None:
        add_principal(conn, name, "user", SETUP_ACTOR, role="admin")
    elif not (row["role"] == "admin" and row["kind"] == "user" and row["active"]):
        raise IAMError(f"{name!r} already exists and is not an unfinished admin. Pick another name.")
    runtime.execute("DELETE FROM enrolment_tokens WHERE principal=? AND used_at IS NULL", (name,))
    runtime.commit()
    return mint_enrolment_token(runtime, conn, name, SETUP_ACTOR)


def web_approve_exploit_action(conn, runtime, action: dict, grant_id: str) -> str:
    """Consumes an 'action-approve' or 'action-reject' grant for exactly
    `action`. Deliberately
    NOT iam:manage — approving a live module is an operator deciding on their
    own run; the fresh re-authentication is what raises the bar.
    Returns the approver; shared/agenti writes the approval record."""
    if action.get("op") not in ("action-approve", "action-reject"):
        raise IAMError("not an action-approve/action-reject action")
    if action.get("resource") != ORG_RESOURCE:
        raise IAMError("an exploit approval is bound to the organization's engagement")
    approver = _consume_admin_grant(conn, runtime, grant_id, action, action["resource"], perm="agent:chat")
    if approver != action.get("owner"):
        raise IAMError(f"{approver!r} approved this, but the run belongs to "
                       f"{action.get('owner')!r}: only the operator whose run proposed an "
                       f"action may decide it. Nothing was changed.")
    return approver


def effective_role_name(conn: sqlite3.Connection, principal: str,
                        resource: str = ORG_RESOURCE) -> str | None:
    """The role this principal holds, or None if they have no account."""
    row = conn.execute("SELECT role FROM principals WHERE name=? AND active=1",
                       (principal,)).fetchone()
    return row["role"] if row else None


def _is_admin(conn: sqlite3.Connection, name: str) -> bool:
    return effective_role_name(conn, name) == "admin"


def dashboard_access(conn: sqlite3.Connection, viewer: str, target: str) -> dict:
    """May `viewer` see `target`'s dashboard (their runs, history and kept
    files), and stop / mark-complete / delete there? Runs are private to the
    user who launched them, so the answer is no except:

      - yourself, always;
      - an admin -> any operator;
      - nobody -> an admin's dashboard (it is private to them).

    Returns {"allowed", "reason"}."""
    out = {"allowed": False, "reason": ""}
    if viewer == target:
        return {**out, "allowed": True, "reason": "your own dashboard"}
    if conn.execute("SELECT 1 FROM principals WHERE name=? AND active=1",
                    (viewer,)).fetchone() is None:
        return {**out, "reason": f"{viewer!r} is not an active user"}
    if conn.execute("SELECT 1 FROM principals WHERE name=?", (target,)).fetchone() is None:
        return {**out, "reason": f"no user named {target!r}"}
    if _is_admin(conn, target):
        return {**out, "reason": "an admin's dashboard is private to them"}
    if _is_admin(conn, viewer):
        return {**out, "allowed": True, "reason": "admin"}
    return {**out, "reason": "runs are private to the user who launched them — only an "
                             "admin may open someone else's dashboard"}


def log_decision(runtime: sqlite3.Connection, d: Decision, via: str,
                 ts: float | None = None) -> None:
    """Append one row per authorization decision. Deliberately records DENIES
    as well as allows: a burst of denials is the signal that someone is probing
    or that a binding is wrong, and it is invisible if only successes are kept."""
    try:
        runtime.execute(
            "INSERT INTO authz_log(ts, principal, permission, resource, decision, reason, via)"
            " VALUES (?,?,?,?,?,?,?)",
            (time.time() if ts is None else ts, d.principal, d.permission, d.resource,
             "allow" if d.allowed else "deny", d.reason, via))
        runtime.commit()
    except sqlite3.Error:
        # Audit logging must never fail a request open OR closed: the decision
        # already happened, and losing one row beats a 500.
        pass


# ---------------------------------------------------------------------------
# Key authentication
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AuthResult:
    principal: str | None
    reason: str = ""
    prefix: str | None = None

    @property
    def ok(self) -> bool:
        return self.principal is not None


def authenticate_key(conn: sqlite3.Connection, presented: str) -> AuthResult:
    """Constant-time comparison, and a DELIBERATELY UNIFORM failure reason for
    every rejection path (unknown prefix, wrong secret, revoked, expired,
    disabled principal). The caller turns this into one 401 with one message —
    distinguishing "no such key" from "wrong secret" would let an
    unauthenticated caller enumerate valid prefixes."""
    generic = "invalid or expired credentials"
    parts = split_key(presented)
    if parts is None:
        return AuthResult(None, generic)
    prefix, secret = parts
    row = conn.execute("SELECT * FROM api_keys WHERE prefix = ?", (prefix,)).fetchone()
    if row is None:
        # Still hash, so a missing prefix costs the same time as a wrong secret.
        hash_key(secret)
        return AuthResult(None, generic)
    if not secrets.compare_digest(hash_key(secret), row["key_hash"]):
        return AuthResult(None, generic)
    if row["revoked_at"]:
        return AuthResult(None, generic, prefix)
    if row["expires_at"] and row["expires_at"] < time.time():
        return AuthResult(None, generic, prefix)
    p = conn.execute("SELECT active FROM principals WHERE name = ?",
                     (row["principal"],)).fetchone()
    if p is None or not p["active"]:
        return AuthResult(None, generic, prefix)
    return AuthResult(row["principal"], "ok", prefix)


def record_key_use(runtime: sqlite3.Connection, prefix: str) -> None:
    """Written to runtime.db, not iam.db — the API cannot write the identity
    store, which is the point of the split. Stale last-used data is a far
    smaller problem than an API process that can edit its own permissions."""
    try:
        runtime.execute(
            "INSERT INTO key_usage(prefix, last_used, uses) VALUES (?,?,1) "
            "ON CONFLICT(prefix) DO UPDATE SET last_used=excluded.last_used, uses=uses+1",
            (prefix, time.time()))
        runtime.commit()
    except sqlite3.Error:
        pass


# ---------------------------------------------------------------------------
# Password / TOTP verification and lockout.
#
# These read iam.db (credentials) and write runtime.db (attempt counters, TOTP
# replay records) — the split from this module's docstring, in practice: the
# API can CHECK a credential and can record that someone tried, and it cannot
# change what the credential is.
# ---------------------------------------------------------------------------
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 15 * 60

# Per-SOURCE-ADDRESS throttling, separate from the per-principal lockout above
# and looser. The per-principal lockout stops guessing one account's password;
# this one stops spreading attempts ACROSS accounts from one machine (which
# the per-account counter cannot see, and which could otherwise lock out any
# account whose name is known). Higher threshold: several people can share an
# address (NAT, a shared machine).
ADDR_LOCKOUT_THRESHOLD = 20
ADDR_LOCKOUT_SECONDS = 10 * 60
ADDR_LOCKED_REASON = "too many failed attempts from this address — try again later"


def _addr_state(runtime, addr: str) -> tuple[int, float]:
    row = runtime.execute(
        "SELECT failures, locked_until FROM login_attempts_addr WHERE addr=?",
        (addr,)).fetchone()
    if row is None:
        return 0, 0.0
    return row["failures"], (row["locked_until"] or 0.0)


def address_locked(runtime, addr: str) -> float:
    """Seconds remaining before this address may try again, or 0."""
    if not addr:
        return 0.0
    _, locked_until = _addr_state(runtime, addr)
    remaining = (locked_until or 0.0) - time.time()
    return remaining if remaining > 0 else 0.0


@contextlib.contextmanager
def _write_txn(runtime):
    """One write transaction taken BEFORE the read it depends on (BEGIN
    IMMEDIATE), so two requests cannot both read the same old value."""
    if runtime.in_transaction:
        runtime.commit()
    runtime.execute("BEGIN IMMEDIATE")
    try:
        yield
        runtime.commit()
    except BaseException:
        runtime.rollback()
        raise


def _reserve_attempt(runtime, table: str, col: str, key: str,
                     threshold: int, seconds: float) -> float:
    """Count this attempt BEFORE it is checked, and return how long the key is
    still locked (0 = go ahead). Counting after the check let thirty parallel
    guesses all be checked before the fifth one's lock landed (audit run 2).
    The window resets after `seconds` with no attempt: a counter that only
    ever grows turns into a permanent lock after a long-forgotten streak
    (2026-09-20 audit), so five fresh attempts per window, never one."""
    if not key:
        return 0.0
    now = time.time()
    with _write_txn(runtime):
        row = runtime.execute(f"SELECT failures, locked_until, last_failure FROM {table} WHERE {col}=?",
                              (key,)).fetchone()
        if row is not None and (row["locked_until"] or 0.0) > now:
            return row["locked_until"] - now
        stale = row is None or not row["last_failure"] or (now - row["last_failure"]) > seconds
        failures = 1 if stale else (row["failures"] or 0) + 1
        runtime.execute(
            f"INSERT INTO {table}({col}, failures, locked_until, last_failure) VALUES (?,?,?,?)"
            f" ON CONFLICT({col}) DO UPDATE SET failures=excluded.failures,"
            f" locked_until=excluded.locked_until, last_failure=excluded.last_failure",
            (key, failures, now + seconds if failures >= threshold else None, now))
    # A lockout is worth an admin seeing (`agenti admin authz-log`), once,
    # on the attempt that reaches it.
    if table == "login_attempts" and failures == threshold:
        log_decision(runtime, Decision(False, key, "auth:login", "-",
                                       f"account locked for {LOCKOUT_SECONDS}s after {failures} failed attempts"),
                     "login", ts=now)
    return 0.0


def _release_attempt(runtime, table: str, col: str, key: str, threshold: int) -> None:
    """Give back the count a CORRECT password took while its second factor is
    still to come: otherwise four typos and then the right password would lock
    the account before the code could be entered. Only clearing the counters
    on a full sign-in stays the rule (audit run 1, F20)."""
    if not key:
        return
    with _write_txn(runtime):
        runtime.execute(
            f"UPDATE {table} SET failures=MAX(failures-1, 0),"
            f" locked_until=CASE WHEN failures-1 >= ? THEN locked_until ELSE NULL END WHERE {col}=?",
            (threshold, key))


def _reserve_principal(runtime, principal: str) -> float:
    return _reserve_attempt(runtime, "login_attempts", "principal", principal,
                            LOCKOUT_THRESHOLD, LOCKOUT_SECONDS)


def _reserve_address(runtime, addr: str) -> float:
    return _reserve_attempt(runtime, "login_attempts_addr", "addr", addr,
                            ADDR_LOCKOUT_THRESHOLD, ADDR_LOCKOUT_SECONDS)


def _reserve_both(runtime, principal: str, addr: str, locked_reason: str) -> "LoginResult | None":
    """Count this attempt against the address first (it must apply even to a
    name that does not exist), then the account; a refusal when either is
    locked, else None."""
    addr_wait = _reserve_address(runtime, addr)
    if addr_wait > 0:
        return LoginResult(None, reason=ADDR_LOCKED_REASON, retry_after=addr_wait)
    wait = _reserve_principal(runtime, principal)
    if wait > 0:
        return LoginResult(None, reason=locked_reason, retry_after=wait)
    return None


def _release_both(runtime, principal: str, addr: str) -> None:
    _release_attempt(runtime, "login_attempts", "principal", principal, LOCKOUT_THRESHOLD)
    _release_attempt(runtime, "login_attempts_addr", "addr", addr, ADDR_LOCKOUT_THRESHOLD)


def _clear_both(runtime, principal: str, addr: str) -> None:
    """A full sign-in clears both counters."""
    clear_failures(runtime, principal)
    clear_address_failures(runtime, addr)


def record_address_failure(runtime, addr: str) -> None:
    """Count one failed attempt from this address (the passkey login, which
    has no secret to guess, feeds only this counter)."""
    _reserve_address(runtime, addr)


def clear_address_failures(runtime, addr: str) -> None:
    """A successful login clears the address counter — otherwise a busy shared
    address accumulates unrelated typos until it locks itself out."""
    if not addr:
        return
    runtime.execute("DELETE FROM login_attempts_addr WHERE addr=?", (addr,))
    runtime.commit()


@dataclass(frozen=True)
class LoginResult:
    principal: str | None
    totp_required: bool = False
    must_change_password: bool = False
    reason: str = ""
    retry_after: float = 0.0

    @property
    def ok(self) -> bool:
        return self.principal is not None


def _lockout_state(runtime, principal: str) -> tuple[int, float]:
    row = runtime.execute(
        "SELECT failures, locked_until FROM login_attempts WHERE principal=?",
        (principal,)).fetchone()
    if row is None:
        return 0, 0.0
    return row["failures"], (row["locked_until"] or 0.0)


def clear_failures(runtime, principal: str) -> None:
    runtime.execute("DELETE FROM login_attempts WHERE principal=?", (principal,))
    runtime.commit()


def verify_login(conn, runtime, principal: str, password: str,
                 addr: str = "") -> LoginResult:
    """Step one of login. Returns totp_required when the principal is enrolled;
    the caller must NOT consider them authenticated until totp is verified too.

    Every failure path returns the SAME message. Saying "no such user" would let
    anyone enumerate valid principal names, and this service's principal names
    are client and staff names.

    `addr` is the caller's source address, throttled separately from the
    per-principal lockout (see ADDR_LOCKOUT_THRESHOLD). Empty means "not
    known", which disables the address check rather than inventing a bucket
    every caller shares — a single shared bucket would let one attacker lock
    out every login on the box."""
    generic = "invalid credentials"
    # Every attempt is COUNTED before it is checked (see _reserve_attempt),
    # even for a name that does not exist, so a real account under attack
    # looks like a made-up one; a success gives the count back.
    refused = _reserve_both(runtime, principal, addr,
                            "account temporarily locked after repeated failed attempts — try again later")
    if refused:
        return refused

    row = conn.execute(
        "SELECT name, active, password_hash, must_change, totp_secret"
        " FROM principals WHERE name=?", (principal,)).fetchone()
    if row is None or not row["active"] or not row["password_hash"]:
        # Spend the same ONE scrypt call a real verification below does, so a
        # missing principal is not distinguishable by response time. Must be
        # a FIXED precomputed hash, not hash_password() called fresh here —
        # that was two scrypt calls (this file's own past mistake; see
        # _dummy_password_hash()'s docstring).
        verify_password(password, _dummy_password_hash())
        return LoginResult(None, reason=generic)

    if not verify_password(password, row["password_hash"]):
        return LoginResult(None, reason=generic)

    # A correct password is only the whole sign-in when the account has no
    # second factor. Otherwise the failure counters stay as they are until the
    # second step passes too: clearing them here let someone holding the
    # password guess codes four at a time forever (audit run 1, F20).
    if row["totp_secret"]:
        _release_both(runtime, principal, addr)
        return LoginResult(principal, totp_required=True,
                           must_change_password=bool(row["must_change"]), reason="ok")
    if has_passkey(conn, principal):
        # A passkey is this account's second factor, so the password alone
        # is not a sign-in (audit run 1, F07): the passkey door is the way in.
        _release_both(runtime, principal, addr)
        return LoginResult(None, reason=PASSKEY_ACCOUNT_REASON)
    _clear_both(runtime, principal, addr)
    return LoginResult(principal, must_change_password=bool(row["must_change"]), reason="ok")


PASSKEY_ACCOUNT_REASON = ("this account's second factor is a passkey, so the password "
                          "alone is not enough — use your passkey instead (Sign in with a "
                          "passkey, or the passkey button in this dialog). Lost it? An admin "
                          "can reset your 2FA: Settings → Users.")


def verify_second_factor(conn, runtime, principal: str, code: str,
                         addr: str = "") -> LoginResult:
    """Step two: a TOTP code, or a single-use recovery code. A wrong code
    counts against the account and the caller's address, like a wrong
    password; only a right one clears them (F20).

    Replay protection is the reason totp_verify returns a counter: a code seen
    in transit is otherwise valid for the rest of its 30-second step, and
    re-using it would be indistinguishable from the real login."""
    generic = "invalid code"
    refused = _reserve_both(runtime, principal, addr, "account temporarily locked — try again later")
    if refused:
        return refused

    row = conn.execute("SELECT totp_secret FROM principals WHERE name=?",
                       (principal,)).fetchone()
    if row is None or not row["totp_secret"]:
        return LoginResult(None, reason=generic)

    counter = totp_verify(row["totp_secret"], code)
    if counter is not None:
        # The insert decides "already used": of two requests with one code,
        # only one row can be written (audit run 2).
        try:
            runtime.execute("INSERT INTO totp_used(principal, counter, used_at) VALUES (?,?,?)",
                            (principal, counter, time.time()))
        except sqlite3.IntegrityError:
            runtime.rollback()
            return LoginResult(None, reason="that code has already been used")
        # Old counters can never match again (the window has moved on), so
        # pruning keeps the table from growing without bound.
        runtime.execute("DELETE FROM totp_used WHERE used_at < ?", (time.time() - 3600,))
        runtime.commit()
        _clear_both(runtime, principal, addr)
        return LoginResult(principal, reason="ok")

    # Fall back to a recovery code. Single use: the "already used" marker lives
    # in runtime.db, so burning one never writes the identity store (authd
    # only reads iam.db). Wiping runtime.db would revive used codes, but that
    # also ends every session and is a visible, root-only act.
    # Only a code shaped like one (generate_recovery_codes) is tried: each
    # check is a slow password hash, and a mistyped 6-digit code would
    # otherwise cost one per unused code.
    if not RECOVERY_CODE_RE.fullmatch(code.strip().lower()):
        return LoginResult(None, reason=generic)
    used_ids = {r["code_id"] for r in runtime.execute(
        "SELECT code_id FROM recovery_used WHERE principal=?", (principal,))}
    for r in conn.execute(
            "SELECT rowid AS rid, code_hash FROM recovery_codes WHERE principal=?",
            (principal,)):
        if r["rid"] in used_ids:
            continue
        if verify_password(code.strip().lower(), r["code_hash"]):
            try:
                runtime.execute("INSERT INTO recovery_used(principal, code_id, used_at) VALUES (?,?,?)",
                                (principal, r["rid"], time.time()))
            except sqlite3.IntegrityError:
                runtime.rollback()
                return LoginResult(None, reason=generic)      # spent a moment ago by another request
            runtime.commit()
            _clear_both(runtime, principal, addr)
            return LoginResult(principal, reason="ok (recovery code consumed)")

    return LoginResult(None, reason=generic)


def reauthenticate_self(conn, runtime, name: str, current_password: str,
                        totp_code: str | None, addr: str = "") -> None:
    """Re-prove a principal's OWN current credential before a self-service
    identity change (`self password` / `self mfa-start` / `self mfa-confirm`
    in shared/agenti) or a web-tier action gated behind fresh proof of
    presence (every web grant). Raises IAMError on any failure.

    THIS is what makes it safe for the web tier to invoke these verbs at all:
    a compromised web tier or a hijacked session cookie holds neither the
    password nor a live TOTP code. It is the actual authorization mechanism
    for the whole 'self' verb family, not a formality on top of one.

    It always asks for the password, and the 2FA code when one is enrolled.

    Unlike the network-facing /auth/login endpoint, error messages here are
    specific rather than deliberately vague: by the time this runs, the
    caller is already an authenticated session asking about ITS OWN account,
    so there is no principal name to enumerate — they already know it."""
    row = conn.execute("SELECT totp_secret FROM principals WHERE name=?",
                       (name,)).fetchone()
    if row is None:
        raise IAMError(f"no user named {name!r}")
    result = verify_login(conn, runtime, name, current_password, addr=addr)
    if not result.ok:
        raise IAMError("current password is incorrect" if result.reason == "invalid credentials"
                       else result.reason)
    if not row["totp_secret"]:
        return
    if not totp_code:
        raise IAMError("this account has 2FA enrolled — a current code "
                       "(or a recovery code) is required too")
    code_result = verify_second_factor(conn, runtime, name, totp_code, addr=addr)
    if not code_result.ok:
        raise IAMError(code_result.reason or "invalid code")


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
def get_setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute("INSERT INTO settings(key, value) VALUES (?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
    conn.commit()


# ---------------------------------------------------------------------------
# Two-factor policy: is a second factor REQUIRED for this account?
#
# Default ON, platform-wide, with one narrower override — "2FA should be
# enforced at sign up, no exception unless stated otherwise in a security
# policy for the user." Resolution, most specific first:
#
#   1. a service principal never needs one (it authenticates with an API key
#      — there is no password to protect, and no human to hold a device);
#   2. `require-2fa:<principal>`  — an explicit per-account setting wins;
#   3. the platform policy `require-2fa`, which is ON unless set off.
#
# It is enforced in two places, and they answer different questions.
# consume_enrolment_token() refuses to finish a sign-up without a verified
# second factor — the "at sign up" half. agenti-authd then marks every
# password-only session `mfa_setup_required` (authd.op_authenticate), and
# the API refuses that session everything except the self-service MFA
# routes — the half that catches an account enrolled before the policy
# existed, or by the root CLI's `set-password`, which deliberately stays
# a one-step break-glass path. Setting the policy OFF for someone is a
# `set-policy` call: an authorization decision, refused to the API.
# ---------------------------------------------------------------------------
TWO_FACTOR_POLICY_KEY = "require-2fa"

# Off by default (operator decision 2026-11-06): with it on, an engagement
# change waits until a DIFFERENT admin approves it (engagement_store.py).
# Set only at the console, like every policy here.
SECOND_APPROVER_POLICY_KEY = "engagement-second-approver"


def engagement_approvers(conn: sqlite3.Connection) -> list[str]:
    """Active user accounts that can sign in and hold engagement:approve:
    who could approve a pending engagement change. Read off the role column,
    not through check(), so asking does not write an authz_log row per account."""
    out = []
    for r in conn.execute("SELECT name, role, kind, password_hash FROM principals WHERE active=1"):
        if r["kind"] != "user" or "engagement:approve" not in BUILTIN_ROLES.get(r["role"], ()):
            continue
        if r["password_hash"] or has_passkey(conn, r["name"]):
            out.append(r["name"])
    return sorted(out)


def two_factor_required(conn: sqlite3.Connection, principal: str) -> tuple[bool, str]:
    """(required, why) — the `why` names the policy row that decided it, so a
    refusal can say exactly which setting to change."""
    row = conn.execute("SELECT kind FROM principals WHERE name=?", (principal,)).fetchone()
    if row is None:
        raise IAMError(f"no user named {principal!r}")
    if row["kind"] == "service":
        return False, "service accounts authenticate with an API key, not a password"
    own = get_setting(conn, f"{TWO_FACTOR_POLICY_KEY}:{principal}", "")
    if own in ("on", "off"):
        return own == "on", f"policy {TWO_FACTOR_POLICY_KEY}:{principal} = {own}"
    platform = get_setting(conn, TWO_FACTOR_POLICY_KEY, "")
    if platform in ("on", "off"):
        return platform == "on", f"platform policy {TWO_FACTOR_POLICY_KEY} = {platform}"
    return True, f"platform policy {TWO_FACTOR_POLICY_KEY} = on (the default)"


def mfa_setup_required(conn: sqlite3.Connection, principal: str) -> bool:
    """Password-holder with no second factor, under a policy that requires
    one. What authd attaches to every session so the API can confine it.

    A registered passkey satisfies this on its own, same as TOTP — a
    platform/synced authenticator already performs a biometric or PIN check
    before releasing a signature, so it proves both 'something you have' and
    'something you are' without a separate TOTP enrollment on top of it."""
    row = conn.execute("SELECT totp_secret FROM principals WHERE name=?",
                       (principal,)).fetchone()
    if row is None or row["totp_secret"]:
        return False
    if has_passkey(conn, principal):
        return False
    return two_factor_required(conn, principal)[0]


def _qr_modules(text: str) -> list[str] | None:
    """The otpauth URI as QR module rows ("0101…", no quiet zone) for the
    page to draw in its own style (api.js qrCode: round dots, accent eyes,
    the theme's colors), or None if the encoder is not installed beside
    this file (the enrollment still works from the secret alone, so this
    must never be the reason a call fails). Error correction H, the highest:
    the page draws Agenti's mark over the center (operator note 2026-11-08)
    and rounds the dots, and H leaves the scanner room for both."""
    try:
        import qr
        return ["".join("1" if m else "0" for m in row) for row in qr.encode(text, "H")]
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Mutations — root/CLI only. Every one takes `actor` so the store records who
# made the change, not just what changed.
# ---------------------------------------------------------------------------

# The permanent record of role changes, renames and hard deletes. Outside the
# vault, so it survives even a vault re-create.
PRINCIPAL_HISTORY_PATH = Path(os.environ.get(
    "AGENTI_PRINCIPAL_HISTORY_PATH", str(paths.state() / "principal-history.jsonl")))


def _append_jsonl(path: Path, row: dict, *, mkdir: bool = False) -> None:
    """Append one record to an audit file (0640 when this creates it).
    Best-effort: the change it records has already committed, so a logging
    failure must never turn it into a reported failure."""
    try:
        existed = path.is_file()
        if mkdir:
            path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        if not existed:
            os.chmod(path, 0o640)
    except OSError:
        pass


def _append_principal_history(row: dict) -> None:
    _append_jsonl(PRINCIPAL_HISTORY_PATH, row, mkdir=True)


def _principal_history() -> list[dict]:
    """Every record in the principal history, skipping lines that are not
    JSON objects. Raises OSError when the file cannot be read."""
    rows = []
    if PRINCIPAL_HISTORY_PATH.is_file():
        with open(PRINCIPAL_HISTORY_PATH, encoding="utf-8") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    return rows


def _is_tombstoned(name: str) -> bool:
    """True if `name` was permanently hard-deleted before (delete_principal).
    Reused, it would let a new, unrelated account silently inherit every
    historical record (audit rows, run history, team chat, reports) that still
    names it. A RENAMED-away name is not tombstoned: nothing was destroyed."""
    try:
        return any(row.get("event") == "deleted" and row.get("name") == name
                   for row in _principal_history())
    except OSError as e:
        # Fails closed: unreadable, it cannot say the name is safe to reuse.
        raise IAMError(f"the account history ({PRINCIPAL_HISTORY_PATH}) cannot be read ({e}), so "
                       f"whether {name!r} was deleted before is unknown — fix the file's "
                       f"permissions, then try again") from e


def _require_principal(conn, name: str) -> None:
    if conn.execute("SELECT 1 FROM principals WHERE name=?", (name,)).fetchone() is None:
        raise IAMError(f"no user named {name!r}")


def add_principal(conn, name: str, kind: str, actor: str,
                  role: str = "operator") -> None:
    validate_name(name, "user")
    if kind not in ("user", "service"):
        raise IAMError(f"kind must be 'user' or 'service', not {kind!r}")
    if role not in BUILTIN_ROLES:
        raise IAMError(f"role must be one of {', '.join(BUILTIN_ROLES)}, not {role!r}")
    if _is_tombstoned(name):
        raise IAMError(
            f"{name!r} was a real account here before and was permanently deleted — "
            f"reusing it would let this new account silently inherit old audit/run "
            f"history that still names it. Pick a name that was never used before "
            f"(see: sudo agenti admin user-history).")
    try:
        conn.execute(
            "INSERT INTO principals(name, kind, active, role, created_at, created_by)"
            " VALUES (?,?,1,?,?,?)", (name, kind, role, time.time(), actor))
        conn.commit()
    except sqlite3.IntegrityError:
        raise IAMError(f"principal {name!r} already exists. See: sudo agenti admin user list")


def set_principal_role(conn, name: str, role: str, actor: str) -> None:
    """Change a user's role to operator or admin."""
    if role not in BUILTIN_ROLES:
        raise IAMError(f"role must be one of {', '.join(BUILTIN_ROLES)}, not {role!r}. "
                       f"See: sudo agenti admin bind user <name> --role <operator|admin>")
    validate_name(name, "user")
    _require_principal(conn, name)
    if role != "admin" and _is_last_admin(conn, name):
        raise IAMError(
            f"{name!r} is the only active admin — demoting them would leave no admin. "
            f"Promote another account first: "
            f"sudo agenti admin bind user <name> --role admin")
    conn.execute("UPDATE principals SET role=? WHERE name=?", (role, name))
    conn.commit()
    _append_principal_history({
        "ts": time.time(), "event": "role", "name": name,
        "role": role, "by": actor,
    })


def set_principal_active(conn, name: str, active: bool, actor: str | None = None) -> None:
    """Disabling refuses two lockouts, as delete_principal does: the account
    you are acting as (when `actor` is given) and the last active admin. At a
    root terminal there is no acting account (actor None): that is the break-
    glass path, which may disable anyone but the last admin."""
    if not active:
        if actor and actor == name:
            raise IAMError("you cannot disable the account you are currently using — "
                           "ask another admin to do it.")
        if _is_last_admin(conn, name):
            raise IAMError(
                f"{name!r} is the only active admin — disabling them would lock everyone "
                f"out of the admin screens. Give another account admin first: "
                f"sudo agenti admin bind user <name> --role admin")
    if conn.execute("UPDATE principals SET active=? WHERE name=?",
                    (1 if active else 0, name)).rowcount == 0:
        raise IAMError(f"no user named {name!r}")
    conn.commit()
    # Recorded like every other account change (role, reset, rename, delete).
    _append_principal_history({"ts": time.time(), "event": "enabled" if active else "disabled",
                               "name": name, "by": actor or "console"})


def _active_admins(conn) -> list[str]:
    return [r["name"] for r in conn.execute(
        "SELECT name FROM principals WHERE active=1 AND role='admin'"
    )]


def _is_last_admin(conn, name: str) -> bool:
    admins = _active_admins(conn)
    return name in admins and len(admins) == 1


def _owner_slots(owner: str) -> list[Path]:
    """Every run slot this user owns, in every agent: <agent>/instances/<owner>
    and <owner>.<copy> (a run lives in its launcher's own slot)."""
    out = []
    try:
        for inst in org_dir().glob("*/instances"):
            out += [d for d in inst.iterdir() if d.is_dir()
                    and (d.name == owner or d.name.startswith(owner + "."))]
    except OSError:
        pass
    return out


def _slot_unit(slot: Path) -> str:
    agent = slot.parent.parent.name
    return f"agenti-{agent}-instance@{slot.name}.service"


def _mangle(path: Path) -> str:
    """The SDK keys a session transcript directory by its working directory
    with every non-alphanumeric replaced by '-'."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(path))


def _move_if_free(src: Path, dst: Path) -> None:
    """Best-effort move that never overwrites anything already at `dst`."""
    if src.exists() and not dst.exists():
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            src.rename(dst)
        except OSError:
            pass


def _user_tier(name: str) -> str:
    return f"org/users/{name}"


def _keystore_cli(*argv: str) -> dict:
    """keystore.py as a child process with the bundled runtime's Python: its
    crypto needs the cryptography package, which the system python3 running
    this CLI may lack."""
    py = paths.runtime() / "authd" / "bin" / "python3"
    exe = str(py) if os.access(py, os.X_OK) else sys.executable
    r = subprocess.run([exe, str(Path(__file__).resolve().with_name("keystore.py")), *argv],
                       capture_output=True, text=True, check=False,
                       env={**os.environ, "AGENTI_ROOT": str(ORG_ROOT)})
    try:
        out = json.loads(r.stdout or "{}")
    except ValueError:
        out = {}
    if r.returncode != 0 or not out.get("ok"):
        raise IAMError(out.get("error") or r.stderr.strip() or "keystore.py failed")
    return out


def _move_user_key(old: str, new: str) -> str:
    """Re-encrypt the user's own API key for the new name (each key file is
    bound to its tier). Returns what happened, for the rename's answer; if it
    cannot be moved it is removed rather than left for a reissued old name."""
    try:
        moved = _keystore_cli("rename-tier", "--from", _user_tier(old), "--to", _user_tier(new))
        return "moved" if moved.get("moved") else "none"
    except IAMError as e:
        _forget_user_key(old)
        return f"removed (it could not be moved: {e}); set it again"


def _forget_user_key(name: str) -> None:
    """Best effort: the user's own key (encrypted, its unlocked copy, a
    pre-0.1.4 plain file), shredded under the key store's lock."""
    import keystore
    with contextlib.suppress(keystore.KeystoreError, OSError):
        keystore.forget(_user_tier(name), root=ORG_ROOT)


def _rename_user_files(old: str, new: str) -> None:
    """Move what is keyed by the user's name outside iam.db: their memory for
    each agent (with its edit history and suggestion decisions) and their own
    API key folder. Left behind, a new account given the old name would
    inherit both (audit run 1, F36)."""
    move = _move_if_free
    ctx = org_dir() / "context"
    mem = ctx / "memory"
    if mem.is_dir():
        for agent_dir in mem.iterdir():
            if agent_dir.is_dir() and not agent_dir.is_symlink():
                move(agent_dir / f"{old}.md", agent_dir / f"{new}.md")
                move(agent_dir / ".versions" / old, agent_dir / ".versions" / new)
    dec = ctx / "memory-decisions"
    if dec.is_dir():
        for agent_dir in dec.iterdir():
            if agent_dir.is_dir() and not agent_dir.is_symlink():
                move(agent_dir / f"{old}.json", agent_dir / f"{new}.json")
    src, dst = org_dir() / "users" / old, org_dir() / "users" / new
    move(src, dst)
    with contextlib.suppress(OSError):
        src.rmdir()             # emptied by _move_user_key; anything else stays put


def _rename_runs(old: str, new: str) -> int:
    """Move a renamed user's run slots, their SDK transcripts (so a stopped
    run stays resumable) and the owner field of their teams. Best-effort per
    item, like the outputs-directory move: the identity rename has already
    committed by the time this runs. Returns how many slots moved."""
    moved = 0
    for slot in _owner_slots(old):
        dest = slot.parent / (new + slot.name[len(old):])
        if dest.exists():
            continue
        try:
            slot.rename(dest)
            moved += 1
        except OSError:
            continue
        projects = dest / ".claude" / "projects"
        stale = projects / _mangle(slot)
        if stale.is_dir():
            try:
                stale.rename(projects / _mangle(dest))
            except OSError:
                pass
    for tf in (org_dir() / "teams").glob("*.json"):
        try:
            doc = json.loads(tf.read_text())
            if doc.get("owner") == old:
                doc["owner"] = new
                _replace_keeping_owner(tf, json.dumps(doc))
        except (OSError, ValueError):
            continue
    return moved


def _replace_keeping_owner(path: Path, text: str) -> None:
    """Rewrite a root-managed file atomically (a crash leaves the old one, never
    a truncated one), with its mode and owner as they were."""
    st = path.stat()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, stat.S_IMODE(st.st_mode))
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        if os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


# What is keyed by a user's name besides the principals row: per-user setting
# rows ("<prefix>:<name>") and runtime.db tables. A rename moves all of them
# (so it cannot dodge a lockout or reopen a TOTP replay window); a delete
# removes them, plus its grants and reset links.
_USER_SETTING_PREFIXES = (TWO_FACTOR_POLICY_KEY, "limit:outputs-bytes-per-operator")
_USER_RUNTIME_TABLES = ("login_attempts", "recovery_used", "totp_used",
                        "enrolment_tokens", "webauthn_challenges")


def _runtime_best_effort(runtime, statements: list[tuple[str, tuple]]) -> None:
    """runtime.db writes that follow an identity change already committed in
    iam.db: skipped without a runtime store, and a failure is swallowed."""
    if runtime is None:
        return
    try:
        for sql, args in statements:
            runtime.execute(sql, args)
        runtime.commit()
    except sqlite3.Error:
        pass


def rename_principal(conn, runtime, old: str, new: str, actor: str) -> dict:
    """Renames a principal's real login name — the identifier itself, not a
    cosmetic label — everywhere it IS the identity: their role, API keys,
    recovery codes and passkey records, plus the
    per-principal settings rows (require-2fa:<n>,
    limit:outputs-bytes-per-operator:<n>),
    all in one iam.db transaction. `created_by`/`authz_log` actor columns
    are left alone — they are historical records of who did something, not
    live references to who someone currently is.

    Every existing session for the OLD name is revoked (the same "a
    credential just changed, so re-login" posture set_principal_password
    already established), while runtime-side lockout/replay state
    (login_attempts, totp_used, recovery_used, enrolment_tokens,
    webauthn_challenges) moves WITH the name — best-effort, same posture as
    _revoke_sessions — so a rename cannot be used to quietly dodge a lockout
    or reopen a TOTP replay window. Outstanding action_grants are left to
    expire naturally (120s): a grant's hash is bound to the OLD name, so it
    could never be spent under the new one anyway.

    Refuses to rename yourself (a session is keyed by principal name, so
    renaming the account making this request would invalidate it
    mid-operation) and refuses a destination name that is already in use or
    that the tombstone remembers as a deleted account (see _is_tombstoned)."""
    validate_name(new, "user")
    if old == new:
        raise IAMError("that is already this user's name")
    _require_principal(conn, old)
    if old == actor:
        raise IAMError("you cannot rename the account you are currently using — "
                       "have another admin do it, or sign in as someone else first")
    if conn.execute("SELECT 1 FROM principals WHERE name=?", (new,)).fetchone() is not None:
        raise IAMError(f"principal {new!r} already exists")
    if _is_tombstoned(new):
        raise IAMError(
            f"{new!r} was a real account here before and was permanently deleted — "
            f"renaming into it would let this account silently inherit old audit/run "
            f"history that still names it. Pick a name that was never used before.")
    busy = [_slot_unit(sl) for sl in _owner_slots(old)
            if subprocess.run(["systemctl", "is-active", "--quiet", _slot_unit(sl)],
                              check=False).returncode == 0]
    if busy:
        raise IAMError(f"{old!r} has a run in progress ({', '.join(busy)}) — their runs move "
                       f"with the rename, so stop them first, then try again.")
    import keystore
    locked = keystore.move_problem(_user_tier(old), root=ORG_ROOT)
    if locked:
        raise IAMError(f"{old!r} has their own API key, encrypted for their name, and a rename "
                       f"re-encrypts it, which needs the keys unlocked — {locked}, then try again.")
    conn.execute("UPDATE principals SET name=? WHERE name=?", (new, old))
    conn.execute("UPDATE api_keys SET principal=? WHERE principal=?", (new, old))
    conn.execute("UPDATE recovery_codes SET principal=? WHERE principal=?", (new, old))
    conn.execute("UPDATE passkeys SET principal=? WHERE principal=?", (new, old))
    for prefix in _USER_SETTING_PREFIXES:
        old_key, new_key = f"{prefix}:{old}", f"{prefix}:{new}"
        row = conn.execute("SELECT value FROM settings WHERE key=?", (old_key,)).fetchone()
        if row is not None:
            conn.execute("DELETE FROM settings WHERE key=?", (new_key,))
            conn.execute("UPDATE settings SET key=? WHERE key=?", (new_key, old_key))
    conn.commit()
    _runtime_best_effort(runtime, [(f"UPDATE {t} SET principal=? WHERE principal=?", (new, old))
                                   for t in _USER_RUNTIME_TABLES])
    _drop_reset_links(runtime, old)
    _revoke_sessions(runtime, old)
    # The kept-outputs directory is named after the principal.
    old_dir = org_dir() / "outputs" / old
    if old_dir.is_dir():
        _move_if_free(old_dir, old_dir.parent / new)
    runs_moved = _rename_runs(old, new)
    user_key = _move_user_key(old, new)
    _rename_user_files(old, new)
    _append_principal_history({"ts": time.time(), "event": "renamed",
                               "name": old, "new_name": new, "by": actor})
    return {"old": old, "new": new, "renamed": True, "run_slots_moved": runs_moved,
            "user_key": user_key}


def delete_principal(conn, runtime, name: str, actor: str) -> dict:
    """Permanently removes a principal — every credential, their role and
    every per-principal settings override, genuinely gone — per
    the operator's own explicit choice (a disable-only convention was
    offered and declined in favor of "a genuine hard delete"). Deliberately
    NOT touched: audit logs, run history, team chat, reports and outputs —
    the record of what this person actually did stays exactly as it was
    recorded (invariant 6). `_append_principal_history` leaves a
    tombstone so a display site can annotate a now-absent name as
    "(deleted)" instead of silently going quiet, and so the name itself
    cannot be reissued to someone else (see _is_tombstoned).

    Refuses to delete yourself, and refuses to delete the last active
    holder of admin — the one footgun that would leave nobody able
    to administer the platform at all."""
    _require_principal(conn, name)
    if name == actor:
        raise IAMError("you cannot delete the account you are currently using — "
                       "have another admin do it, or sign in as someone else first")
    if _is_last_admin(conn, name):
        raise IAMError(
            f"{name!r} is the only active admin — deleting them would leave nobody able "
            f"to administer the platform. Give someone else admin first: "
            f"sudo agenti admin bind user <name> --role admin")
    cred_ids = [r["credential_id"] for r in conn.execute(
        "SELECT credential_id FROM passkeys WHERE principal=?", (name,))]
    conn.execute("DELETE FROM api_keys WHERE principal=?", (name,))
    conn.execute("DELETE FROM recovery_codes WHERE principal=?", (name,))
    conn.execute("DELETE FROM passkeys WHERE principal=?", (name,))
    for prefix in _USER_SETTING_PREFIXES:
        conn.execute("DELETE FROM settings WHERE key=?", (f"{prefix}:{name}",))
    conn.execute("DELETE FROM principals WHERE name=?", (name,))
    conn.commit()
    _runtime_best_effort(
        runtime, [(f"DELETE FROM {t} WHERE principal=?", (name,))
                  for t in _USER_RUNTIME_TABLES + ("action_grants", "password_reset_tokens")]
        + [("DELETE FROM passkey_state WHERE credential_id=?", (cid,)) for cid in cred_ids])
    _revoke_sessions(runtime, name)
    # Their own API key is a credential: it goes with the account. (Memory is
    # kept, like reports: the name is tombstoned, so nobody inherits it.)
    _forget_user_key(name)
    _append_principal_history({"ts": time.time(), "event": "deleted",
                               "name": name, "by": actor})
    return {"name": name, "deleted": True}


# ---------------------------------------------------------------------------
# One-time links: enrollment (a new person sets their own first password, and
# optionally their first 2FA factor, without an admin ever handling it) and
# password reset. Stored in runtime.db as hash_key() (plain SHA-256), not
# scrypt: a token is 256 random bits, never typed or guessed. Single-use and
# short-lived, because a link grants access to an account outright.
ENROLMENT_TOKEN_TTL_S = 48 * 3600  # two days: long enough to actually reach
                                   # someone, short enough that a forgotten
                                   # link is not a standing door


def _link_token() -> str:
    """A one-time link token (enrollment, password reset). Never starts with
    '-': it travels to the root CLI as a positional argument, and a token
    that looked like an option was refused, so about one link in 64 never
    worked (found during audit run 1)."""
    while True:
        t = secrets.token_urlsafe(32)
        if not t.startswith("-"):
            return t


# `table` below is always one of the two link tables, both with the same
# columns: token_hash, principal, created_at, created_by, expires_at, used_at.
def _mint_link(runtime, table: str, principal: str, actor: str, ttl: float) -> str:
    """A new link; returns the plaintext token (shown once, only its hash is kept)."""
    token = _link_token()
    now = time.time()
    runtime.execute(
        f"INSERT INTO {table}(token_hash, principal, created_at, created_by, expires_at)"
        " VALUES (?,?,?,?,?)", (hash_key(token), principal, now, actor, now + ttl))
    runtime.commit()
    return token


def _live_link(runtime, table: str, token: str):
    """The link's row while it is unused and unexpired, else None."""
    row = runtime.execute(
        f"SELECT principal, created_at, created_by, expires_at, used_at FROM {table}"
        " WHERE token_hash=?", (hash_key(token),)).fetchone()
    if row is None or row["used_at"] is not None or row["expires_at"] < time.time():
        return None
    return row


def _burn_link(runtime, table: str, token: str) -> bool:
    """Mark the link used. False when another request used it a moment ago
    (audit run 2)."""
    cur = runtime.execute(f"UPDATE {table} SET used_at=? WHERE token_hash=? AND used_at IS NULL",
                          (time.time(), hash_key(token)))
    runtime.commit()
    return cur.rowcount == 1


def mint_enrolment_token(runtime, conn, principal: str, actor: str) -> str:
    """Returns the plaintext token (shown once, never stored)."""
    _refuse_if_enrolled(conn, principal)
    _refuse_web_link_for_admin(conn, principal, actor)
    return _mint_link(runtime, "enrolment_tokens", principal, actor, ENROLMENT_TOKEN_TTL_S)


def _refuse_web_link_for_admin(conn, principal: str, minted_by: str) -> None:
    """A link the web account minted on its own (no approval grant) never
    opens an admin account: whoever holds the link sets the first password,
    so the web tier alone would be choosing an admin's credentials (audit
    run 2, F08/F15 variant). Checked when minting and again when the link is
    used, in case the account became an admin in between. A new admin made
    from the web gets its link under the approving admin's name (create-user
    takes a grant), so that path is unaffected."""
    if minted_by != API_ACCOUNT:
        return
    row = conn.execute("SELECT role FROM principals WHERE name=?", (principal,)).fetchone()
    if row is not None and row["role"] == "admin":
        raise IAMError(f"REFUSING: {principal!r} is an admin, and a link for an admin cannot come from "
                       f"the web tier on its own. Issue it at the host's terminal: "
                       f"sudo agenti admin mint-enrolment-link {principal}")


def _refuse_if_enrolled(conn, principal: str) -> None:
    """An enrollment link is ONLY for an account that has never set a
    credential. For an enrolled one, minting and consuming a link would be a
    credential RESET, and both are reachable by the web account (the Users
    view mints links, the enrollment page consumes them): without this check
    a compromised web tier could reset anyone's password and 2FA (invariant
    9). Resetting an enrolled account's credentials is root's (`user
    set-password`, `user reset-2fa`) or behind a grant (reset-user-*)."""
    row = conn.execute("SELECT password_hash, totp_secret, kind FROM principals WHERE name=?",
                       (principal,)).fetchone()
    if row is None:
        raise IAMError(f"no user named {principal!r}")
    if row["kind"] == "service":
        # A service account signs in with an API key, never a password; a link
        # for one would hand whoever holds it the account (and any role it
        # has) as a password login (audit run 1, F08).
        raise IAMError(f"{principal!r} is a service account: it uses an API key and never "
                       f"signs in with a password, so no enrollment link can be issued for it. "
                       f"Issue it a key on the host: sudo agenti admin issue-key --user {principal}")
    passkey = has_passkey(conn, principal)
    # An account that holds a live API key is in use: a link would add a
    # password login to authority it already exercises (audit run 2).
    has_key = conn.execute("SELECT 1 FROM api_keys WHERE principal=? AND revoked_at IS NULL"
                           " AND (expires_at IS NULL OR expires_at > ?) LIMIT 1",
                           (principal, time.time())).fetchone()
    if has_key and not (row["password_hash"] or row["totp_secret"] or passkey):
        raise IAMError(f"{principal!r} already signs in with an API key, so no enrollment link can be "
                       f"issued for it. Revoke the key first if a person should sign in instead: "
                       f"sudo agenti admin revoke-key <prefix>")
    if row["password_hash"] or row["totp_secret"] or passkey:
        raise IAMError(
            f"{principal!r} is already enrolled (it has a password and/or 2FA). An "
            f"enrollment link only sets up an account that has never had a credential. "
            f"To reset an existing account's credentials, an admin runs at a terminal: "
            f"sudo agenti admin user set-password {principal}  (and, for 2FA, "
            f"sudo agenti admin user reset-2fa {principal})")


def enrolment_token_principal(runtime, token: str) -> str | None:
    """Read-only: is this token valid right now, and for whom? The enrollment
    PAGE calls this before showing a password form, so a stale link says
    "this link has expired" instead of failing opaquely on submit."""
    row = _live_link(runtime, "enrolment_tokens", token)
    return row["principal"] if row else None


def consume_enrolment_token(conn, runtime, token: str, new_password: str,
                            totp_secret: str | None = None,
                            totp_code: str | None = None) -> tuple[str, list[str]]:
    """Set the initial password (and, optionally, the first 2FA factor) named
    by an enrollment token, then burn it. Returns (principal, recovery codes)
    — the codes are empty when no second factor was enrolled, and this is
    their one-time display.

    The token is burned BEFORE the password write: if the write fails partway,
    an enrollment an admin must reissue beats a still-valid token (fail closed)."""
    row = _live_link(runtime, "enrolment_tokens", token)
    if row is None:
        raise IAMError("this enrollment link is invalid or has expired. "
                       "Ask an admin to send a new one.")
    principal = row["principal"]
    _refuse_web_link_for_admin(conn, principal, row["created_by"])
    # Re-checked at CONSUME time too: a token minted while the account was
    # still blank must die the moment the account is enrolled by any other
    # path, or an outstanding link would be a reset waiting to happen.
    _refuse_if_enrolled(conn, principal)
    required, why = two_factor_required(conn, principal)
    if required and not (totp_secret and totp_code):
        raise IAMError(
            f"two-factor authentication is required for this account ({why}) — "
            f"set up an authenticator app in the same step. An admin can exempt "
            f"this one account at a terminal with: sudo agenti admin set-policy "
            f"{TWO_FACTOR_POLICY_KEY}:{principal} off")
    if totp_secret and totp_code and totp_verify(totp_secret, totp_code) is None:
        raise IAMError("that 2FA code is not valid for the secret you were given — "
                       "check your device's clock and try again")
    # Checked BEFORE the link is burned: a password the write would refuse
    # must not spend the link and leave the account with neither.
    check_password_length(new_password)
    if not _burn_link(runtime, "enrolment_tokens", token):
        raise IAMError("this enrollment link is invalid or has expired. "
                       "Ask an admin to send a new one.")
    set_principal_password(conn, principal, new_password, runtime=runtime)
    codes: list[str] = []
    if totp_secret and totp_code:
        codes = confirm_totp_enrolment(conn, principal, totp_secret, runtime)
    return principal, codes


MIN_PASSWORD_LENGTH = 8
# authd refuses a longer password field at sign-in (authd.MAX_SECRET), so a
# longer one must never be set: the account could not sign in with it.
MAX_PASSWORD_LENGTH = 1024


def check_password_length(password: str) -> None:
    """Length only, no composition rules. Every path that sets a
    password goes through set_principal_password, so the pages' own
    minlength is a convenience, not the check."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise IAMError(f"password must be at least {MIN_PASSWORD_LENGTH} characters. "
                       f"Nothing was changed.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise IAMError(f"password must be at most {MAX_PASSWORD_LENGTH} characters. "
                       f"Nothing was changed.")


def set_principal_password(conn, name: str, password: str, *, must_change: bool = False,
                            runtime=None) -> int:
    """Returns the number of sessions revoked (0 if `runtime` is not given).

    A password change is the remediation step after a suspected compromise,
    so it ends every session the account had (and every unused reset link)."""
    check_password_length(password)
    if conn.execute(
            "UPDATE principals SET password_hash=?, password_set_at=?, must_change=? WHERE name=?",
            (hash_password(password), time.time(), 1 if must_change else 0, name)).rowcount == 0:
        raise IAMError(f"no user named {name!r}")
    conn.commit()
    _drop_reset_links(runtime, name)
    return _revoke_sessions(runtime, name)


def revoke_all_sessions(runtime) -> int:
    """Sign everyone out. Run by `agenti gui stop`: while the GUI's port is
    free a local process can take it and collect cookies, so no session may
    outlive the stop (audit run 2)."""
    n = runtime.execute("DELETE FROM sessions").rowcount
    runtime.commit()
    return n


def _revoke_sessions(runtime, name: str) -> int:
    if runtime is None:
        return 0
    try:
        n = runtime.execute("DELETE FROM sessions WHERE principal=?", (name,)).rowcount
        runtime.commit()
        return n
    except sqlite3.Error:
        return 0


def enroll_totp(conn, name: str, runtime=None) -> tuple[str, list[str]]:
    """Root break-glass / interactive path: generate a fresh TOTP secret and
    commit it IMMEDIATELY (no confirmation step — the operator running this
    at a terminal is expected to test it themselves). Returns (secret,
    plaintext recovery codes) for a ONE-TIME display; only hashes are stored.

    The self-service web path (shared/agenti's `self mfa-start`/`mfa-confirm`)
    deliberately does NOT use this function directly — see
    confirm_totp_enrolment()'s docstring for why an unconfirmed commit is a
    real footgun for someone with no CLI fallback."""
    _require_principal(conn, name)
    secret = totp_generate_secret()
    codes = confirm_totp_enrolment(conn, name, secret, runtime)
    return secret, codes


def confirm_totp_enrolment(conn, name: str, secret: str, runtime=None) -> list[str]:
    """Commit an ALREADY-VERIFIED secret. Same replace-not-append semantics
    and runtime cleanup as enroll_totp() (they share this code), but the
    secret is supplied by the caller rather than generated here.

    Why this split exists: root's `enroll-2fa` commits in one round trip
    because a terminal operator can immediately test the result and re-run
    it if it's wrong. The web self-service path cannot assume that — a
    browser user who mistypes the secret or has clock drift would be left
    with a totp_secret in the database that they cannot actually produce a
    code for, which is a self-inflicted lockout with no CLI to fall back to.
    So the web path is two calls: `self mfa-start` generates a candidate
    secret and writes NOTHING, the browser's authenticator app produces a
    code from it, and only `self mfa-confirm` — after checking that code is
    actually valid for that secret — calls this function to make it real.
    Nothing about the secret needs to be remembered server-side between the
    two calls: proving the CURRENT password (and current 2FA code, if one is
    already enrolled) is required again at confirm time, so skipping straight
    to a self-chosen secret at confirm time would need exactly the same proof
    anyway — there is nothing to gain by attacking the gap between them."""
    _require_principal(conn, name)
    codes = generate_recovery_codes()
    conn.execute("UPDATE principals SET totp_secret=?, totp_enrolled_at=? WHERE name=?",
                 (secret, time.time(), name))
    conn.execute("DELETE FROM recovery_codes WHERE principal=?", (name,))
    conn.executemany("INSERT INTO recovery_codes(principal, code_hash) VALUES (?,?)",
                     [(name, hash_password(c)) for c in codes])
    conn.commit()
    _clear_second_factor_runtime_state(runtime, name)
    return codes


def _clear_second_factor_runtime_state(runtime, name: str) -> None:
    """Drop the replay records and burned-recovery-code markers for a principal.

    Called whenever the second factor is REPLACED or CLEARED. Those records are
    keyed by time-step counter and recovery-code rowid, both of which belong to
    the secret and the code set that just ceased to exist — keeping them causes
    a real false rejection: re-enroll, and your very first code is refused as
    "already used" if you happened to authenticate inside the same 30-second
    window with the old device."""
    _runtime_best_effort(runtime, [("DELETE FROM totp_used WHERE principal=?", (name,)),
                                   ("DELETE FROM recovery_used WHERE principal=?", (name,))])
    # Same reasoning as set_principal_password's _revoke_sessions call: the
    # second factor just changed, so a session established under the old one
    # (or established before 2FA existed at all) should not survive it.
    _revoke_sessions(runtime, name)


def reset_totp(conn, name: str, runtime=None) -> None:
    """Root break-glass: the operator lost their device and every recovery code.
    Clears 2FA entirely, so the next login is password-only until re-enrollment."""
    if conn.execute("UPDATE principals SET totp_secret=NULL, totp_enrolled_at=NULL"
                    " WHERE name=?", (name,)).rowcount == 0:
        raise IAMError(f"no user named {name!r}")
    conn.execute("DELETE FROM recovery_codes WHERE principal=?", (name,))
    conn.commit()
    _clear_second_factor_runtime_state(runtime, name)


# ---------------------------------------------------------------------------
# Resetting a DIFFERENT user's password or MFA from the GUI. Two separate jobs
# on purpose: resetting one never touches the other, and each is its own
# grant-gated action, so approving one never silently approves both. Admin
# only: resetting someone else's credentials restores authority, so each needs
# the admin's own fresh re-authentication.
# ---------------------------------------------------------------------------
PASSWORD_RESET_TOKEN_TTL_S = 24 * 3600  # a day: long enough to actually reach
                                        # someone, short enough that a
                                        # forgotten link isn't a standing door
                                        # into an already-active account


def reset_principal_password(conn, runtime, name: str, new_password: str, actor: str) -> dict:
    """Administratively sets a DIFFERENT principal's password directly.
    Unlike every other web-reachable action this genuinely RESTORES
    authority over the target account — the admin performing it (or anyone
    they tell) can now sign in as that person — which is exactly why it is
    reachable ONLY through the grant-gated path (see
    web_reset_principal_password): getting here already required the
    requesting admin to prove their own password and a fresh 2FA code (or a
    passkey), with the grant bound to this EXACT new password value, so a
    compromised web tier cannot substitute a different one than what the
    admin approved.

    Revokes every existing session for the account — the same "a credential
    just changed, log back in" posture set_principal_password already has —
    and records the reset in user-history so it is visible who did it
    and when, never silently."""
    _require_principal(conn, name)
    n = set_principal_password(conn, name, new_password, must_change=True, runtime=runtime)
    _append_principal_history({"ts": time.time(), "event": "password-reset",
                               "name": name, "by": actor})
    return {"principal": name, "password_reset": True, "sessions_revoked": n}


def mint_password_reset_link(runtime, conn, principal: str, actor: str) -> str:
    """The admin-initiated counterpart to mint_enrolment_token(), which
    REFUSES this exact case (_refuse_if_enrolled) specifically because it is
    reachable by the API with no re-authentication beyond an ordinary
    session. This path is different on the one point that matters: it is
    only ever mintable through the grant-gated reset-password action, so
    reaching here already required the requesting admin to prove their own
    password and a fresh 2FA code (or a passkey) — exactly the human-
    presence proof _refuse_if_enrolled's own comment says an unauthenticated
    mint lacks. Resets ONLY the password when consumed, deliberately never
    2FA — see reset_principal_mfa for that — and the admin never learns the
    value the target ends up choosing."""
    _require_principal(conn, principal)
    _drop_reset_links(runtime, principal)       # a new link replaces any older one
    token = _mint_link(runtime, "password_reset_tokens", principal, actor, PASSWORD_RESET_TOKEN_TTL_S)
    _append_principal_history({"ts": time.time(), "event": "password-reset-link",
                               "name": principal, "by": actor})
    return token


def _drop_reset_links(runtime, principal: str) -> None:
    """Every unused reset link for this name stops working: on a new link, a
    password change, a rename and a delete (audit run 1, F19: a link keyed by
    name alone outlived a rename and reset whoever took the name next)."""
    _runtime_best_effort(runtime, [("DELETE FROM password_reset_tokens WHERE principal=? AND used_at IS NULL",
                                    (principal,))])


def _reset_link_row(conn, runtime, token: str):
    """The token's row if it is unused, unexpired and still belongs to the
    account it was made for: one created before the link and whose password
    has not changed since. Else None."""
    row = _live_link(runtime, "password_reset_tokens", token)
    if row is None:
        return None
    acct = conn.execute("SELECT created_at, password_set_at FROM principals WHERE name=?",
                        (row["principal"],)).fetchone()
    if acct is None or acct["created_at"] > row["created_at"] \
            or (acct["password_set_at"] or 0) > row["created_at"]:
        return None
    return row


def password_reset_token_principal(conn, runtime, token: str) -> str | None:
    """Read-only: is this token valid right now, and for whom? The reset
    page calls this before showing a password form, mirroring
    enrolment_token_principal exactly."""
    row = _reset_link_row(conn, runtime, token)
    return row["principal"] if row else None


def consume_password_reset_token(conn, runtime, token: str, new_password: str) -> str:
    """Set a new password using a one-time reset token, then burn it — the
    target account's OWN action, no existing credential required, the same
    "burn before write" fail-closed order consume_enrolment_token already
    uses. Never touches 2FA/passkeys, on purpose — a password reset link is
    exactly that, nothing more."""
    row = _reset_link_row(conn, runtime, token)
    if row is None:
        raise IAMError("this password reset link is invalid, has expired, or was replaced "
                       "(a newer link, a password change or a rename ends it). "
                       "Ask an admin to send a new one.")
    principal = row["principal"]
    check_password_length(new_password)   # before the burn, as at enrollment
    if not _burn_link(runtime, "password_reset_tokens", token):
        raise IAMError("this password reset link has already been used. Ask an admin to send a new one.")
    set_principal_password(conn, principal, new_password, runtime=runtime)
    return principal


def reset_principal_mfa(conn, runtime, name: str, actor: str) -> dict:
    """Administratively clears EVERY second factor — TOTP and every passkey
    — for a DIFFERENT principal, as one combined action deliberately kept
    separate from reset_principal_password above (the operator's own
    explicit ask: two independent admin jobs, never bundled). If the
    require-2fa policy applies to this account, its very next login is
    confined to re-registering a factor (rbac.py's mfa_setup_required gate)
    — the same mechanism a fresh sign-up already goes through, applied here
    to an account whose factor was lost or compromised rather than one that
    never had one."""
    _require_principal(conn, name)
    reset_totp(conn, name, runtime=runtime)
    n_keys = reset_passkeys(conn, runtime, name)
    _append_principal_history({"ts": time.time(), "event": "mfa-reset",
                               "name": name, "by": actor})
    return {"principal": name, "mfa_reset": True, "passkeys_removed": n_keys}


def web_reset_principal_password(conn, runtime, name: str, resource: str, grant_id: str,
                                 new_password: str) -> dict:
    """The web-reachable form of reset_principal_password() — same grant-
    and-re-check shape as web_rename_principal(). The grant is bound to the
    exact new_password value (see op_approve_action's action dict), so a
    compromised web tier cannot show the admin one password and set a
    different one."""
    action = {"op": "reset-password", "principal": name, "resource": resource,
              "mode": "direct", "new_password": new_password}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    return {**reset_principal_password(conn, runtime, name, new_password, approver),
            "approved_by": approver}


def web_mint_password_reset_link(conn, runtime, name: str, resource: str, grant_id: str) -> dict:
    """The web-reachable "send a link instead" mode — same grant-and-
    re-check shape as web_reset_principal_password() above, but the grant
    carries no password value at all (mode='link'): nobody but the target
    ever learns what they set it to."""
    action = {"op": "reset-password", "principal": name, "resource": resource, "mode": "link"}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    token = mint_password_reset_link(runtime, conn, name, approver)
    return {"principal": name, "reset_token": token, "approved_by": approver}


def web_reset_principal_mfa(conn, runtime, name: str, resource: str, grant_id: str) -> dict:
    """The web-reachable form of reset_principal_mfa() — same grant-and-
    re-check shape as the two functions above."""
    action = {"op": "reset-mfa", "principal": name, "resource": resource}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    return {**reset_principal_mfa(conn, runtime, name, approver), "approved_by": approver}


# Kept outputs have a two-level quota: one for the whole organization's store
# and one per operator. It reuses the set-limit/LIMIT_KEYS mechanism — a
# limit, never a permission — which is the one identity-store write the API
# may make.
OUTPUTS_DEFAULT_TOTAL_BYTES = 5 * 1024 ** 3       # 5GB
OUTPUTS_DEFAULT_OPERATOR_BYTES = 1 * 1024 ** 3    # 1GB
OUTPUTS_WARN_FRACTION = 0.9

LIMIT_KEYS = ("outputs-bytes-total", "outputs-bytes-per-operator")

# What a ":<principal>" suffix on each key names (None: the key takes no
# suffix), the built-in fallback, and the sane upper bound on a stored value.
_LIMIT_SCOPE = {
    "outputs-bytes-total": None,
    "outputs-bytes-per-operator": "principal",
}
_LIMIT_DEFAULT = {
    "outputs-bytes-total": OUTPUTS_DEFAULT_TOTAL_BYTES,
    "outputs-bytes-per-operator": OUTPUTS_DEFAULT_OPERATOR_BYTES,
}
_LIMIT_MAX = {
    "outputs-bytes-total": 10 * 1024 ** 4,     # 10TB: a sanity ceiling, not a design target
    "outputs-bytes-per-operator": 10 * 1024 ** 4,
}


def _limit_lookup(conn, base: str, who: str | None) -> int:
    """Per-principal override, else the platform default, else the built-in
    default. A malformed stored value falls back rather than crashing every
    check — a limit is housekeeping, not a security boundary."""
    keys = ([f"limit:{base}:{who}"] if who else []) + [f"limit:{base}"]
    for key in keys:
        raw = get_setting(conn, key, "")
        if raw:
            try:
                return max(0, int(raw))
            except ValueError:
                continue
    return _LIMIT_DEFAULT[base]


def outputs_limit_total(conn) -> int:
    return _limit_lookup(conn, "outputs-bytes-total", None)


def outputs_limit_operator(conn, principal: str) -> int:
    return _limit_lookup(conn, "outputs-bytes-per-operator", principal)


def _dir_size(path: Path) -> int:
    """Total bytes of every regular file under `path`. Missing/unreadable
    entries are skipped rather than raising — usage accounting must never
    itself be the reason a promotion or a status check fails."""
    total = 0
    try:
        entries = path.rglob("*")
    except OSError:
        return 0
    for p in entries:
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            continue
    return total


def _outputs_root() -> Path:
    return org_dir() / "outputs"


def outputs_usage_total() -> int:
    """Every byte in the permanent Outputs store, across every operator — the
    number the TOTAL quota is checked against."""
    return _dir_size(_outputs_root())


def outputs_usage_operator(principal: str) -> int:
    """One operator's own share of the store — the number the OPERATOR quota
    is checked against. Always <= outputs_usage_total()."""
    return _dir_size(_outputs_root() / principal)


def outputs_check(conn, principal: str, *, incoming_bytes: int = 0) -> dict:
    """The whole may-this-promotion-happen gate, in one place, so the API and
    the CLI answer it identically. Two INDEPENDENT quotas; a promotion is
    refused if EITHER is full, and the reason names WHICH one. `incoming_bytes`
    lets a caller ask "would promoting N more bytes still fit" before
    actually copying anything, rather than after."""
    total_limit = outputs_limit_total(conn)
    operator_limit = outputs_limit_operator(conn, principal)
    total_used = outputs_usage_total()
    operator_used = outputs_usage_operator(principal)
    allowed, reason = True, "ok"
    if total_used + incoming_bytes > total_limit:
        allowed, reason = False, (
            f"the organization's kept-outputs store is full "
            f"({total_used:,}/{total_limit:,} bytes). An admin can raise it: "
            f"sudo agenti admin set-limit outputs-bytes-total N")
    elif operator_used + incoming_bytes > operator_limit:
        allowed, reason = False, (
            f"the OPERATOR outputs quota for {principal!r} is full "
            f"({operator_used:,}/{operator_limit:,} bytes). Delete an old output, or "
            f"ask an admin to raise it: sudo agenti admin set-limit "
            f"outputs-bytes-per-operator:{principal} N")
    warnings = []
    if total_used >= total_limit * OUTPUTS_WARN_FRACTION:
        warnings.append({"scope": "total", "message":
                         f"the kept-outputs store is nearing its limit "
                         f"({total_used:,}/{total_limit:,} bytes) — an admin should be warned"})
    if operator_used >= operator_limit * OUTPUTS_WARN_FRACTION:
        warnings.append({"scope": "operator", "message":
                         f"the operator outputs quota for {principal!r} is nearing its limit "
                         f"({operator_used:,}/{operator_limit:,} bytes)"})
    return {"principal": principal, "allowed": allowed, "reason": reason,
            "total_used": total_used, "total_limit": total_limit,
            "operator_used": operator_used, "operator_limit": operator_limit,
            "warnings": warnings}


def list_outputs(principal: str | None = None) -> list[dict]:
    """Every kept output in the permanent store, newest first. `principal=None`
    (an admin's view) lists every operator's; otherwise only that operator's
    own."""
    root = _outputs_root()
    out: list[dict] = []
    try:
        owners = [d for d in root.iterdir() if d.is_dir()]
    except OSError:
        return out
    for owner_dir in owners:
        if principal is not None and owner_dir.name != principal:
            continue
        for f in owner_dir.iterdir():
            if not f.is_file():
                continue
            try:
                st = f.stat()
            except OSError:
                continue
            out.append({"principal": owner_dir.name, "name": f.name,
                       "bytes": st.st_size, "promoted_at": st.st_mtime})
    out.sort(key=lambda r: r["promoted_at"], reverse=True)
    return out


def resolve_output_path(principal: str, name: str, by: str, conn=None) -> Path:
    """Validate and resolve ONE kept output's path, WITHOUT touching it — the
    read half of what delete_output() needs before it unlinks, split out so a
    download route reuses the exact same checks a delete already enforces: the
    name is validated, the resolved path must be a DIRECT child of
    `outputs/<principal>/` (no traversal, no symlink games), and only the
    operator whose own output this is, or an admin allowed to open their
    dashboard, may even learn its real path. `conn`, if given, is used for the
    dashboard-access check — a bare filesystem lookup like this otherwise has
    no reason to open the identity store at all."""
    validate_name(principal, "user")
    owner_dir = (_outputs_root() / principal).resolve()
    target = _outputs_root() / principal / name
    if not target.is_file():
        raise IAMError(f"no output named {name!r} for {principal!r}")
    if target.resolve().parent != owner_dir:
        raise IAMError(f"refusing: {target} does not resolve to a direct child of {owner_dir}")
    if by != principal and not (conn is not None and dashboard_access(conn, by, principal)["allowed"]):
        raise IAMError(f"{name!r} belongs to {principal!r}; only they, or an admin allowed to "
                       f"open their dashboard, may access it")
    return target.resolve()


def _append_outputs_history(row: dict) -> None:
    """org/outputs-history.jsonl: who deleted what, when — the output file
    itself is gone (deleting it IS the point), so this is the only record of
    the act, not of the content. Root-owned like every other audit trail here;
    nothing but an admin CLI reads it. Best-effort on the chmod: a failure to
    tighten permissions on a freshly created file must never turn a real
    deletion (already committed by the time this runs) into a reported
    failure."""
    _append_jsonl(org_dir() / "outputs-history.jsonl", row)


def delete_output(principal: str, name: str, by: str, conn=None) -> dict:
    """Remove ONE kept output. Deliberately narrow: see resolve_output_path()
    for the validation this shares with the (read-only) outputs-path lookup.
    The file itself is the user's own permanent artifact and deleting it is
    the whole point, so it is genuinely gone afterward —
    _append_outputs_history keeps only the record of WHO deleted WHAT and
    WHEN, not the content."""
    target = resolve_output_path(principal, name, by, conn=conn)
    size = target.stat().st_size
    target.unlink()
    _append_outputs_history({"ts": time.time(), "name": name,
                             "principal": principal, "bytes": size, "deleted_by": by})
    return {"principal": principal, "name": name, "deleted": True, "by": by}


def delete_outputs(principal: str, names: list[str], by: str, conn=None) -> list[dict]:
    """Bulk form of delete_output() (the Outputs page's multi-select). Each
    name is resolved and deleted INDEPENDENTLY — one bad name (already gone,
    wrong owner, a traversal attempt) is reported and skipped rather than
    aborting the whole batch."""
    out = []
    for name in names:
        try:
            out.append(delete_output(principal, name, by, conn=conn))
        except IAMError as e:
            out.append({"principal": principal, "name": name, "deleted": False, "error": str(e)})
    return out


def set_limit(conn, key: str, value: int | None) -> str:
    """`key` is one of LIMIT_KEYS, optionally suffixed `:<principal>` where the
    key allows one (see _LIMIT_SCOPE) for a per-person override. Returns the
    stored settings key. This is the one settings write the API may invoke
    (see shared/agenti's IAM_WRITE_VERBS comment): a LIMIT, never a
    permission.

    `value=None` means "back to the default": an override row is DELETED so
    that person follows the platform value again, and the platform row is
    deleted so it falls back to the built-in default. Without this, an
    override could only ever be overwritten, never removed — a stale row that
    silently stopped tracking the platform default the moment an admin changed
    it."""
    base, _, who = key.partition(":")
    if base not in LIMIT_KEYS:
        raise IAMError(f"unknown limit {key!r}. Known: {', '.join(LIMIT_KEYS)} "
                       f"(outputs-bytes-per-operator takes a :<user> suffix for one person)")
    if who:
        scope = _LIMIT_SCOPE[base]
        if scope is None:
            raise IAMError(f"{base!r} is organization-wide and takes no :<name> suffix")
        validate_name(who, scope)
        _require_principal(conn, who)
    stored = f"limit:{base}" + (f":{who}" if who else "")
    if value is None:
        conn.execute("DELETE FROM settings WHERE key = ?", (stored,))
        conn.commit()
        return stored
    ceiling = _LIMIT_MAX[base]
    if not 0 <= value <= ceiling:
        raise IAMError(f"a value for {base!r} must be between 0 and {ceiling}")
    set_setting(conn, stored, str(value))
    return stored


def limit_value(text: str) -> int | None:
    """argparse type for set-limit: an integer, or the word 'default' to
    remove the row (see set_limit)."""
    import argparse
    if text == "default":
        return None
    try:
        return int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a whole number or the word 'default'")




# ---------------------------------------------------------------------------
# Bounded role grants from the web
#
# The web tier may never GRANT authority on its own (invariant 9); this is
# the bounded exception. Each grant is gated by a
# fresh re-authentication of the APPROVING admin, performed by agenti-authd,
# which mints a single-use, short-lived grant bound by hash to the exact
# action; the root CLI's `web-bind` consumes it from runtime.db (which the API
# cannot write) and takes the approver from the grant row, never from the API.
#
# Why each role is safe to grant this way:
#   operator — a compromised API already holds operator-level authority
#     through its sudo grant, so this hands it nothing new.
#   admin — web_bind() re-checks, fresh, that the approver holds iam:manage:
#     delegation within authority already held, never an escalation past it.
#     Only an existing admin can mint another; that widening was put to the
#     operator explicitly before it was allowed.
# What re-auth cannot defeat is request substitution (the API is the request
# path, so it could show one action and send another); the per-role bounds
# above are what limit the damage of that.
# ---------------------------------------------------------------------------
WEB_GRANTABLE_ROLES = ("operator", "admin")
ACTION_GRANT_TTL_S = 120

# There is no grace window: every admin action is its own re-authentication
# (operator decision 2026-10-23, audit run 2). The earlier 60 s ticket let a
# hijacked session ride a recent check without any credential.

def action_hash(action: dict) -> str:
    """What a grant is bound to. A password inside the action (an admin
    setting someone's password directly) goes in only as a slow scrypt
    derivation, never under the fast SHA-256 of the whole action: the grant row
    sits in runtime.db, and a fast hash of a chosen password is cheap to crack
    (CodeQL py/weak-sensitive-data-hashing, triaged in audit run 1)."""
    material = dict(action)
    if material.get("new_password"):
        material["new_password"] = hashlib.scrypt(
            material["new_password"].encode(), salt=f"agenti-grant:{material.get('principal', '')}".encode(),
            n=2 ** 14, r=8, p=1, maxmem=_SCRYPT_MAXMEM, dklen=32).hex()
    return hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def mint_action_grant(runtime, principal: str, action: dict) -> str:
    """Called by agenti-authd AFTER it has re-verified `principal`'s password
    and second factor. Returns the grant id (random, shown to the API once).
    The grant is bound to the action's hash, so the API can carry it but
    cannot spend it on anything else."""
    gid = secrets.token_urlsafe(24)
    now = time.time()
    runtime.execute(
        "INSERT INTO action_grants(id, principal, action_hash, created_at, expires_at)"
        " VALUES (?,?,?,?,?)", (gid, principal, action_hash(action), now, now + ACTION_GRANT_TTL_S))
    runtime.execute("DELETE FROM action_grants WHERE expires_at < ?", (now - 3600,))
    runtime.commit()
    return gid


# A passkey standing in for password + 2FA in ANY re-authentication popup.
# agenti-authd verifies the passkey assertion against the session's own
# principal, then mints this single-use, short-lived token in runtime.db (the
# API cannot write it). Whatever action the popup then performs presents the
# token instead of a password and code; the consumer passes the principal it
# is acting for, so a token for one account can never approve another's.
def _reauth_action(principal: str) -> dict:
    return {"op": "reauth", "principal": principal}


def _self_reauth(conn, runtime, a) -> None:
    """The `self` verbs' proof of presence: a passkey token if one was given,
    otherwise the current password (and 2FA code, once enrolled)."""
    if getattr(a, "reauth", ""):
        consume_reauth_token(runtime, a.reauth, a.name)
    else:
        reauthenticate_self(conn, runtime, a.name, a.current, a.totp, addr=a.addr)


def mint_reauth_token(runtime, principal: str) -> str:
    return mint_action_grant(runtime, principal, _reauth_action(principal))


def consume_reauth_token(runtime, token: str, principal: str) -> None:
    """Raises IAMError unless `token` is an unspent, unexpired passkey
    re-authentication for exactly `principal`."""
    if not isinstance(token, str) or not token:
        raise IAMError("no passkey confirmation was given")
    consume_action_grant(runtime, token, _reauth_action(principal))


def password_change_action(principal: str) -> dict:
    """What `self password-start` approves: one password change for exactly
    this account. The new password is chosen AFTER the re-authentication (the
    page shows its box only then, like 2FA set-up), so it is not in the hash;
    the grant is single-use, short-lived and bound to the account."""
    return {"op": "password-change", "principal": principal}


def change_own_password_with_grant(conn, runtime, name: str, grant_id: str,
                                   new_password: str) -> int:
    """Spend a `password-start` grant on a new password for `name`. Checks the
    new password BEFORE spending the grant, so a too-short or unchanged one
    can be fixed and sent again within the same two minutes."""
    check_password_length(new_password)
    row = conn.execute("SELECT password_hash FROM principals WHERE name=?",
                       (name,)).fetchone()
    if row is None:
        raise IAMError(f"no user named '{name}'")
    if verify_password(new_password, row["password_hash"]):
        raise IAMError("the new password must be different from the current one")
    approver = consume_action_grant(runtime, grant_id, password_change_action(name))
    if approver != name:
        raise IAMError("this grant was not issued for this account")
    return set_principal_password(conn, name, new_password, runtime=runtime)


def consume_action_grant(runtime, grant_id: str, action: dict) -> str:
    """Burn a grant and return the principal who approved it. Single use,
    time-limited, and refused outright if the action being performed is not
    the action that was approved — which is the check that turns a captured
    grant into nothing."""
    row = runtime.execute("SELECT principal, action_hash, expires_at, used_at FROM action_grants"
                          " WHERE id=?", (grant_id,)).fetchone()
    if row is None:
        raise IAMError("no such approval grant — the re-authentication step did not complete, "
                       "or the grant was already used. Re-enter your password and 2FA code "
                       "and try the action again.")
    if row["used_at"] is not None:
        raise IAMError("this approval grant was already used. Each re-authentication approves "
                       "exactly one action; re-enter your password and 2FA code to do another.")
    if row["expires_at"] < time.time():
        raise IAMError(f"this approval grant has expired (they last {ACTION_GRANT_TTL_S}s). "
                       f"Re-enter your password and 2FA code and try again.")
    if not secrets.compare_digest(row["action_hash"], action_hash(action)):
        raise IAMError("the approved action does not match the action requested — REFUSING, "
                       "and nothing was changed. What was shown for approval and what was "
                       "sent to the server differ; if you did not change anything between "
                       "the two, treat the web tier as compromised and use the CLI.")
    # Spent: the binding is no longer needed, so it is not kept. The WRITE
    # decides the burn: of two requests spending one grant at once, only the
    # one whose update changes the row goes on (audit run 2).
    cur = runtime.execute("UPDATE action_grants SET used_at=?, action_hash='' WHERE id=?"
                          " AND used_at IS NULL AND action_hash=?",
                          (time.time(), grant_id, row["action_hash"]))
    runtime.commit()
    if cur.rowcount != 1:
        raise IAMError("this approval grant was already used. Each re-authentication approves "
                       "exactly one action; re-enter your password and 2FA code to do another.")
    return row["principal"]


def web_bind(conn, runtime, principal: str, role: str, resource: str, grant_id: str) -> dict:
    """Set a user's role via a re-authenticated, single-use action grant.

    Every check runs as root in the CLI against stores the API cannot write,
    so the API's own claims are irrelevant to the outcome: the role must be
    one of WEB_GRANTABLE_ROLES, the resource the organization, the grant
    genuine and unspent and for THIS exact action, and the approver it names
    must actually hold iam:manage — checked fresh, not trusted from the grant.
    """
    if role not in WEB_GRANTABLE_ROLES:
        raise IAMError(f"the web tier may set only {' or '.join(WEB_GRANTABLE_ROLES)}, not "
                       f"{role!r}. Use the CLI: sudo agenti admin bind user {principal} "
                       f"--role {role}")
    if resource != ORG_RESOURCE:
        raise IAMError(f"resource must be {ORG_RESOURCE!r}, not {resource!r}")
    validate_name(principal, "user")
    _require_principal(conn, principal)
    action = {"op": "bind", "principal": principal, "role": role, "resource": resource}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    set_principal_role(conn, principal, role, approver)
    return {"principal": principal, "role": role, "resource": resource,
            "effect": "allow", "approved_by": approver}


def web_unbind(conn, principal: str, role: str, resource: str, by: str = "web") -> dict:
    """Demote a user to operator. Removing authority is fail-safe so no
    re-auth grant is needed — but the same bounds apply."""
    if role not in WEB_GRANTABLE_ROLES:
        raise IAMError(f"the web tier may change only {' or '.join(WEB_GRANTABLE_ROLES)}, not "
                       f"{role!r}. Use the CLI: sudo agenti admin bind user {principal} "
                       f"--role operator")
    if resource != ORG_RESOURCE:
        raise IAMError(f"resource must be {ORG_RESOURCE!r}, not {resource!r}")
    validate_name(principal, "user")
    _require_principal(conn, principal)
    cur_role = conn.execute("SELECT role FROM principals WHERE name=?",
                            (principal,)).fetchone()["role"]
    if cur_role == "operator":
        return {"principal": principal, "role": role, "resource": resource,
                "effect": "allow", "removed": False}
    set_principal_role(conn, principal, "operator", by)
    return {"principal": principal, "role": role, "resource": resource,
            "effect": "allow", "removed": True}


def web_rename_principal(conn, runtime, old: str, new: str, resource: str, grant_id: str) -> dict:
    """The web-reachable form of rename_principal(): consumes a single-use
    action grant (minted by agenti-authd only after the approver
    re-entered their password and a fresh 2FA code) and re-checks, fresh,
    that the approver holds iam:manage on `resource`. The approver, not
    anything the API claims, becomes the recorded actor."""
    action = {"op": "rename-principal", "principal": old, "new_name": new, "resource": resource}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    return {**rename_principal(conn, runtime, old, new, approver), "approved_by": approver}


def web_delete_principal(conn, runtime, name: str, resource: str, grant_id: str) -> dict:
    """The web-reachable form of delete_principal() — same grant-and-
    re-check shape as web_rename_principal() above."""
    action = {"op": "delete-principal", "principal": name, "resource": resource}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    return {**delete_principal(conn, runtime, name, approver), "approved_by": approver}


def web_disable_principal(conn, runtime, name: str, resource: str, grant_id: str) -> dict:
    """Disable an account from the web. Disabling only removes authority, so
    invariant 9 would allow it bare; the operator asked for the same fresh
    password + 2FA/passkey check as re-enable anyway (review 2026-11-08), so a
    stolen session cannot lock the team out one account at a time. The usual
    two lockout refusals (yourself, the last admin) still apply."""
    action = {"op": "disable-principal", "principal": name, "resource": resource}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    set_principal_active(conn, name, False, approver)
    return {"principal": name, "active": False, "approved_by": approver}


def web_enable_principal(conn, runtime, name: str, resource: str, grant_id: str) -> dict:
    """Re-enable a disabled account, grant-gated like rename/delete. Enabling
    RESTORES authority (whatever role the account kept), so
    it is never a plain web action: a single-use grant from a fresh password
    + 2FA/passkey check, and the approver must hold iam:manage on `resource`."""
    action = {"op": "enable-principal", "principal": name, "resource": resource}
    approver = _consume_admin_grant(conn, runtime, grant_id, action, resource, named=True)
    set_principal_active(conn, name, True)
    return {"principal": name, "active": True, "approved_by": approver}


# ---------------------------------------------------------------------------
# WebAuthn / passkeys — credential storage, challenges, and the grant-bound
# registration commit. The actual cryptographic verification (CBOR/COSE
# parsing, ECDSA signature checks) lives entirely in webauthn_lite.py and
# runs inside agenti-authd, which is the only process with both the identity
# data AND the `cryptography` dependency needed to check it. This module
# never imports webauthn_lite and never touches raw key bytes — everything
# here works with opaque base64url TEXT, the same way it never decodes an
# API key's secret bytes either.
# ---------------------------------------------------------------------------
WEBAUTHN_CHALLENGE_TTL_S = 120  # same reasoning as ACTION_GRANT_TTL_S: long
                                # enough for a real biometric ceremony, short
                                # enough that an abandoned one isn't a door
WEBAUTHN_ENABLED_KEY = "webauthn-enabled"
WEBAUTHN_REGISTER_OP = "webauthn_register"


def webauthn_enabled(conn) -> bool:
    """Default OFF, unlike require-2fa's default ON — passkeys need a real
    domain and certificate an admin must deliberately configure first (see
    `agenti gui configure --hostname`), so 'available at all' is an opt-in, not an
    opt-out. Checked by agenti-authd on every WebAuthn op, alongside the
    structural AGENTI_HOSTNAME gate — two independent, honestly-worded
    reasons a caller can be refused."""
    return get_setting(conn, WEBAUTHN_ENABLED_KEY, "") == "on"


def set_webauthn_enabled(conn, enabled: bool) -> None:
    """The one settings-table write for this feature the API may invoke
    (`set-webauthn`, excluded from IAM_WRITE_VERBS the same deliberate way
    set-limit already is) — a feature flag, not a grant of authority to any
    specific principal, so it fits the existing set-limit carve-out rather
    than set-policy's blanket refusal."""
    set_setting(conn, WEBAUTHN_ENABLED_KEY, "on" if enabled else "off")


def _webauthn_challenge_hash(challenge_b64: str) -> str:
    return hashlib.sha256(challenge_b64.encode("ascii")).hexdigest()


def mint_webauthn_challenge(runtime, *, purpose: str, principal: str | None = None) -> str:
    """`purpose` is 'register', 'login', or 'reauth'. Returns the base64url
    challenge to hand to the browser; only its HASH is stored, single-use,
    short TTL — the exact shape mint_enrolment_token/mint_action_grant
    already use. Called by agenti-authd (op_webauthn_register_begin/
    op_webauthn_login_begin/op_approve_action_webauthn_begin), which owns
    runtime.db outright.

    'reauth' is a passkey standing in for the password + 2FA a web grant
    requires (its possession and user-verification check is what lets a
    passkey replace them at sign-in too). Scoped to a known principal, like
    'register', not discoverable like 'login'."""
    if purpose not in ("register", "login", "reauth"):   # not an assert: -O strips those
        raise IAMError(f"unknown passkey challenge purpose {purpose!r}")
    challenge_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    now = time.time()
    runtime.execute(
        "INSERT INTO webauthn_challenges(challenge_hash, principal, purpose, created_at, expires_at)"
        " VALUES (?,?,?,?,?)",
        (_webauthn_challenge_hash(challenge_b64), principal, purpose, now, now + WEBAUTHN_CHALLENGE_TTL_S))
    runtime.execute("DELETE FROM webauthn_challenges WHERE expires_at < ?", (now - 3600,))
    runtime.commit()
    return challenge_b64


def consume_webauthn_challenge(runtime, challenge_b64: str, *, purpose: str,
                                principal: str | None = None) -> None:
    """Raises IAMError if the challenge is unknown, expired, already used, of
    the wrong purpose, or (for a registration challenge) issued for a
    different principal. Marked used BEFORE any of those checks run — a
    WebAuthn ceremony gets exactly one attempt per challenge regardless of
    why it fails, the same single-use discipline every other short-lived
    token in this file follows."""
    h = _webauthn_challenge_hash(challenge_b64)
    row = runtime.execute(
        "SELECT principal, purpose, expires_at, used_at FROM webauthn_challenges"
        " WHERE challenge_hash=?", (h,)).fetchone()
    if row is None:
        raise IAMError("unknown WebAuthn challenge — start the ceremony again")
    cur = runtime.execute("UPDATE webauthn_challenges SET used_at=? WHERE challenge_hash=?"
                          " AND used_at IS NULL", (time.time(), h))
    runtime.commit()
    if row["used_at"] is not None or cur.rowcount != 1:
        raise IAMError("this WebAuthn challenge was already used — start the ceremony again")
    if row["expires_at"] < time.time():
        raise IAMError("this WebAuthn challenge has expired — start the ceremony again")
    if row["purpose"] != purpose:
        raise IAMError("WebAuthn challenge purpose mismatch — start the ceremony again")
    if purpose in ("register", "reauth") and row["principal"] != principal:
        raise IAMError("this WebAuthn challenge was not issued for this account")


def has_passkey(conn, principal: str) -> bool:
    return conn.execute("SELECT 1 FROM passkeys WHERE principal=? LIMIT 1",
                        (principal,)).fetchone() is not None


def list_passkeys(conn, principal: str, runtime=None) -> list[dict]:
    """Self-service device list. `runtime`, if given, fills in last_used_at
    from passkey_state — optional because a caller that only has `conn`
    (read-only iam.db) can still list names/dates without it."""
    rows = conn.execute(
        "SELECT credential_id, alg, name, created_at, created_by FROM passkeys"
        " WHERE principal=? ORDER BY created_at", (principal,)).fetchall()
    out = []
    for r in rows:
        last_used = None
        if runtime is not None:
            st = runtime.execute("SELECT last_used_at FROM passkey_state WHERE credential_id=?",
                                 (r["credential_id"],)).fetchone()
            last_used = st["last_used_at"] if st else None
        out.append({"credential_id": r["credential_id"], "alg": r["alg"],
                    "name": r["name"] or "", "created_at": r["created_at"],
                    "created_by": r["created_by"], "last_used_at": last_used})
    return out


def webauthn_register_action(principal: str, credential_id: str, alg: str, x: str, y: str,
                              sign_count: int) -> dict:
    """The exact shape agenti-authd hashes when it mints a registration grant
    (after running the REAL cryptographic verification in webauthn_lite.py),
    and that passkey_commit() below re-derives from its own CLI arguments
    before spending the grant. A mismatch — the API altering any field in
    between — means consume_action_grant refuses outright, the same
    protection web_bind() already gets from this exact mechanism."""
    return {"op": WEBAUTHN_REGISTER_OP, "principal": principal, "credential_id": credential_id,
            "alg": alg, "x": x, "y": y, "sign_count": sign_count}


def passkey_commit(conn, runtime, principal: str, credential_id: str, alg: str, x: str, y: str,
                    sign_count: int, name: str, grant_id: str) -> dict:
    """Write a newly-registered passkey. Trusts nothing about the caller's
    claim that these fields are genuine — only that a valid, unspent action
    grant exists for EXACTLY this action, which only agenti-authd could have
    minted, and only after it verified a real attestation. Mirrors web_bind's
    shape precisely: the grant is what makes an API-reachable identity write
    safe, not anything the API itself asserts."""
    _require_principal(conn, principal)
    action = webauthn_register_action(principal, credential_id, alg, x, y, sign_count)
    approver = consume_action_grant(runtime, grant_id, action)
    if approver != principal:
        # Should be structurally impossible (the grant is minted for the same
        # principal that just re-authenticated as themselves) — checked
        # anyway, the same "don't trust the relay" posture as everywhere else
        # in this function.
        raise IAMError("this approval grant was not issued for this account — refusing")
    try:
        conn.execute(
            "INSERT INTO passkeys(credential_id, principal, alg, pubkey_x, pubkey_y,"
            " name, created_at, created_by) VALUES (?,?,?,?,?,?,?,?)",
            (credential_id, principal, alg, x, y, name or "", time.time(), principal))
        conn.commit()
    except sqlite3.IntegrityError:
        raise IAMError("this device is already registered as a passkey. If it's meant "
                       "to be for a different account, remove the existing registration "
                       "first.")
    runtime.execute(
        "INSERT INTO passkey_state(credential_id, sign_count, last_used_at) VALUES (?,?,NULL)"
        " ON CONFLICT(credential_id) DO UPDATE SET sign_count=excluded.sign_count",
        (credential_id, sign_count))
    runtime.commit()
    return {"credential_id": credential_id, "principal": principal, "alg": alg, "name": name or ""}


def remove_own_passkey(conn, runtime, principal: str, credential_id: str) -> bool:
    """Self-service removal (`self passkey-remove`) — `principal` must
    already be the reauthenticated caller. Returns False if no such passkey
    exists FOR THIS principal; a credential id belonging to someone else
    looks identical to a nonexistent one, on purpose."""
    row = conn.execute("SELECT 1 FROM passkeys WHERE credential_id=? AND principal=?",
                       (credential_id, principal)).fetchone()
    if row is None:
        return False
    conn.execute("DELETE FROM passkeys WHERE credential_id=?", (credential_id,))
    conn.commit()
    _runtime_best_effort(runtime, [("DELETE FROM passkey_state WHERE credential_id=?", (credential_id,))])
    # Removing a passkey is what you do when it is lost or stolen: a session
    # someone opened with it must not outlive it (audit run 1).
    _revoke_sessions(runtime, principal)
    return True


def reset_passkeys(conn, runtime, principal: str) -> int:
    """Root break-glass (mirrors reset_totp): remove EVERY passkey for this
    principal — 'lost every device, need a clean slate.' CLI-only, never
    reachable by the API — it lives under `principal`, which IAM_WRITE_VERBS
    refuses outright, the same place reset-2fa already lives."""
    _require_principal(conn, principal)
    ids = [r["credential_id"] for r in
           conn.execute("SELECT credential_id FROM passkeys WHERE principal=?", (principal,))]
    conn.execute("DELETE FROM passkeys WHERE principal=?", (principal,))
    conn.commit()
    if ids:
        _runtime_best_effort(runtime, [("DELETE FROM passkey_state WHERE credential_id=?", (i,))
                                       for i in ids])
        _revoke_sessions(runtime, principal)
    return len(ids)




def issue_key(conn, principal: str, actor: str, *, expires_days: int | None = None) -> str:
    row = conn.execute("SELECT active FROM principals WHERE name=?", (principal,)).fetchone()
    if row is None:
        raise IAMError(f"no user named {principal!r}. "
                       f"Create it: sudo agenti admin user add {principal}")
    if not row["active"]:
        raise IAMError(f"principal {principal!r} is disabled — enable it first: "
                       f"sudo agenti admin user enable {principal}")
    full, prefix, key_hash = generate_key()
    expires = time.time() + expires_days * 86400 if expires_days else None
    conn.execute("INSERT INTO api_keys(prefix, principal, key_hash, created_at, created_by,"
                 " expires_at) VALUES (?,?,?,?,?,?)",
                 (prefix, principal, key_hash, time.time(), actor, expires))
    conn.commit()
    return full


def revoke_key(conn, prefix: str) -> None:
    if conn.execute("UPDATE api_keys SET revoked_at=? WHERE prefix=? AND revoked_at IS NULL",
                    (time.time(), prefix)).rowcount == 0:
        raise IAMError(f"no active key with prefix {prefix!r}. "
                       f"See: sudo agenti admin list-keys")
    conn.commit()


def bootstrap(conn, principal: str, actor: str) -> str:
    """First-run setup: an admin user and its first API key.

    Idempotent: refuses to re-mint if the principal already has an active key,
    so an accidental second run cannot silently hand out a second admin
    credential.
    """
    validate_name(principal, "user")
    if conn.execute("SELECT 1 FROM principals WHERE name=?", (principal,)).fetchone() is None:
        add_principal(conn, principal, "user", actor, role="admin")
    else:
        set_principal_role(conn, principal, "admin", actor)
    existing = conn.execute(
        "SELECT count(*) AS n FROM api_keys WHERE principal=? AND revoked_at IS NULL"
        " AND (expires_at IS NULL OR expires_at > ?)", (principal, time.time())).fetchone()
    if existing["n"]:
        raise IAMError(
            f"principal {principal!r} already has {existing['n']} active key(s) — refusing to\n"
            f"mint another silently. To rotate:\n"
            f"  sudo agenti admin list-keys --user {principal}\n"
            f"  sudo agenti admin revoke-key <prefix>\n"
            f"  sudo agenti admin issue-key --user {principal}")
    return issue_key(conn, principal, actor)


# ---------------------------------------------------------------------------
# CLI entry point — `agenti admin ...` dispatches here.
#
# Argument parsing lives in Python rather than bash for the same reason
# new_agent.py's does: this is a dozen subcommands with typed options and real
# validation, and reimplementing that in a case statement is how you get the
# class of bug the 2026-09-20 CLI audit found. shared/agenti stays a thin
# forwarder.
#
# Every subcommand supports --json, so the API's own `agenti admin ...` calls
# and a human at a terminal get the same data in the shape each needs.
# ---------------------------------------------------------------------------
# The public vocabulary is "user" (operator decision, 2026-10-19).
#
# Everything an operator can type or read says "user": CLI verbs and flags,
# --json keys, error text. Inside, the store keeps "principal" (the iam.db
# tables and columns, the Python names, the `subject_kind` value stored in
# `bindings`, and the op names and keys of the grant actions that agenti-authd binds a grant
# to) -- renaming those buys nothing and a mistake in a hash-bound action would
# break approvals. One small function is the whole boundary:
#
#   public_json()     every --json document goes out with "user" keys.
# (The old "principal" spellings of the verbs and --principal were accepted
# for a while after the rename and are retired.)
# ---------------------------------------------------------------------------


_ENV_ARG = re.compile(r"@env:(AGENTI_ARG_[0-9]{1,3})")


def resolve_env_args(argv: list[str]) -> list[str]:
    """The web tier's bridge (api_bridge.py) moves every secret out of the
    command line into the root process's environment, so no password, code,
    link token or grant reaches sudo's log or /proc/<pid>/cmdline (audit run 1,
    N05). It leaves `@env:AGENTI_ARG_<n>` in its place, alone or after
    `--option=`; this puts the value back. Only that exact name pattern is
    read, never an arbitrary variable."""
    def one(arg: str) -> str:
        name, eq, val = arg.partition("=") if arg.startswith("--") else ("", "", arg)
        m = _ENV_ARG.fullmatch(val)
        if not m:
            return arg
        value = os.environ.get(m.group(1))
        if value is None:
            raise SystemExit(f"error: {m.group(1)} was not passed — this call must come through the bridge")
        return f"{name}={value}" if eq else value
    return [one(a) for a in argv]




def public_json(obj):
    """The document a --json call prints: "principal" keys become "user", and a
    binding's stored subject_kind 'principal' reads 'user'. A dict that already
    has a "user" key keeps both rather than lose one."""
    if isinstance(obj, list):
        return [public_json(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        if k == "principal" and "user" not in obj:
            k = "user"
        if k == "subject_kind" and v == "principal":
            v = "user"
        out[k] = public_json(v)
    return out




def _main() -> int:  # pragma: no cover - exercised via the CLI
    import argparse
    import getpass
    import json as _json

    class _JsonAwareArgumentParser(argparse.ArgumentParser):
        """A parse error is still one JSON object on stdout under --json
        (argparse's own error() always prints to stderr). There is no parsed
        namespace yet, so it looks at sys.argv. Subparsers inherit it."""
        def error(self, message):
            if "--json" in sys.argv:
                print(_json.dumps({"error": message}))
                self.exit(2)
            super().error(message)

    # The parser is built for the ONE command asked for (the other 60-odd
    # subparsers cost most of an admin call's time on the Pi); anything less
    # certain (no command, an unknown one, top-level --help) builds them all.
    # The top-level usage still lists every command: argparse prints its
    # choices as {a,b,...}, and that exact string is given as the metavar.
    def _chosen_command(args):
        i = 0
        while i < len(args):
            tok = args[i]
            if tok == "--json" or tok.startswith("--actor="):
                i += 1
            elif tok == "--actor":
                i += 2
            elif tok.startswith("-"):
                return None
            else:
                return tok
        return None

    def _build(selected):
        ap = _JsonAwareArgumentParser(allow_abbrev=False, 
            prog="agenti admin",
            description="Identity and access management for Agenti.\n\n"
                        "Users are WHO acts. Each user has one of two roles, operator\n"
                        "or admin (bind sets it). Nothing else grants access.",
            formatter_class=argparse.RawDescriptionHelpFormatter)
        ap.add_argument("--json", action="store_true", help="machine-readable output")
        ap.add_argument("--actor", default=os.environ.get("SUDO_USER", "root"),
                        help="who is making this change (recorded in the store)")
        sub = ap.add_subparsers(dest="cmd", required=True)

        def add(name, help_):
            return sub.add_parser(name, allow_abbrev=False, help=help_)
        names = []

        def _want(name):
            names.append(name)
            return selected is None or name == selected


        if _want("user"):
            p = add("user", "create and manage identities")
            ps = p.add_subparsers(dest="sub", required=True)
            q = ps.add_parser("add", allow_abbrev=False); q.add_argument("name")
            q.add_argument("--kind", choices=("user", "service"), default="user")
            ps.add_parser("list", allow_abbrev=False)
            for verb in ("disable", "enable", "set-password", "enroll-2fa", "reset-2fa",
                         "reset-passkeys"):
                q = ps.add_parser(verb, allow_abbrev=False); q.add_argument("name")
                if verb == "set-password":
                    # setup checks the password first, then hands it over here: on
                    # stdin, never in argv (sudo logs argv; /proc shows it).
                    q.add_argument("--password-stdin", action="store_true",
                                   help="read the password (one line) from standard input")

        if _want("bind"):
            q = add("bind", "set a user's role (operator or admin)")
            q.add_argument("subject_kind", choices=("user",), help="always 'user'")
            q.add_argument("subject", metavar="user")
            q.add_argument("--role", required=True, choices=WEB_GRANTABLE_ROLES)

        if _want("bindings"):
            q = add("bindings", "list users and their roles")
            q.add_argument("--user", dest="principal", metavar="USER")

        # ---- the bounded web grant --------------------------------------------
        if _want("web-bind"):
            q = add("web-bind", "set operator or admin on a user via an approval grant "
                    "that agenti-authd minted after the approving admin re-entered their "
                    "password and 2FA code.")
            q.add_argument("principal", metavar="user")
            q.add_argument("--role", required=True, choices=WEB_GRANTABLE_ROLES)
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")
        if _want("web-unbind"):
            q = add("web-unbind", "demote a user back to operator. No grant needed — "
                    "removing authority is fail-safe.")
            q.add_argument("principal", metavar="user")
            q.add_argument("--role", required=True, choices=WEB_GRANTABLE_ROLES)
            q.add_argument("--by", help="the signed-in admin who asked (for the account history)")

        # ---- WebAuthn / passkeys: authd verifies, root commits. passkey-commit's
        # grant comes from authd's op_webauthn_register_finish (after real
        # cryptographic verification), bound to the exact verified fields.
        if _want("passkey-commit"):
            q = add("passkey-commit", "record a newly-verified passkey credential. Only "
                    "callable with a valid, unspent registration grant from agenti-authd "
                    "— the API's own claims about the credential are never trusted.")
            q.add_argument("principal", metavar="user")
            q.add_argument("--credential-id", required=True)
            q.add_argument("--alg", required=True)
            q.add_argument("--x", required=True, help="base64url public key x-coordinate")
            q.add_argument("--y", required=True, help="base64url public key y-coordinate")
            q.add_argument("--sign-count", type=int, required=True)
            q.add_argument("--name", default="", help="a friendly label ('iPhone', "
                           "'MacBook Pro') — not cryptographically verified, purely cosmetic")
            q.add_argument("--grant", required=True, help="the registration grant id from agenti-authd")

        if _want("passkey-list"):
            q = add("passkey-list", "list a user's registered passkeys (read-only "
                    "twin of the self-service list — see list-users' comment for "
                    "why this is its own top-level verb)")
            q.add_argument("principal", metavar="user")

        if _want("issue-key"):
            q = add("issue-key", "mint an API key (printed once, never recoverable)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
            q.add_argument("--expires-days", type=int)
        if _want("revoke-key"):
            q = add("revoke-key", "revoke a key by prefix"); q.add_argument("prefix")
        if _want("list-keys"):
            q = add("list-keys", "list keys and when they were last used")
            q.add_argument("--user", dest="principal", metavar="USER")

        # A read-only top-level twin of `user list`: refuse_iam_writes_from_api
        # matches the top-level verb, and `user` is refused to the API whatever
        # its sub-verb.
        if _want("list-users"):
            q = add("list-users", "list users (read-only twin of "
                "`user list`, callable by the API — see the comment above)")

        # ---- self-service: its own verb, NOT in shared/agenti's IAM_WRITE_VERBS,
        # so the web GUI can offer it. Every subcommand re-proves the CURRENT
        # credential (reauthenticate_self) before touching anything: the web tier
        # can invoke it, but cannot forge what only the person holds.
        if _want("self"):
            p = add("self", "change your OWN password or 2FA — requires proving the "
                    "current credential first; used by the web GUI's self-service "
                    "account page")
            ss = p.add_subparsers(dest="sub", required=True)

            q = ss.add_parser("password-start", allow_abbrev=False, help="prove it's you before choosing a "
                              "new password: writes NOTHING, returns a single-use grant "
                              f"(valid {ACTION_GRANT_TTL_S}s) that 'self password --grant' spends")
            q.add_argument("name")
            q.add_argument("--current", default="", help="your CURRENT password (or --reauth)")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — required if 2FA is enrolled")
            q.add_argument("--addr", default="")

            q = ss.add_parser("password", allow_abbrev=False, help="change your own password")
            q.add_argument("name")
            q.add_argument("--grant", default="", help="the grant 'self password-start' returned "
                           "(instead of --current/--totp/--reauth)")
            q.add_argument("--current", default="", help="your CURRENT password (or --reauth)")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--new", required=True)
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — "
                           "required if 2FA is enrolled")
            q.add_argument("--addr", default="", help="caller's source address, for "
                           "the same throttling a real login gets")

            q = ss.add_parser("mfa-start", allow_abbrev=False, help="begin enrolling/re-enrolling 2FA. "
                              "Writes NOTHING — returns a candidate secret; call "
                              "mfa-confirm with a code generated from it to actually "
                              "turn it on")
            q.add_argument("name")
            q.add_argument("--current", default="")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — "
                           "required if 2FA is ALREADY enrolled, so re-enrolling "
                           "needs proof of the OLD factor, not just the password")
            q.add_argument("--addr", default="")

            q = ss.add_parser("mfa-confirm", allow_abbrev=False, help="finish 2FA enrollment: consumes the "
                              "single-use grant mfa-start minted (proof the "
                              "re-authentication already happened there) and proves "
                              "the secret from mfa-start was actually captured "
                              "correctly before it takes effect")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the grant id mfa-start returned")
            q.add_argument("--secret", required=True, help="the secret mfa-start returned")
            q.add_argument("--code", required=True, help="a CURRENT code generated "
                           "from that secret")

            q = ss.add_parser("passkey-remove", allow_abbrev=False, help="remove one of your own registered "
                              "passkeys. Registering a NEW one is not here — that goes "
                              "through agenti-authd (a real cryptographic ceremony, not "
                              "a password-gated write) and lands via `passkey-commit`.")
            q.add_argument("name")
            q.add_argument("--current", default="")
            q.add_argument("--reauth", default="", help="a passkey re-authentication token (instead of --current/--totp)")
            q.add_argument("--totp", help="a current 2FA code (or recovery code) — "
                           "required if 2FA is enrolled")
            q.add_argument("--credential-id", required=True)
            q.add_argument("--addr", default="")

        # ---- admin actions the web GUI may take: each its own top-level verb (not
        # a subcommand of the refused `user`), each either grant-gated from the
        # web (create-user, disable-user, the approve-* verbs) or granting nothing.
        if _want("approve-engagement"):
            q = add("approve-engagement", "consume a web grant to set or approve the engagement "
                    "(called by the CLI, never directly)")
            q.add_argument("change", choices=("set", "approve", "approve-pending", "reject-pending",
                                              "withdraw-pending"))
            q.add_argument("bound", help="the change's SHA-256 (set) or the reviewed digest (the others)")
            q.add_argument("--grant", required=True)

        if _want("create-user"):
            q = add("create-user", "create a new user account")
            q.add_argument("name")
            q.add_argument("--role", choices=WEB_GRANTABLE_ROLES, default="operator",
                           help="initial role (default: operator)")
            q.add_argument("--kind", choices=("user", "service"), default="user")
            q.add_argument("--no-link", action="store_true",
                           help="skip minting an enrollment link (e.g. for a service "
                                "user, which authenticates with a key, not a "
                                "password)")
            q.add_argument("--grant", help="from the web: the re-authenticated approval "
                                           "(op create-user) for exactly this name, kind and role")

        if _want("disable-user"):
            q = add("disable-user", "disable one user (fail-safe: only "
                    "removes authority)")
            q.add_argument("name")
            q.add_argument("--by", help="the account performing this (refuses disabling yourself)")
            q.add_argument("--grant", help="from the web (required there): the re-authenticated "
                                           "approval (op disable-principal) for exactly this account")

        if _want("mint-enrolment-link"):
            q = add("mint-enrolment-link", "issue a fresh one-time enrollment link "
                    "for an existing user with no password yet (e.g. a link "
                    "that expired before they used it)")
            q.add_argument("name")

        # ---- rename/delete a user: grant-gated ONLY, with no grant-less root form
        # (a rename re-points an identity every record refers to; a delete is
        # irreversible).
        if _want("rename-user"):
            q = add("rename-user", "rename a user's real login name — "
                    "every binding, key, passkey and per-user setting moves "
                    "with it — on the strength of an approval grant agenti-authd "
                    "minted after the approving admin re-entered their password "
                    "and 2FA code")
            q.add_argument("old_name"); q.add_argument("new_name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("delete-user"):
            q = add("delete-user", "PERMANENTLY delete a user — every "
                    "credential, key and setting of theirs, genuinely gone. Audit "
                    "logs, run history, team chat and reports keep the name they "
                    "recorded; a tombstone is left so it can never be reissued. "
                    "Same grant requirement as rename-user above.")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("enable-user"):
            q = add("enable-user", "re-enable a disabled user — grant-gated "
                    "ONLY (enabling restores whatever access the account kept). Same "
                    "grant requirement as delete-user above. From a terminal "
                    "as root, `user enable <name>` still works directly.")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("user-history"):
            q = add("user-history", "read-only: every user rename/hard-"
                    "delete ever recorded, for the (deleted)/(now <new>) annotation")

        # ---- reset a DIFFERENT user's password or MFA: grant-gated ONLY, admin
        # only, two separate verbs (resetting one never touches the other).
        if _want("reset-user-password"):
            q = add("reset-user-password", "reset a DIFFERENT user's "
                    "password — either set an exact new value directly (--new), or "
                    "mint a one-time link for them to set their own (--link, valid "
                    f"{PASSWORD_RESET_TOKEN_TTL_S // 3600}h) — on the strength of an "
                    "approval grant agenti-authd minted after the approving admin "
                    "re-entered their own password and 2FA code. Admin only. "
                    "See reset-user-mfa "
                    "for the separate 2FA/passkey reset.")
            q.add_argument("name")
            q.add_argument("--new", help="set this exact password directly")
            q.add_argument("--link", action="store_true", help="mint a one-time "
                           "reset link instead — pass exactly one of --new/--link")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("reset-user-mfa"):
            q = add("reset-user-mfa", "clear a DIFFERENT user's 2FA "
                    "entirely — every TOTP secret and passkey — forcing them to "
                    "re-register at their next login if the require-2fa policy "
                    "applies to them. Deliberately separate from "
                    "reset-user-password above; same grant requirement, "
                    "global-admin only.")
            q.add_argument("name")
            q.add_argument("--grant", required=True, help="the approval grant id from agenti-authd")

        if _want("password-reset-check"):
            q = add("password-reset-check", "is this password reset token still "
                    "valid, and for whom? Mirrors enrol-check.")
            q.add_argument("token")

        if _want("password-reset-consume"):
            q = add("password-reset-consume", "set a new password using a one-time "
                    "reset token, then burn it — the target account's OWN action, "
                    "no existing credential required. Mirrors enrol-consume, but "
                    "for an already-enrolled account and password only.")
            q.add_argument("token")
            q.add_argument("--new", required=True, help="the new password")

        if _want("user-exists"):
            q = add("user-exists", "read-only: does this user exist? (what the CLI checks "
                    "before acting on a user's runs)")
            q.add_argument("name")

        if _want("dashboard-access"):
            q = add("dashboard-access", "read-only: may VIEWER open TARGET's dashboard "
                    "(see their runs, stop / mark complete, manage their kept files)?")
            q.add_argument("viewer"); q.add_argument("target")

        if _want("approve-context-edit"):
            q = add("approve-context-edit", "consume an edit-context approval grant for "
                    "exactly this change and return who approved it — does not write the "
                    "file itself (agenti admin context-web does, after this succeeds)")
            q.add_argument("change", choices=("set", "reset", "revert"))
            q.add_argument("kind", choices=("system-prompt", "skills", "platform-skills", "org"))
            q.add_argument("--agent", default=None)
            q.add_argument("--text-file", default=None, help="the new text (set only); its hash must match the grant")
            q.add_argument("--version", default=None, help="the version id (revert only)")
            q.add_argument("--grant", required=True)

        if _want("approve-agent-build"):
            q = add("approve-agent-build", "consume a build/update/remove-agent or edit-catalog approval "
                    "grant for exactly this agent or program (and this spec's SHA-256) and return "
                    "who approved it — agenti admin agent-build / catalog do the work")
            q.add_argument("change", choices=("build", "update", "remove", "catalog-add", "catalog-update", "catalog-remove"))
            q.add_argument("name")
            q.add_argument("--sha256", default=None)
            q.add_argument("--grant", required=True)

        if _want("approve-vault-enable"):
            q = add("approve-vault-enable", "consume a vault-enable approval grant for exactly this "
                    "container size and return who approved it — agenti vault enable does the work")
            q.add_argument("--size", required=True)
            q.add_argument("--grant", required=True)

        if _want("approve-keys"):
            q = add("approve-keys", "consume a keys-unlock or keys-seal approval grant and return who "
                    "approved it — agenti keys does the work")
            q.add_argument("--op", required=True, choices=KEYS_OPS)
            q.add_argument("--grant", required=True)

        if _want("approve-api-key"):
            q = add("approve-api-key", "consume a set-api-key approval grant for exactly this key "
                    "(its SHA-256) and return who approved it — agenti admin set-api-key does the work")
            q.add_argument("--sha256", required=True)
            q.add_argument("--grant", required=True)

        if _want("setup-code"):
            q = add("setup-code", "show the first-run setup code the GUI's setup page asks for "
                    "(made if there is none); refused once an admin can sign in")
            q.add_argument("--new", action="store_true", help="replace it with a fresh code")
            q.add_argument("--clear", action="store_true",
                           help="delete it (done by itself once an admin can sign in)")

        if _want("setup-first-admin"):
            q = add("setup-first-admin", "from the GUI's setup page: spend a setup-code grant to "
                    "create the first admin and return its one-time enrollment link")
            q.add_argument("name")
            q.add_argument("--grant", required=True)

        if _want("approve-exploit-action"):
            q = add("approve-exploit-action", "consume an action-approve/action-reject approval "
                    "grant for exactly this pending request "
                    "and return who approved it — agenti <agent> action-approve / action-reject do the work")
            q.add_argument("decision", choices=("approve", "reject"))
            q.add_argument("agent")
            q.add_argument("request_id")
            q.add_argument("options_hash")
            q.add_argument("--owner", required=True, help="the user whose run holds the request")
            q.add_argument("--grant", required=True)

        # ---- enrollment link consumption: no existing credential to prove, only
        # the link itself (single-use, short-lived, high-entropy; generic failures).
        if _want("enrol-check"):
            q = add("enrol-check", "is this enrollment token still valid, and for whom?")
            q.add_argument("token")

        if _want("enrol-consume"):
            q = add("enrol-consume", "set the initial password (and, optionally, "
                    "first 2FA factor) an enrollment token names, then burn it")
            q.add_argument("token")
            q.add_argument("--new", required=True, help="the new account's first password")
            q.add_argument("--totp-secret", help="enroll 2FA in the same step — the "
                           "secret shown to the user (see 'self mfa-start')")
            q.add_argument("--totp-code", help="a current code generated from --totp-secret")

        # ---- numeric limits ---------------------------------------------------
        # set-limit is not in shared/agenti's IAM_WRITE_VERBS: it changes a
        # numeric quota, never a permission.
        if _want("set-limit"):
            q = add("set-limit", "set a numeric limit: "
                    "outputs-bytes-total or outputs-bytes-per-operator (each a "
                    "platform default), optionally suffixed :<name> for one person's "
                    "override. The value 'default' removes the row — that person "
                    "follows the platform value again, or the platform falls back to the "
                    "built-in default")
            q.add_argument("key"); q.add_argument("value", type=limit_value,
                                                  help="a whole number, or 'default'")
        if _want("set-webauthn"):
            q = add("set-webauthn", "turn WebAuthn/passkey sign-in on or off, platform-wide. "
                    "A feature flag, not a permission grant — same carve-out reasoning as "
                    "set-limit, which is why this is API-reachable while set-policy is not. "
                    "Passkeys also need a real domain "
                    "(sudo agenti gui configure --hostname <domain>); this toggle does nothing without one.")
            q.add_argument("value", choices=("on", "off"))
        if _want("outputs-usage"):
            q = add("outputs-usage", "the permanent Outputs store's two-level quota: "
                    "the organization's total usage, and optionally one "
                    "operator's own share of it")
            q.add_argument("--user", dest="principal", metavar="USER", help="also show this operator's own usage/limit")
        if _want("outputs-view"):
            q = add("outputs-view", "one operator's promoted outputs together with the Outputs "
                    "quota (outputs-list and outputs-usage in one call; the Outputs page's read)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
        if _want("outputs-list"):
            q = add("outputs-list", "promoted outputs in the permanent store")
            q.add_argument("--user", dest="principal", metavar="USER", help="only this operator's own (default: everyone's)")
        if _want("outputs-delete"):
            q = add("outputs-delete", "delete one or more promoted outputs — the owner's, "
                    "or anyone's with iam:manage (CLAUDE.md decision 5: the Outputs page's "
                    "multi-select is one call, not N)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
            q.add_argument("name", nargs="+", help="one or more output names")
            q.add_argument("--by", required=True, help="the user asking")
        if _want("outputs-path"):
            q = add("outputs-path", "resolve ONE promoted output's real path, without "
                    "touching it — same ownership check as outputs-delete, read-only "
                    "(phase 7 of the generic-launcher arc: what a download route resolves "
                    "before shared/agenti cats the file)")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
            q.add_argument("name"); q.add_argument("--by", required=True,
                                                   help="the user asking")

        if _want("can"):
            q = add("can", "explain an authorization decision")
            q.add_argument("principal", metavar="user"); q.add_argument("permission")
        if _want("bootstrap"):
            q = add("bootstrap", "first-run setup: roles, an admin user, its first key")
            q.add_argument("--user", dest="principal", metavar="USER", required=True)
        if _want("set-policy"):
            q = add("set-policy", "change a platform policy")
            q.add_argument("key"); q.add_argument("value", choices=("on", "off"))
        if _want("permissions"):
            add("permissions", "list the permission catalog")
        if _want("policy"):
            add("policy", "show current platform policies")
        if _want("engagement-policy"):
            add("engagement-policy", "the engagement-second-approver policy and who could approve "
                "(read-only; the root CLI asks before an engagement write)")
        if _want("authz-log"):
            q = add("authz-log", "recent authorization decisions, allows AND denies")
            q.add_argument("-n", type=int, default=50)
            q.add_argument("--user", dest="principal", metavar="USER")
            q.add_argument("--denied-only", action="store_true",
                           help="only refusals — the signal that a binding is wrong or "
                                "someone is probing")

        if selected is not None:
            if selected not in names:
                return _build(None)
            sub.metavar = "{" + ",".join(names) + "}"
        return ap

    ap = _build(_chosen_command(resolve_env_args(sys.argv[1:])))
    a = ap.parse_args(resolve_env_args(sys.argv[1:]))

    def emit(obj, lines: Iterable[str] = ()) -> int:
        if a.json:
            print(_json.dumps(public_json(obj)))
        else:
            for line in lines:
                print(line)
        return 0

    rt_hint = " It is created at install; recreate it with: sudo dpkg-reconfigure agenti"

    @contextlib.contextmanager
    def runtime_store(hint: str = ""):
        """runtime.db for one verb, closed afterwards; failing to open is an IAMError."""
        try:
            rt = open_runtime()
        except Exception as e:
            raise IAMError(f"cannot open the runtime store ({e}).{hint}")
        try:
            yield rt
        finally:
            rt.close()

    @contextlib.contextmanager
    def runtime_or_none():
        """runtime.db when it opens, else None (for verbs that work without it)."""
        try:
            rt = open_runtime()
        except Exception:
            rt = None
        try:
            yield rt
        finally:
            if rt is not None:
                rt.close()

    def approved(web_approve, *args) -> int:
        """Spend a web approval grant through one of the web_approve_* functions."""
        with runtime_store() as rt:
            approver = web_approve(conn, rt, *args, a.grant)
        return emit({"approved_by": approver}, [f"  ✓ approved by {approver}"])

    try:
        # Read-only verbs must not create the store as a side effect of being
        # asked a question, so they open read-only and fail with the bootstrap
        # hint if it isn't there yet.
        readonly = a.cmd in ("bindings", "list-keys", "list-users", "can",
                             "permissions", "policy", "authz-log", "enrol-check",
                             "outputs-usage", "outputs-list", "outputs-view", "outputs-delete",
                             "outputs-path", "engagement-policy",
                             "passkey-list", "user-history",
                             "password-reset-check",
                             "dashboard-access", "user-exists") or (
                                 a.cmd == "user" and a.sub == "list")
        if a.cmd == "permissions":
            return emit({"permissions": list(PERMISSIONS),
                         "builtin_roles": {k: list(v) for k, v in BUILTIN_ROLES.items()}},
                        ["permissions:"] + [f"  {p}" for p in PERMISSIONS])

        conn = open_iam(readonly=readonly)

        if a.cmd == "user":
            if a.sub == "add":
                add_principal(conn, a.name, a.kind, a.actor)
                return emit({"principal": a.name, "kind": a.kind, "created": True},
                            [f"  ✓ created {a.kind} user '{a.name}' (role: operator)"])
            if a.sub in ("disable", "enable"):
                set_principal_active(conn, a.name, a.sub == "enable", getattr(a, "by", None))
                return emit({"principal": a.name, "active": a.sub == "enable"},
                            [f"  ✓ {a.sub}d user '{a.name}'"])
            if a.sub == "enroll-2fa":
                with runtime_or_none() as rt:
                    secret, codes = enroll_totp(conn, a.name, rt)
                uri = totp_uri(secret, a.name)
                if a.json:
                    print(_json.dumps(public_json({"principal": a.name, "secret": secret,
                                                  "otpauth_uri": uri, "recovery_codes": codes})))
                else:
                    print()
                    print("  ============================================================")
                    print(f"   2FA ENROLLMENT for '{a.name}' — shown once, save it now")
                    print()
                    print("   Scan this in an authenticator app, or type the secret:")
                    try:
                        import qr as _qr
                        for _line in _qr.to_text(_qr.encode(uri, "M")).split("\n"):
                            print(f"     {_line}")
                        print()
                    except Exception:
                        pass  # the URI and secret below are enough on their own
                    print(f"     {uri}")
                    print()
                    print(f"     secret: {secret}")
                    print()
                    print("   RECOVERY CODES — each works once, if the device is lost:")
                    for c in codes:
                        print(f"     {c}")
                    print()
                    print("   Any previous 2FA device and recovery codes for this")
                    print("   user have just been invalidated.")
                    print("  ============================================================")
                return 0
            if a.sub == "reset-2fa":
                with runtime_or_none() as rt:
                    reset_totp(conn, a.name, rt)
                return emit({"principal": a.name, "totp": False},
                            [f"  ✓ 2FA cleared for '{a.name}' — next sign-in is password-only",
                             f"    re-enroll: sudo agenti admin user enroll-2fa {a.name}"])
            if a.sub == "reset-passkeys":
                with runtime_or_none() as rt:
                    n = reset_passkeys(conn, rt, a.name)
                return emit({"principal": a.name, "passkeys_removed": n},
                            [f"  ✓ {n} passkey(s) removed for '{a.name}'"
                             + (" — signed out everywhere" if n else "")])
            if a.sub == "set-password":
                # Checked BEFORE prompting, not after the password was typed twice.
                if conn.execute("SELECT 1 FROM principals WHERE name=?",
                                (a.name,)).fetchone() is None:
                    raise IAMError(f"no user named {a.name!r}. "
                                   f"Create it first: sudo agenti admin user add {a.name}")
                if a.password_stdin:
                    pw = sys.stdin.readline().rstrip("\n")
                    if not pw:
                        raise IAMError("empty password on standard input — nothing changed")
                else:
                    pw = getpass.getpass(f"password for '{a.name}': ")
                    if not pw:
                        raise IAMError("empty password — nothing changed")
                    if pw != getpass.getpass("confirm: "):
                        raise IAMError("passwords did not match — nothing changed")
                with runtime_or_none() as rt:
                    revoked = set_principal_password(conn, a.name, pw, runtime=rt)
                lines = [f"  ✓ password set for '{a.name}'"]
                if revoked:
                    lines.append(f"    {revoked} existing session(s) revoked — "
                                  f"they'll need to sign in again")
                return emit({"principal": a.name, "password_set": True,
                            "sessions_revoked": revoked}, lines)
            rows = list(conn.execute(
                "SELECT name, kind, active, created_at, created_by,"
                " password_hash IS NOT NULL AS has_password,"
                " totp_secret IS NOT NULL AS has_totp, role,"
                " EXISTS (SELECT 1 FROM passkeys k WHERE k.principal = principals.name) AS has_passkey"
                " FROM principals ORDER BY name"))
            return emit([dict(r) for r in rows],
                        ["users:"] + [
                            f"  {r['name']:<20} {r['kind']:<8} "
                            f"{'active' if r['active'] else 'DISABLED':<9}"
                            f"{' +password' if r['has_password'] else ''}"
                            f"{' +2fa' if r['has_totp'] else ''}" for r in rows])

        if a.cmd == "self":
            # Every subcommand needs runtime.db (reauthenticate_self checks
            # lockout state and TOTP replay, even for mfa-start).
            with runtime_store(rt_hint) as rt:
                if a.sub == "password-start":
                    _self_reauth(conn, rt, a)
                    gid = mint_action_grant(rt, a.name, password_change_action(a.name))
                    return emit({"principal": a.name, "grant": gid,
                                 "expires_in": ACTION_GRANT_TTL_S},
                                [f"  ✓ confirmed it's you. Within {ACTION_GRANT_TTL_S}s run:",
                                 f"    agenti admin self password {a.name} --grant={gid} --new=…"])

                if a.sub == "password":
                    if a.grant:
                        revoked = change_own_password_with_grant(conn, rt, a.name, a.grant, a.new)
                    else:
                        _self_reauth(conn, rt, a)
                        if a.current and a.current == a.new:
                            raise IAMError("the new password must be different from the current one")
                        revoked = set_principal_password(conn, a.name, a.new, runtime=rt)
                    return emit({"principal": a.name, "password_set": True,
                                "sessions_revoked": revoked},
                               [f"  ✓ password changed for '{a.name}'",
                                f"    {revoked} session(s) revoked, including this one — "
                                f"sign in again with the new password"])

                if a.sub == "mfa-start":
                    _self_reauth(conn, rt, a)
                    secret = totp_generate_secret()
                    _uri = totp_uri(secret, a.name)
                    # A single-use grant bound to THIS candidate secret, so
                    # mfa-confirm proves this re-authentication happened
                    # without asking for the code again (the same code would
                    # be refused as already used).
                    gid = mint_action_grant(rt, a.name, {"op": "mfa-confirm",
                                                         "principal": a.name, "secret": secret})
                    # The page gets the QR code to draw and the secret to copy.
                    return emit({"principal": a.name, "secret": secret,
                                "qr_modules": _qr_modules(_uri),
                                "grant": gid, "expires_in": ACTION_GRANT_TTL_S},
                               [f"  secret: {secret}",
                                f"  scan or enter this in your authenticator app, then "
                                f"confirm with a code it generates (within {ACTION_GRANT_TTL_S}s)"])

                if a.sub == "mfa-confirm":
                    action = {"op": "mfa-confirm", "principal": a.name, "secret": a.secret}
                    approver = consume_action_grant(rt, a.grant, action)
                    if approver != a.name:
                        raise IAMError("this grant was not issued for this account")
                    if totp_verify(a.secret, a.code) is None:
                        raise IAMError("that code is not valid for the secret you were "
                                       "given — check your device's clock and try again "
                                       "(start over with mfa-start if the secret expired "
                                       "from your authenticator app's list)")
                    codes = confirm_totp_enrolment(conn, a.name, a.secret, rt)
                    lines = [f"  ✓ 2FA enabled for '{a.name}'", "",
                            "  RECOVERY CODES — each works once, if the device is lost:"]
                    lines += [f"    {c}" for c in codes]
                    lines.append("")
                    lines.append("  Save these now — they will not be shown again. Any "
                                 "previous 2FA device and codes were just invalidated.")
                    return emit({"principal": a.name, "totp": True, "recovery_codes": codes},
                               lines)

                if a.sub == "passkey-remove":
                    _self_reauth(conn, rt, a)
                    removed = remove_own_passkey(conn, rt, a.name, a.credential_id)
                    if not removed:
                        raise IAMError(f"no passkey {a.credential_id!r} registered to "
                                       f"'{a.name}' — nothing removed")
                    return emit({"principal": a.name, "credential_id": a.credential_id,
                                "removed": True, "signed_out": True},
                               [f"  ✓ passkey removed for '{a.name}' — signed out everywhere; "
                                f"sign in again"])

                raise IAMError(f"unhandled self subcommand {a.sub!r}")

        if a.cmd == "passkey-commit":
            with runtime_store() as rt:
                out = passkey_commit(conn, rt, a.principal, a.credential_id, a.alg, a.x, a.y,
                                     a.sign_count, a.name, a.grant)
            return emit(out, [f"  ✓ passkey '{out['name'] or out['credential_id'][:12]}' "
                              f"registered for '{out['principal']}'"])

        if a.cmd == "passkey-list":
            with runtime_or_none() as rt:
                rows = list_passkeys(conn, a.principal, rt)
            lines = [f"passkeys for '{a.principal}':"] + (
                [f"  {r['name'] or '(unnamed)'}  {r['credential_id'][:16]}…  "
                 f"registered {time.strftime('%Y-%m-%d', time.localtime(r['created_at']))}"
                 for r in rows] or ["  (none)"])
            return emit(rows, lines)

        if a.cmd == "list-users":
            rows = list(conn.execute(
                "SELECT name, kind, active, created_at, created_by,"
                " password_hash IS NOT NULL AS has_password,"
                " totp_secret IS NOT NULL AS has_totp FROM principals ORDER BY name"))
            data = []
            for r in rows:
                d = dict(r)
                d["totp_required"] = two_factor_required(conn, r["name"])[0]
                data.append(d)
            return emit(data,
                        ["users:"] + [
                            f"  {r['name']:<20} {r['kind']:<8} "
                            f"{'active' if r['active'] else 'DISABLED':<9}"
                            f"{' +password' if r['has_password'] else ''}"
                            f"{' +2fa' if r['has_totp'] else (' 2FA-REQUIRED' if r['totp_required'] and r['has_password'] else '')}"
                            for r in data])

        if a.cmd == "engagement-policy":
            data = {"second_approver": get_setting(conn, SECOND_APPROVER_POLICY_KEY, "off"),
                    "approvers": engagement_approvers(conn)}
            return emit(data, [f"  {SECOND_APPROVER_POLICY_KEY} = {data['second_approver']}",
                               f"  could approve: {', '.join(data['approvers']) or '(nobody)'}"])

        if a.cmd == "approve-engagement":
            key = "sha256" if a.change == "set" else "digest"
            return approved(web_approve_engagement,
                            {"op": f"engagement-{a.change}", key: a.bound, "resource": ORG_RESOURCE})

        if a.cmd == "create-user":
            role = a.role
            creator = a.actor
            if a.actor == API_ACCOUNT or a.grant:
                # From the web, an account is created only on a fresh,
                # single-use approval for exactly this name, kind and role;
                # a grant given at the console is checked and spent the same
                # way (as disable-user does), never silently ignored.
                if not a.grant:
                    raise IAMError("REFUSING: creating an account from the web needs a fresh "
                                   "re-authentication (an approval grant). Nothing was created.")
                with runtime_store() as rt:
                    creator = web_approve_create_user(
                        conn, rt, {"op": "create-user", "principal": a.name, "kind": a.kind,
                                   "role": role, "resource": ORG_RESOURCE}, a.grant)
            add_principal(conn, a.name, a.kind, creator, role=role)
            link = None
            if not a.no_link:
                with runtime_or_none() as rt:
                    if rt is not None:
                        link = mint_enrolment_token(rt, conn, a.name, creator)
            lines = [f"  ✓ created {a.kind} user '{a.name}' (role: {role})"]
            if link:
                lines += ["", f"  ONE-TIME ENROLLMENT LINK (shown once, valid "
                          f"{ENROLMENT_TOKEN_TTL_S // 3600}h): {link}"]
            return emit({"principal": a.name, "kind": a.kind, "role": role,
                         "created": True, "enrolment_token": link}, lines)

        if a.cmd == "disable-user":
            if a.actor == API_ACCOUNT or a.grant:
                # From the web, only on a fresh single-use approval naming
                # this account (operator decision 2026-11-08).
                if not a.grant:
                    raise IAMError("disabling an account from the web needs a fresh re-authentication "
                                   "(an approval grant): nothing was changed. Use Disable in "
                                   "Settings → Users, which asks for your password and 2FA code.")
                with runtime_store() as rt:
                    out = web_disable_principal(conn, rt, a.name, ORG_RESOURCE, a.grant)
                return emit(out, [f"  ✓ disabled '{a.name}' (approved by {out['approved_by']})"])
            set_principal_active(conn, a.name, False, a.by)
            return emit({"principal": a.name, "active": False},
                        [f"  ✓ disabled '{a.name}'"])

        if a.cmd == "rename-user":
            with runtime_store() as rt:
                out = web_rename_principal(conn, rt, a.old_name, a.new_name, ORG_RESOURCE, a.grant)
            lines = [f"  ✓ renamed '{out['old']}' to '{out['new']}' (approved by {out['approved_by']})"]
            if out["user_key"].startswith("removed"):
                lines.append(f"  ! their own API key was {out['user_key']}")
            return emit(out, lines)

        if a.cmd == "delete-user":
            with runtime_store() as rt:
                out = web_delete_principal(conn, rt, a.name, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ permanently deleted '{out['name']}' "
                              f"(approved by {out['approved_by']})"])

        if a.cmd == "enable-user":
            with runtime_store() as rt:
                out = web_enable_principal(conn, rt, a.name, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ re-enabled '{out['principal']}' "
                              f"(approved by {out['approved_by']})"])

        if a.cmd == "user-history":
            try:
                rows = _principal_history()
            except OSError as e:
                raise IAMError(f"cannot read the account history ({PRINCIPAL_HISTORY_PATH}): {e}")
            # Rows written before every event shared one shape used
            # "op"/"actor"; read either rather than fail the whole list.
            for r in rows:
                r.setdefault("event", r.get("op", "?"))
                r.setdefault("by", r.get("actor") or "?")
            lines = [f"  {r.get('ts', 0):.0f}  {r['event']:8s}  {r.get('name', '?')}"
                    + (f" -> {r['new_name']}" if r.get("new_name") else "")
                    + (f" = {r['role']}" if r.get("role") else "")
                    + f"  (by {r['by']})" for r in rows] or ["  (none)"]
            return emit(rows, lines)

        if a.cmd == "reset-user-password":
            if bool(a.new) == bool(a.link):
                raise IAMError("pass exactly one of --new <password> or --link")
            with runtime_store() as rt:
                if a.link:
                    out = web_mint_password_reset_link(conn, rt, a.name, ORG_RESOURCE, a.grant)
                    return emit(out, [f"  ✓ one-time reset link minted for '{out['principal']}' "
                                      f"(approved by {out['approved_by']}), valid "
                                      f"{PASSWORD_RESET_TOKEN_TTL_S // 3600}h:",
                                      f"    {out['reset_token']}"])
                out = web_reset_principal_password(conn, rt, a.name, ORG_RESOURCE, a.grant, a.new)
                return emit(out, [f"  ✓ password reset for '{out['principal']}' "
                                  f"(approved by {out['approved_by']}); "
                                  f"{out['sessions_revoked']} session(s) revoked"])

        if a.cmd == "reset-user-mfa":
            with runtime_store() as rt:
                out = web_reset_principal_mfa(conn, rt, a.name, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ MFA reset for '{out['principal']}' "
                              f"(approved by {out['approved_by']}); "
                              f"{out['passkeys_removed']} passkey(s) removed"])

        if a.cmd == "password-reset-check":
            with runtime_store() as rt:
                principal = password_reset_token_principal(conn, rt, a.token)
            if principal is None:
                # A failure, like enrol-check: the page relies on it.
                raise IAMError("this password reset link is invalid or has expired")
            return emit({"principal": principal, "valid": True}, [f"  valid, for '{principal}'"])

        if a.cmd == "password-reset-consume":
            with runtime_store() as rt:
                principal = consume_password_reset_token(conn, rt, a.token, a.new)
            return emit({"principal": principal, "password_reset": True},
                       [f"  ✓ password set for '{principal}'"])

        if a.cmd == "user-exists":
            exists = conn.execute("SELECT 1 FROM principals WHERE name=?",
                                  (a.name,)).fetchone() is not None
            return emit({"principal": a.name, "exists": exists},
                        [f"  {a.name}: {'exists' if exists else 'no such user'}"])

        if a.cmd == "dashboard-access":
            out = dashboard_access(conn, a.viewer, a.target)
            return emit(out, [f"  {'allowed' if out['allowed'] else 'refused'}: {out['reason']}"])

        if a.cmd == "approve-agent-build":
            if a.change.startswith("catalog-"):
                action = {"op": "edit-catalog", "name": a.name, "change": a.change.split("-", 1)[1],
                          "resource": ORG_RESOURCE}
            else:
                action = {"op": f"{a.change}-agent", "name": a.name, "resource": ORG_RESOURCE}
            if a.change in ("build", "update", "catalog-add", "catalog-update"):
                if not a.sha256 or not re.fullmatch(r"[0-9a-f]{64}", a.sha256):
                    raise IAMError("--sha256 (the spec's SHA-256) is required for a build")
                action["sha256"] = a.sha256
            return approved(web_approve_agent_build, action)

        if a.cmd == "approve-keys":
            return approved(web_approve_keys, a.op)

        if a.cmd == "approve-vault-enable":
            return approved(web_approve_vault_enable, a.size)

        if a.cmd == "approve-api-key":
            return approved(web_approve_api_key, a.sha256)

        if a.cmd == "setup-code":
            with runtime_store() as rt:
                if a.clear or not setup_needed(conn):
                    clear_setup_code(rt)
                    if a.clear:
                        return emit({"cleared": True}, ["  ✓ the setup code is gone"])
                    raise IAMError("setup is already done: an admin can sign in, so there is no "
                                   "setup code. Add people in the GUI: Settings → Users.")
                code = issue_setup_code(rt, renew=a.new)
            return emit({"setup_code": code}, [f"  setup code: {code}"])

        if a.cmd == "setup-first-admin":
            with runtime_store() as rt:
                link = setup_first_admin(conn, rt, a.name, a.grant)
            return emit({"principal": a.name, "role": "admin", "enrolment_token": link},
                        [f"  ✓ '{a.name}' is the first admin; finish with the enrollment link"])

        if a.cmd == "approve-exploit-action":
            action = {"op": f"action-{a.decision}", "agent": a.agent, "request_id": a.request_id,
                      "options_hash": a.options_hash, "owner": a.owner, "resource": ORG_RESOURCE}
            return approved(web_approve_exploit_action, action)

        if a.cmd == "approve-context-edit":
            action = {"op": "edit-context", "kind": a.kind, "change": a.change, "resource": ORG_RESOURCE}
            if a.kind not in ("platform-skills", "org"):
                action["agent"] = a.agent or ""
            if a.change == "set":
                try:
                    with open(a.text_file or "", encoding="utf-8") as fh:
                        action["sha256"] = context_text_sha256(fh.read())
                except OSError as e:
                    raise IAMError(f"cannot read the new text: {e}")
            elif a.change == "revert":
                action["version"] = a.version or ""
            return approved(web_approve_context_edit, action)

        if a.cmd == "mint-enrolment-link":
            with runtime_store() as rt:
                link = mint_enrolment_token(rt, conn, a.name, a.actor)
            return emit({"principal": a.name, "enrolment_token": link},
                        [f"  ONE-TIME ENROLLMENT LINK (shown once, valid "
                         f"{ENROLMENT_TOKEN_TTL_S // 3600}h): {link}"])

        if a.cmd == "enrol-check":
            with runtime_store() as rt:
                principal = enrolment_token_principal(rt, a.token)
            if principal is None:
                raise IAMError("this enrollment link is invalid or has expired")
            # A candidate secret for the page to show — NOTHING is written;
            # enrol-consume proves a code from it before it becomes real,
            # the same two-step shape as `self mfa-start` / `mfa-confirm`.
            required, why = two_factor_required(conn, principal)
            secret = totp_generate_secret()
            uri = totp_uri(secret, principal)
            return emit({"principal": principal, "valid": True,
                         "totp_required": required, "totp_reason": why,
                         "totp_secret": secret, "qr_modules": _qr_modules(uri)},
                        [f"  valid — for '{principal}'",
                         f"  2FA {'required' if required else 'optional'}: {why}"])

        if a.cmd == "enrol-consume":
            with runtime_store() as rt:
                principal, codes = consume_enrolment_token(conn, rt, a.token, a.new,
                                                           a.totp_secret, a.totp_code)
                if not setup_needed(conn):
                    clear_setup_code(rt)
            return emit({"principal": principal, "enrolled": True,
                         "totp_enrolled": bool(codes), "recovery_codes": codes},
                        [f"  ✓ account '{principal}' is ready — sign in with "
                         f"the new password"] +
                        (["  RECOVERY CODES (shown once):"] + [f"    {c}" for c in codes]
                         if codes else []))

        if a.cmd == "set-limit":
            stored = set_limit(conn, a.key, a.value)
            shown = "default" if a.value is None else a.value
            return emit({"key": a.key, "value": a.value, "stored_as": stored},
                        [f"  ✓ {a.key} = {shown}"])

        if a.cmd == "set-webauthn":
            set_webauthn_enabled(conn, a.value == "on")
            return emit({"webauthn_enabled": a.value == "on"},
                        [f"  ✓ WebAuthn/passkey sign-in is now {a.value}"])

        if a.cmd in ("outputs-usage", "outputs-view"):
            data = {"total_used": outputs_usage_total(),
                    "total_limit": outputs_limit_total(conn)}
            lines = [f"  organization: {data['total_used']:,} / "
                    f"{data['total_limit']:,} bytes"]
            if a.principal:
                data["principal"] = a.principal
                data["operator_used"] = outputs_usage_operator(a.principal)
                data["operator_limit"] = outputs_limit_operator(conn, a.principal)
                lines.append(f"  operator {a.principal!r}: {data['operator_used']:,} / "
                            f"{data['operator_limit']:,} bytes")
            if a.cmd == "outputs-view":
                rows = list_outputs(principal=a.principal)
                return emit({"outputs": rows, **data}, lines + [f"  {len(rows)} kept output(s)"])
            return emit(data, lines)

        if a.cmd == "outputs-list":
            rows = list_outputs(principal=a.principal)
            body = [f"  {r['principal']:<16} {r['name']:<32} {r['bytes']:>12,} bytes" for r in rows]
            return emit(rows, ["promoted outputs:"] + (body or ["  (none)"]))

        if a.cmd == "outputs-delete":
            rows = delete_outputs(a.principal, a.name, a.by, conn=conn)
            lines = []
            for r in rows:
                if r.get("deleted"):
                    lines.append(f"  ✓ deleted output '{r['name']}' ({a.principal})")
                else:
                    lines.append(f"  ✗ {r['name']}: {r.get('error', 'unknown error')}")
            return emit(rows, lines)

        if a.cmd == "outputs-path":
            p = resolve_output_path(a.principal, a.name, a.by, conn=conn)
            return emit({"path": str(p)}, [f"  {p}"])

        if a.cmd == "bind":
            set_principal_role(conn, a.subject, a.role, a.actor)
            return emit({"subject_kind": "user", "subject": a.subject,
                         "role": a.role, "resource": ORG_RESOURCE, "effect": "allow"},
                        [f"  ✓ user '{a.subject}' is now {a.role} on {ORG_RESOURCE}",
                         f"    check it: sudo agenti admin can {a.subject} "
                         f"agent:start {ORG_RESOURCE}"])

        if a.cmd == "web-bind":
            with runtime_store() as rt:
                out = web_bind(conn, rt, a.principal, a.role, ORG_RESOURCE, a.grant)
            return emit(out, [f"  ✓ user '{out['principal']}' is now {out['role']} "
                              f"(approved by {out['approved_by']})"])

        if a.cmd == "web-unbind":
            out = web_unbind(conn, a.principal, a.role, ORG_RESOURCE, by=a.by or "web")
            return emit(out, [f"  ✓ '{a.principal}' demoted to operator"
                              if out["removed"] else
                              f"  '{a.principal}' was already operator — nothing changed"])

        if a.cmd == "bindings":
            if a.principal:
                rows = list(conn.execute(
                    "SELECT name, role FROM principals WHERE name=? AND active=1",
                    (a.principal,)))
            else:
                rows = list(conn.execute(
                    "SELECT name, role FROM principals WHERE active=1 ORDER BY name"))
            data = [{"subject_kind": "user", "subject": r["name"],
                     "role": r["role"], "resource": ORG_RESOURCE,
                     "effect": "allow"} for r in rows]
            return emit(data, ["users and roles:"] + [
                f"  {d['subject']:<28} role={d['role']}" for d in data])

        if a.cmd == "issue-key":
            full = issue_key(conn, a.principal, a.actor, expires_days=a.expires_days)
            exp = f"expires in {a.expires_days} day(s)" if a.expires_days else "no expiry"
            if a.json:
                print(_json.dumps(public_json({"principal": a.principal, "key": full,
                                               "prefix": full.split("_")[1],
                                               "expires_days": a.expires_days})))
            else:
                print()
                print("  ============================================================")
                print(f"   API KEY for '{a.principal}' — shown once, save it now ({exp}):")
                print()
                print(f"   {full}")
                print()
                print("   Use it as:  Authorization: Bearer <key>")
                print("  ============================================================")
            return 0

        if a.cmd == "revoke-key":
            revoke_key(conn, a.prefix)
            return emit({"prefix": a.prefix, "revoked": True},
                        [f"  ✓ revoked key {a.prefix} — it stops working on the next request"])

        if a.cmd == "list-keys":
            sql = "SELECT * FROM api_keys"
            args_: tuple = ()
            if a.principal:
                sql += " WHERE principal = ?"; args_ = (a.principal,)
            rows = list(conn.execute(sql + " ORDER BY created_at DESC", args_))
            usage: dict[str, float] = {}
            try:
                rt = open_runtime()
                usage = {r["prefix"]: r["last_used"] for r in rt.execute(
                    "SELECT prefix, last_used FROM key_usage")}
                rt.close()
            except Exception:
                pass  # last-used is a nicety; never fail a listing over it

            def state(r) -> str:
                if r["revoked_at"]:
                    return "REVOKED"
                if r["expires_at"] and r["expires_at"] < time.time():
                    return "EXPIRED"
                return "active"
            data = [{"prefix": r["prefix"], "principal": r["principal"],
                     "state": state(r), "created_at": r["created_at"],
                     "expires_at": r["expires_at"],
                     "last_used": usage.get(r["prefix"])} for r in rows]
            def when(v): return time.strftime("%Y-%m-%d", time.localtime(v)) if v else "never"
            return emit(data, ["keys:"] + [
                f"  {d['prefix']}  {d['principal']:<18} {d['state']:<8} "
                f"last used {when(d['last_used'])}" for d in data])

        if a.cmd == "can":
            # check() itself doesn't validate the resource SHAPE — it just
            # compares whatever string it is given; the only resource is the
            # organization, so there is nothing for the caller to type.
            d = check(conn, a.principal, a.permission, ORG_RESOURCE)
            lines = [f"  {'ALLOW' if d.allowed else 'DENY '}  {a.principal} "
                     f"{a.permission} on {ORG_RESOURCE}", f"  reason: {d.reason}"]
            if d.matched:
                lines.append("  matched:")
                lines += [f"    {m}" for m in d.matched]
            return emit(d.as_dict(), lines)

        if a.cmd == "bootstrap":
            full = bootstrap(conn, a.principal, a.actor)
            if a.json:
                print(_json.dumps(public_json({"principal": a.principal, "key": full,
                                               "prefix": full.split("_")[1], "bootstrapped": True})))
            else:
                print(f"  ✓ user '{a.principal}' created with role 'admin'")
                print()
                print("  ============================================================")
                print(f"   FIRST API KEY for '{a.principal}' — shown once, save it now:")
                print()
                print(f"   {full}")
                print()
                print("   Use it as:  Authorization: Bearer <key>")
                print("  ============================================================")
                print()
                print("  next:")
                print(f"    sudo agenti admin user set-password {a.principal}   (for GUI login)")
                print(f"    sudo agenti admin can {a.principal} agent:start")
            return 0

        if a.cmd == "set-policy":
            known = ("require-separate-approver", "update-check", SECOND_APPROVER_POLICY_KEY)
            # require-2fa, in its two shapes (see two_factor_required()):
            # organization-wide, or per account. Per account names a
            # principal that must exist, so a typo cannot create a dangling
            # exemption that springs to life when that name is created later.
            _m3 = re.match(rf"^{TWO_FACTOR_POLICY_KEY}:([a-z0-9][a-z0-9_-]{{0,63}})$", a.key)
            if _m3 and conn.execute("SELECT 1 FROM principals WHERE name=?",
                                    (_m3.group(1),)).fetchone() is None:
                raise IAMError(f"no user named {_m3.group(1)!r} — the per-account "
                               f"policy names an existing account")
            if a.key not in known and a.key != TWO_FACTOR_POLICY_KEY and not _m3:
                raise IAMError(f"unknown policy {a.key!r}. Known: {', '.join(known)}, "
                               f"{TWO_FACTOR_POLICY_KEY}, {TWO_FACTOR_POLICY_KEY}:<user>")
            set_setting(conn, a.key, a.value)
            extra = []
            if (a.key == TWO_FACTOR_POLICY_KEY or _m3) and a.value == "off":
                extra = ["    accounts this covers may now sign up and sign in with a",
                         "    password alone — an explicit weakening, recorded here"]
            if a.key == "update-check" and a.value == "on":
                extra = ["    an admin can now ask GitHub whether a newer release exists",
                         "    (sudo agenti admin update-check, or the Platform tab). It only",
                         "    reports: nothing is downloaded or installed, and no request is",
                         "    made until someone asks"]
            if a.key == "require-separate-approver" and a.value == "on":
                extra = ["    a run is now refused when the user who approved the engagement",
                         "    is the one starting it — real segregation of duties"]
            if a.key == SECOND_APPROVER_POLICY_KEY and a.value == "on":
                approvers = engagement_approvers(conn)
                extra = ["    an engagement change now waits until a DIFFERENT admin approves it;",
                         "    until then, runs must fit both the version in force and the change"]
                if len(approvers) < 2:
                    extra += [f"    ! only {len(approvers)} account can approve "
                              f"({', '.join(approvers) or 'nobody'}): nobody else could approve "
                              f"their changes.",
                              "      Add a second admin (Settings → Users), or turn this off again:",
                              f"      sudo agenti admin set-policy {SECOND_APPROVER_POLICY_KEY} off"]
            if a.key == SECOND_APPROVER_POLICY_KEY and a.value == "off":
                extra = ["    an engagement save is approved as it is saved, by whoever saves it.",
                         "    A change already waiting still restricts runs; its author may now",
                         "    approve it (Settings → Engagement)"]
            return emit({"policy": a.key, "value": a.value},
                        [f"  ✓ policy {a.key} = {a.value}"] + extra)

        if a.cmd == "authz-log":
            # The root-side reader of the authorization audit trail (runtime.db
            # is agenti-authd's own, unreadable to everyone else).
            sql = "SELECT * FROM authz_log"
            where, args_ = [], []
            if a.principal:
                where.append("principal = ?"); args_.append(a.principal)
            if a.denied_only:
                where.append("decision = 'deny'")
            if where:
                sql += " WHERE " + " AND ".join(where)
            with runtime_store(rt_hint) as rt:
                rows = list(rt.execute(sql + " ORDER BY id DESC LIMIT ?", (*args_, a.n)))
            data = [{"ts": r["ts"], "principal": r["principal"],
                     "permission": r["permission"], "resource": r["resource"],
                     "decision": r["decision"], "reason": r["reason"],
                     "via": r["via"]} for r in rows]
            return emit(data, ["authorization decisions (newest first):"] + [
                f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(d['ts']))} "
                f"{d['decision']:<5} {str(d['principal']):<16} "
                f"{str(d['permission']):<18} {d['resource']}" for d in data])

        if a.cmd == "policy":
            data = {k: get_setting(conn, k, "off") for k in
                    ("require-separate-approver", SECOND_APPROVER_POLICY_KEY,
                     WEBAUTHN_ENABLED_KEY, "update-check")}
            # require-2fa defaults ON — the one policy whose absence means the
            # strict answer — then every account override ever set.
            data[TWO_FACTOR_POLICY_KEY] = get_setting(conn, TWO_FACTOR_POLICY_KEY, "on")
            for r in conn.execute("SELECT key, value FROM settings WHERE key LIKE "
                                  "'require-2fa:%' ORDER BY key"):
                data[r["key"]] = r["value"]
            return emit(data, ["policies:"] + [f"  {k:<40} {v}" for k, v in data.items()])

        raise IAMError(f"unhandled command {a.cmd!r}")

    except IAMError as e:
        if a.json:
            print(_json.dumps({"error": str(e)}))
        else:
            print(f"\nerror: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_main())

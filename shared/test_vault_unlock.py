#!/usr/bin/env python3
"""test_vault_unlock.py — `vault.sh unlock --passphrase-stdin`, the browser's
way to unlock the vault (user's decision, 2026-12-22). vault.sh's own functions
with stand-ins for cryptsetup and mount: no root, no container.

    python3 shared/test_vault_unlock.py

What matters: the passphrase reaches cryptsetup exactly as typed and is never
an argument; a wrong one has its own exit status and mounts nothing; after five
wrong ones this path stops asking for a while; the keys unlock with it.
"""
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VAULT = (Path(__file__).resolve().parent / "vault.sh").read_text()
PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  [ OK ] {label}")
    else:
        FAIL += 1
        print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def piece(pattern, flags=re.M):
    m = re.search(pattern, VAULT, flags)
    assert m, pattern
    return m.group(0)


CODE = "\n".join([piece(r"^WEB_TRIES=.*$"), piece(r"^WRONG_PASSPHRASE=.*$"),
                  piece(r"^web_tries_left\(\) \{.*?^\}", re.M | re.S), piece(r"^cmd_unlock\(\) \{.*?^\}", re.M | re.S)])
STUBS = r"""
set -euo pipefail
die() { echo "DIE: $*"; exit 1; }
ok() { echo "OK: $*"; }
warn() { :; }
need_cryptsetup() { :; }
provision_data() { :; }
rerender_units() { :; }
agenti_vault_enabled() { :; }
unlock_keys() { echo KEYS; }
is_mounted() { [[ "${MOUNTED:-0}" == 1 ]]; }
is_open() { [[ "${OPEN:-0}" == 1 ]]; }
mount() { echo MOUNT; }
chown() { :; }
chmod() { :; }
cryptsetup() {
    echo "CS: $*"
    local got; got=$(cat; echo .)
    [[ "$got" == "$RIGHT." ]] || return "${CS_RC:-2}"
}
IMG="$1/img" DATA="$1/data" DEV=dev MAPPER=map
"""
RIGHT = "a right \\pass phrase "


def unlock(folder, typed, **env):
    Path(folder, "img").touch()
    Path(folder, "data").mkdir(exist_ok=True)
    r = subprocess.run(["bash", "-c", STUBS + CODE + "\ncmd_unlock --passphrase-stdin", "t", folder],
                       input=typed + "\n", capture_output=True, text=True,
                       env={**os.environ, "AGENTI_VAULT_TRIES": str(Path(folder, "tries")), "RIGHT": RIGHT, **env})
    return r.returncode, r.stdout + r.stderr


with tempfile.TemporaryDirectory() as d:
    tries = Path(d, "tries")
    rc, out = unlock(d, RIGHT)
    check("the right passphrase, exactly as typed, opens it, mounts it and unlocks the keys",
          (rc, "MOUNT" in out, "KEYS" in out), (0, True, True))
    check("...and it is never an argument, nor printed", "pass phrase" in out, False)
    rc, out = unlock(d, "wrong")
    check("a wrong one: its own exit status, nothing mounted, counted",
          (rc, "MOUNT" in out, len(tries.read_text().split())), (3, False, 1))
    rc, out = unlock(d, "wrong", CS_RC="1")
    check("another failure is not called a wrong passphrase, nor counted",
          (rc, "cryptsetup exit 1" in out, len(tries.read_text().split())), (1, True, 1))
    for _ in range(4):
        unlock(d, "wrong")
    rc, out = unlock(d, RIGHT)
    check("after five wrong ones even the right one waits, and cryptsetup is not asked", (rc, "CS:" in out), (4, False))
    tries.write_text(f"{int(time.time()) - 1000}\n" * 9)
    rc, out = unlock(d, RIGHT)
    check("wrong ones older than 15 minutes don't count; a right one clears them", (rc, tries.exists()), (0, False))
    rc, out = unlock(d, "wrong", OPEN="1")
    check("a container open but not mounted still wants the passphrase",
          (rc, "--test-passphrase" in out, "MOUNT" in out), (3, True, False))
    rc, out = unlock(d, "anything", MOUNTED="1")
    check("already unlocked: nothing to open, but keys locked on their own unlock", (rc, "CS:" in out, "KEYS" in out),
          (0, False, True))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

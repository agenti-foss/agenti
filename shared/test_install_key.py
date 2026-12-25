#!/usr/bin/env python3
"""test_install_key.py — the installer trusts the release key and nothing else
(audit run 3, F06).

    python3 shared/test_install_key.py

packaging/apt/install.sh runs, unchanged except that its keyring and sources
paths point into a temp folder, with stand-ins for curl (serving a chosen key
file), id, dpkg and apt-get. The key files served:

  a) the release key alone
  b) the release key, then another public key
  c) the release key, then another key's SECRET block (gpg lists it as `sec`,
     and apt's verifier still trusts it: counting `pub` lines is not enough)
  d) another public key, then the release key
  e) another key alone

a-d must install a keyring holding exactly one primary key, the release key,
which refuses a Release file signed by the other key; e must be refused with
neither file written. Then repo.sh check must refuse an InRelease signed by
another key even when its own key file holds that key too.
Needs gpg and gpgv; says SKIP loudly without them.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
INSTALL = REPO / "packaging" / "apt" / "install.sh"
REPO_SH = REPO / "packaging" / "apt" / "repo.sh"
RELEASE_KEY = REPO / "packaging" / "apt" / "agenti-release-key.asc"
FPR = re.search(r"^FPR=(\w+)", INSTALL.read_text(), re.M).group(1)

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


if not (shutil.which("gpg") and shutil.which("gpgv")):
    print("  [SKIP] gpg/gpgv not installed: the installer's key handling was NOT tested")
    sys.exit(0)

tmp = Path(tempfile.mkdtemp(prefix="agenti-install-key-"))
other_home = tmp / "other-gnupg"
other_home.mkdir(mode=0o700)
genv = {**os.environ, "GNUPGHOME": str(other_home)}


def gpg(*args, env=genv, **kw):
    return subprocess.run(["gpg", "--batch", "--quiet", *args], env=env, capture_output=True, **kw)


# Another key, made here: a throwaway with no passphrase, never used elsewhere.
gpg("--passphrase", "", "--quick-gen-key", "Dummy Other <other@example.invalid>", "ed25519", "sign", "never")
other_pub = gpg("--armor", "--export").stdout
other_sec = gpg("--armor", "--pinentry-mode", "loopback", "--passphrase", "", "--export-secret-keys").stdout
release = RELEASE_KEY.read_bytes()
check("fixture: another key exists and is not the release key",
      bool(other_pub) and FPR.encode() not in gpg("--with-colons", "--list-keys").stdout, True)

# A Release file signed by the other key only.
(tmp / "Release").write_text("Origin: test\nSuite: stable\n")
gpg("--pinentry-mode", "loopback", "--passphrase", "", "--clearsign", "-o", str(tmp / "InRelease"),
    str(tmp / "Release"))

# Stand-ins on PATH: curl copies the chosen fixture to its -o path.
bindir = tmp / "bin"
bindir.mkdir()
stubs = {
    "curl": '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && { cp "$SERVE" "$2"; exit 0; }; shift; done\nexit 1\n',
    "id": "#!/bin/sh\necho 0\n",
    "dpkg": "#!/bin/sh\necho amd64\n",
    "apt-get": "#!/bin/sh\nexit 0\n",
}
for name, body in stubs.items():
    (bindir / name).write_text(body)
    (bindir / name).chmod(0o755)


def run_install(served: bytes, label: str):
    d = tmp / label
    d.mkdir()
    (d / "served.asc").write_bytes(served)
    script = INSTALL.read_text()
    script = re.sub(r"^KEYRING=.*$", f"KEYRING={d}/keyring.asc", script, flags=re.M)
    script = re.sub(r"^SOURCES=.*$", f"SOURCES={d}/agenti.sources", script, flags=re.M)
    (d / "install.sh").write_text(script)
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "SERVE": str(d / "served.asc"), "AGENTI_NO_INSTALL": "1",
           "HOME": str(d)}
    p = subprocess.run(["sh", str(d / "install.sh")], env=env, capture_output=True, text=True, timeout=60)
    return d, p


def primaries(keyring: Path):
    out = gpg("--show-keys", "--with-colons", str(keyring), env={**os.environ, "GNUPGHOME": str(tmp / "show")}).stdout
    lines = out.decode().splitlines()
    prim = [ln.split(":")[0] for ln in lines if ln.startswith(("pub:", "sec:"))]
    fprs = [ln.split(":")[9] for ln in lines if ln.startswith("fpr:")]
    return prim, (fprs[0] if fprs else None)


def gpgv_accepts(keyring_asc: Path) -> bool:
    kb = keyring_asc.with_suffix(".gpg")
    kb.write_bytes(subprocess.run(["gpg", "--dearmor"], input=keyring_asc.read_bytes(), capture_output=True).stdout)
    return subprocess.run(["gpgv", "--keyring", str(kb), str(tmp / "InRelease")],
                          capture_output=True).returncode == 0


(tmp / "show").mkdir(mode=0o700)

section("the installer's keyring holds the release key and nothing else")
naive = tmp / "naive.asc"
naive.write_bytes(release + other_pub)
check("control: a keyring of the whole downloaded file trusts the other key's signature", gpgv_accepts(naive), True)
for label, served in (("a-release-only", release), ("b-release-then-other-pub", release + other_pub),
                      ("c-release-then-other-secret", release + other_sec),
                      ("d-other-pub-then-release", other_pub + release)):
    d, p = run_install(served, label)
    check(f"{label}: installer succeeds", (p.returncode, p.stderr.strip()[:160]), (0, ""))
    prim, fpr = primaries(d / "keyring.asc") if (d / "keyring.asc").exists() else ([], None)
    check(f"{label}: keyring holds exactly one public primary key, the release key", (prim, fpr), (["pub"], FPR))
    check(f"{label}: that keyring refuses a Release signed by the other key", gpgv_accepts(d / "keyring.asc"), False)
    check(f"{label}: ...and no package list older than 90 days (audit run 4)",
          "\nValid-Until-Max: 7776000\n" in (d / "agenti.sources").read_text(), True)
    check(f"{label}: sources file trusts only that keyring",
          f"Signed-By: {d}/keyring.asc" in (d / "agenti.sources").read_text(), True)

d, p = run_install(other_pub, "e-other-only")
check("e-other-only: refused", p.returncode != 0 and "does not hold the release key" in p.stderr, True)
check("e-other-only: neither keyring nor sources written",
      ((d / "keyring.asc").exists(), (d / "agenti.sources").exists()), (False, False))
d, p = run_install(b"not a key\n", "f-garbage")
check("f-garbage: refused, nothing written",
      (p.returncode != 0, (d / "keyring.asc").exists()), (True, False))

section("repo.sh check: signed by THE release key, not by any key its key file holds")
rdir = tmp / "repo-tool"
rdir.mkdir()
shutil.copy(REPO_SH, rdir / "repo.sh")
(rdir / "agenti-release-key.asc").write_bytes(release + other_pub)       # a poisoned key file
repo = tmp / "repo"
(repo / "dists" / "stable").mkdir(parents=True)
shutil.copy(tmp / "Release", repo / "dists" / "stable" / "Release")
shutil.copy(tmp / "InRelease", repo / "dists" / "stable" / "InRelease")
p = subprocess.run(["bash", str(rdir / "repo.sh"), "check", str(repo)], capture_output=True, text=True,
                   timeout=60, env={**os.environ, "GNUPGHOME": str(tmp / "show")})
check("an InRelease signed by another key is refused even when the key file holds it",
      (p.returncode != 0, "not by the release key" in p.stderr), (True, True))

section("audit run 3, F45: the signed Release expires (90 days) and check says when")
if not shutil.which("apt-ftparchive"):
    print("  [SKIP] apt-ftparchive is not installed: refresh was NOT tested")
else:
    other_fpr = [ln.split(":")[9] for ln in gpg("--with-colons", "--list-keys").stdout.decode().splitlines()
                 if ln.startswith("fpr:")][0]
    vdir = tmp / "valid-tool"
    vdir.mkdir()
    (vdir / "repo.sh").write_text(re.sub(r"^FPR=\w+", f"FPR={other_fpr}", REPO_SH.read_text(), flags=re.M))
    (vdir / "agenti-release-key.asc").write_bytes(other_pub)
    (vdir / "install.sh").write_text("#!/bin/sh\n")
    vrepo = tmp / "vrepo"
    for arch in ("amd64", "arm64"):
        (vrepo / "dists" / "stable" / "main" / f"binary-{arch}").mkdir(parents=True)
        (vrepo / "dists" / "stable" / "main" / f"binary-{arch}" / "Packages").write_text("")
    r = subprocess.run(["bash", str(vdir / "repo.sh"), "refresh", str(vrepo)], capture_output=True, text=True, timeout=60)
    rel = (vrepo / "dists" / "stable" / "Release").read_text() if r.returncode == 0 else ""
    import email.utils as _eu
    vu = re.search(r"^Valid-Until: (.+)$", rel, re.M)
    days = ((_eu.parsedate_to_datetime(vu.group(1)).timestamp() - __import__("time").time()) / 86400) if vu else 0
    check("refresh writes a Release valid for about 90 days, unsigned", (r.returncode, 89 < days < 91,
          (vrepo / "dists" / "stable" / "InRelease").exists()), (0, True, False))

    def signed_check():
        relp = vrepo / "dists" / "stable" / "Release"
        gpg("--pinentry-mode", "loopback", "--passphrase", "", "--yes", "--clearsign", "-o",
            str(vrepo / "dists" / "stable" / "InRelease"), str(relp))
        return subprocess.run(["bash", str(vdir / "repo.sh"), "check", str(vrepo)], capture_output=True,
                              text=True, timeout=120, env={**os.environ, "GNUPGHOME": str(tmp / "show")})
    r = signed_check()
    check("check reports how long it stays valid", "[ OK ] Release valid until" in r.stdout, True)
    relp = vrepo / "dists" / "stable" / "Release"
    relp.write_text(re.sub(r"^Valid-Until: .*$", "Valid-Until: Mon, 01 Jan 2024 00:00:00 UTC", relp.read_text(),
                           flags=re.M))
    r = signed_check()
    check("an expired Release is refused before upload", (r.returncode != 0, "expired" in r.stderr), (True, True))
    relp.write_text(re.sub(r"^Valid-Until: .*\n", "", relp.read_text(), flags=re.M))
    r = signed_check()
    check("...and so is one with no Valid-Until", (r.returncode != 0, "no Valid-Until" in r.stderr), (True, True))

shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

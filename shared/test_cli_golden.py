#!/usr/bin/env python3
"""test_cli_golden.py — what the CLI's verbs print and write, pinned.

    python3 shared/test_cli_golden.py            compare with tests/cli/golden.json
    python3 shared/test_cli_golden.py --update   write it (after an INTENDED change)

Runs shared/agenti for real, as "root" inside a user namespace (`unshare -rm`: no
real privilege), against a fresh copy of tests/cli/fixture.tar.gz (a small
install's data: two agents, three runs, a team, an engagement, two users; made
by tests/cli/make_fixture.py). For each read verb it pins the exit code and output;
for each write verb, run on a fresh copy, also every file it created, changed
or removed. Temp paths and clock-made values (timestamps, run ages) are
normalized, so the file is the same on every run and machine.

This is the net for moving the CLI's inline Python into modules (step 2, B1): a
move must leave this identical, byte for byte.

Where user namespaces are not allowed (`unshare -r` fails), it is SKIPPED loudly
on a laptop and FAILS on CI.
"""
import filecmp
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FIXTURE = REPO / "tests" / "cli" / "fixture.tar.gz"
GOLDEN = REPO / "tests" / "cli" / "golden.json"

if not shutil.which("unshare") or subprocess.run(["unshare", "-rm", "true"], capture_output=True).returncode:
    if os.environ.get("CI") == "true":
        print("FAIL: user namespaces are not allowed here (unshare -r); the CLI golden test needs them")
        sys.exit(1)
    print("SKIP: user namespaces are not allowed here (unshare -r)")
    sys.exit(0)

A = ("--owner", "alice")
DONE = (*A, "--copy", "run-0d5e55a1")
LIVE = (*A, "--copy", "run-5c1a7e20")
J = "--json"

# Read verbs: one fixture copy serves them all (each is checked to change nothing).
READS = [
    ("agents", J), ("agents",),
    ("dashboard", *A, J), ("dashboard", "--owner", "bob", J),
    ("enum", "status", *DONE, J), ("enum", "status", *LIVE, J), ("enum", "status", *DONE),
    ("enum", "status", *LIVE), ("enum", "status", "--owner", "bob", "--copy", "run-11112222"),
    ("enum", "status", "--owner", "bob", "--copy", "run-11112222", J),
    ("enum", "findings", *DONE, J), ("enum", "findings", "-n", "2", *DONE, J), ("enum", "findings", *DONE),
    ("enum", "findings", "--since=0", *DONE, J), ("enum", "findings", "--since=99999999999", *DONE, J),
    ("enum", "findings", "--since=abc", *DONE, J), ("enum", "snapshot", "--since=99999999999", *LIVE, J),
    ("admin", "bogus"), ("admin", "relay", "allow"), ("admin", "set-policy", "model-price"),
    ("team", "create", "alpha", "--agents", "enum", *A, J),
    ("enum", "frobnicate", *A), ("ghost", "status", *A), ("ghost", "stop", *A), ("ghost", "provision", *A),
    ("enum", "stop", "--x", *A), ("enum", "provision", "--x", *A), ("enum", "tools", "--x", *A),
    ("enum", "controls", *A, J), ("enum", "tools", *A, J), ("enum", "approval", *A, J),
    ("enum", "copies", "bogus", *A), ("enum", "copies", *A, J), ("enum", "action-pending", *A, J),
    ("enum", "inbox", *A, J), ("enum", "files", *A, J), ("enum", "send-list", *A, J),
    ("enum", "history", *DONE, J), ("enum", "history", *DONE), ("enum", "history", "-n", "1", *A, J),
    ("enum", "history", "--all", *A), ("enum", "history", "--all", *A, J), ("enum", "history", "--owner", "bob"),
    ("enum", "copies", *A, J), ("enum", "copies", *A),
    ("enum", "reports", *DONE, J), ("enum", "reports", *DONE), ("enum", "scans", *DONE, J),
    ("enum", "report", "--last", *DONE), ("enum", "report", "report-1.md", *DONE, J),
    ("enum", "inbox", *DONE, J), ("enum", "inbox", *LIVE),
    ("enum", "files", *DONE, J), ("enum", "files", *DONE),
    ("enum", "send-list", *DONE, J),
    ("enum", "engagement", J), ("enum", "show", *DONE, J), ("enum", "tools", J),
    ("enum", "controls", J), ("enum", "approval", J), ("enum", "audit", *DONE, J),
    ("enum", "evidence", "nmap-top10.txt", *DONE, J),
    ("enum", "agent-scope", "show", J), ("enum", "tool-settings", "show", J),
    ("enum", "action-pending", "--user", "alice", J),
    ("research", "status", *A, "--copy", "team-alpha", J),
    ("team", "list", *A, J), ("team", "list", *A),
    ("team", "alpha", "show", *A, J), ("team", "alpha", "show", *A), ("team", "alpha", "status", *A, J),
    ("team", "alpha", "consensus", *A),
    ("team", "alpha", "inbox", *A, J), ("team", "alpha", "inbox", *A),
    ("team", "alpha", "consensus", *A, J), ("team", "alpha", "report", *A, J), ("team", "alpha", "report", *A),
    ("team", "alpha", "files", *A, J),
    ("enum", "snapshot", "-n", "3", *LIVE, J), ("team", "alpha", "snapshot", "-n", "200", *A, J),
    ("engagement", "show", J), ("engagement", "history", J), ("engagement", "digest", J),
    ("admin", "list-users", J), ("admin", "outputs-list", "--user", "alice", J),
    ("admin", "outputs-usage", "--user", "alice", J), ("admin", "outputs-view", "--user", "alice", J),
    # The fixture's dates are fixed (built "now" = 2026-10-26): a 30-day window
    # would count them once the calendar moved on, so a century keeps this
    # pinned to the answer's shape, not today's date.
    ("admin", "retention-sweep", "--dry-run", "--days", "36500", J),
]
# Write verbs: each on a fresh copy; the files it touched are pinned too.
WRITES = [
    ("enum", "history", "hide", "<done-run-id>", *DONE, J),
    ("enum", "history", "hide", "<done-run-id>", "0123456789ab", *DONE),
    ("enum", "history", "hide", "0123456789ab", *DONE, J),
    ("enum", "acknowledge", "--last", *A, J), ("enum", "acknowledge", "<done-run-id>", *A),
    ("enum", "acknowledge", "--last", "--owner", "bob", "--copy", "run-11112222"),
    ("enum", "acknowledge", "--last", "--owner", "bob", "--copy", "run-11112222", J),
    ("enum", "note", "A note, as text.", *LIVE), ("enum", "say", "Skip UDP, as text.", *LIVE),
    ("enum", "promote-output", "report-1.md", *DONE),
    ("team", "alpha", "say", "As text.", *A), ("team", "alpha", "acknowledge", *A),
    ("enum", "note", "A note for the record.", *LIVE, J),
    ("enum", "say", "Skip UDP for now.", *LIVE, J),
    ("enum", "rename", "Edge sweep", *LIVE, J),
    ("enum", "promote-output", "report-1.md", *DONE, J),
    ("team", "alpha", "say", "Wrap up today.", *A, J),
    ("team", "alpha", "note", "Client asked for a summary.", *A, J),
    ("team", "alpha", "acknowledge", *A, J),
    ("team", "alpha", "report", "--promote", *A, J), ("team", "alpha", "report", "--promote", *A),
]

# Clock-made values: epoch seconds (with or without a fraction), ISO times, and
# "N seconds/minutes ago" style ages, wherever they appear.
_TIME_PATTERNS = [
    (re.compile(r'(?<![\d.])1[789]\d{8}(?:\.\d+)?(?![\d.])'), "<epoch>"),
    (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?'), "<time>"),
    (re.compile(r'\b\d+(?:\.\d+)?\s?(?:s|sec|seconds?|m|min|minutes?|h|hours?|d|days?) ago\b'), "<ago>"),
    (re.compile(r'\b20\d{6}-\d{6}\b'), "<stamp>"),          # TEAM-alpha-20261111-024850.md
    (re.compile(r'\b20\d\d-\d\d-\d\d \d\d:\d\d\b'), "<time>"),   # "prepared 2026-11-11 02:49 UTC"
    (re.compile(r'\b20\d\d-\d\d-\d\d\b'), "<date>"),
]


# Whether a catalog program is installed on THIS machine (tool_catalog looks in
# the system's own folders) is host state, not CLI behaviour.
_HOST_PROGRAMS = re.compile(r'"installed": (?:true|false), "install_hint": (?:null|"(?:[^"\\]|\\.)*")')
# The dashboard's storage (is this machine's disk encrypted, which device) and
# whether it has a TPM are facts about the host too.
_HOST_STORAGE = re.compile(r'"storage": \{(?:[^{}"]|"(?:[^"\\]|\\.)*")*\}')
_HOST_TPM = re.compile(r'"tpm": (?:true|false)')


def normalize(text: str, root: Path) -> str:
    text = text.replace(str(root), "<ROOT>")
    text = _HOST_PROGRAMS.sub('"installed": <host>, "install_hint": <host>', text)
    text = _HOST_STORAGE.sub('"storage": <host>', text)
    text = _HOST_TPM.sub('"tpm": <host>', text)
    for pat, rep in _TIME_PATTERNS:
        text = pat.sub(rep, text)
    return text


# Inside the namespace only "root" (your own uid) exists, so the verbs that
# hand files to Agenti's accounts (install -o agenti-run, chown root:agenti-run)
# would fail. A private mount namespace sees copies of /etc/passwd and /etc/group
# that add those accounts, mapped onto the namespace's root. A machine with
# Agenti installed already has them, under ids the namespace cannot map (a
# chown to one is EINVAL), so the real entries are dropped first.
ACCOUNTS = Path(tempfile.mkdtemp(prefix="agenti-cli-accounts-"))


def _accounts_file(real, names, line):
    kept = [x for x in Path(real).read_text().splitlines(keepends=True) if x.split(":", 1)[0] not in names]
    return "".join(kept) + "".join(line.format(n) for n in names)


(ACCOUNTS / "passwd").write_text(_accounts_file(
    "/etc/passwd", ("agenti-run", "agenti-api", "agenti-authd"), "{}:x:0:0::/nonexistent:/usr/sbin/nologin\n"))
(ACCOUNTS / "group").write_text(_accounts_file(
    "/etc/group", ("agenti-run", "agenti-api", "agenti-authd", "agenti-sock"), "{}:x:0:\n"))
ACCOUNTS_SH = 'mount --bind "$1" /etc/passwd && mount --bind "$2" /etc/group && shift 2 && exec "$@"'


def fresh() -> Path:
    import tarfile
    root = Path(tempfile.mkdtemp(prefix="agenti-cli-golden-"))
    with tarfile.open(FIXTURE) as tar:
        tar.extractall(root / "f", filter="data")
    # Stored under another name: the pre-commit hook refuses any org/engagement.json.
    org = root / "f" / "data" / "org"
    (org / "engagement.json.fixture").rename(org / "engagement.json")
    return root / "f"


def done_run_id(root: Path) -> str:
    hist = root / "data/org/enum/instances/alice.run-0d5e55a1/state/history.jsonl"
    return json.loads(hist.read_text().splitlines()[-1])["run_id"]


# What systemd says about the runs (tests/cli/systemctl answers from this):
# alice's second run is live, bob's was stopped; the rest are inactive.
UNITS = {"agenti-enum-instance@alice.run-5c1a7e20.service": {"ActiveState": "active", "FreezerState": "running"},
         "agenti-enum-instance@bob.run-11112222.service": {"ActiveState": "failed", "FreezerState": "running"}}


def run(root: Path, argv: tuple, raw: bool = False) -> dict:
    argv = tuple(done_run_id(root) if a == "<done-run-id>" else a for a in argv)
    env = {"PATH": f"{REPO / 'tests' / 'cli'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
           "AGENTI_TEST_UNITS": json.dumps(UNITS), "HOME": str(root), "LANG": "C.UTF-8",
           "AGENTI_LIBDIR": str(HERE), "AGENTI_STATE": str(root / "state"), "AGENTI_ROOT": str(root / "data"),
           "AGENTI_ETC": str(root / "etc"), "AGENTI_RUNTIME": "/nonexistent/agenti-golden",
           "AGENTI_KEYS_RUN": str(root / "keys-run"), "SUDO_USER": "alice", "TZ": "UTC"}
    r = subprocess.run(["unshare", "-rm", "sh", "-c", ACCOUNTS_SH, "sh", str(ACCOUNTS / "passwd"),
                        str(ACCOUNTS / "group"), "bash", str(HERE / "agenti"), *argv], env=env,
                       capture_output=True, text=True, timeout=120)
    if raw:
        return {"rc": r.returncode, "stdout": r.stdout, "stderr": r.stderr}
    return {"rc": r.returncode, "stdout": normalize(r.stdout, root), "stderr": normalize(r.stderr, root)}


def snapshot(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            try:
                out[str(p.relative_to(root))] = p.read_bytes()
            except OSError:
                out[str(p.relative_to(root))] = b"<unreadable>"
    return out


def changes(before: dict, after: dict, root: Path) -> dict:
    ch = {}
    for k in sorted(set(before) | set(after)):
        if k.endswith((".lock", "iam.db", "iam.db-journal")) or "__pycache__" in k:
            continue
        a, b = before.get(k), after.get(k)
        if a == b:
            continue
        key = normalize(k, root)
        ch[key] = "<removed>" if b is None else normalize(b.decode("utf-8", "replace"), root)
    return ch


def snapshot_parts_equal(root: Path) -> dict:
    j = lambda *argv: json.loads(run(root, argv, raw=True)["stdout"])
    run_snap = j("enum", "snapshot", "-n", "3", *LIVE, J)
    team_snap = j("team", "alpha", "snapshot", "-n", "200", *A, J)
    return {
        "run status": run_snap["status"] == j("enum", "status", *LIVE, J),
        "run findings": run_snap["findings"] == j("enum", "findings", "-n", "3", *LIVE, J),
        "team show": team_snap["show"] == j("team", "alpha", "show", *A, J),
        "team status": team_snap["status"] == j("team", "alpha", "status", *A, J),
        "team consensus": team_snap["consensus"] == j("team", "alpha", "consensus", *A, J),
        "team inbox": team_snap["inbox"] == j("team", "alpha", "inbox", "-n", "200", *A, J),
    }


def record() -> dict:
    got = {"reads": {}, "writes": {}}
    root = fresh()
    base = snapshot(root)
    for argv in READS:
        got["reads"][" ".join(argv)] = run(root, argv)
    # The live feeds' one-call polls must equal the separate verbs they replaced.
    got["snapshot_parts_equal"] = snapshot_parts_equal(root)
    touched = changes(base, snapshot(root), root)
    got["reads_changed_files"] = touched           # must stay {}: a read verb writes nothing
    shutil.rmtree(root.parent, ignore_errors=True)
    for argv in WRITES:
        root = fresh()
        before = snapshot(root)
        res = run(root, argv)
        res["files"] = changes(before, snapshot(root), root)
        got["writes"][" ".join(argv)] = res
        shutil.rmtree(root.parent, ignore_errors=True)
    return got


def main() -> int:
    got = json.loads(json.dumps(record(), sort_keys=True))
    if "--update" in sys.argv:
        GOLDEN.write_text(json.dumps(got, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
        print(f"wrote {GOLDEN} ({len(got['reads'])} reads, {len(got['writes'])} writes)")
        return 0
    if not GOLDEN.exists():
        print(f"FAIL: no {GOLDEN}; run with --update once")
        return 1
    want = json.loads(GOLDEN.read_text())
    bad = 0
    for part in ("reads", "writes"):
        for key in sorted(set(want[part]) | set(got[part])):
            a, b = want[part].get(key), got[part].get(key)
            if a != b:
                bad += 1
                print(f"FAIL: agenti {key}")
                for f in ("rc", "stdout", "stderr", "files"):
                    if (a or {}).get(f) != (b or {}).get(f):
                        print(f"   {f}: was {json.dumps((a or {}).get(f), ensure_ascii=False)[:600]}")
                        print(f"   {' ' * len(f)}  now {json.dumps((b or {}).get(f), ensure_ascii=False)[:600]}")
    if not all(got["snapshot_parts_equal"].values()):
        bad += 1
        print(f"FAIL: a snapshot differs from the verbs it replaces: {got['snapshot_parts_equal']}")
    if got["reads_changed_files"] != want.get("reads_changed_files"):
        bad += 1
        print(f"FAIL: read verbs changed files: {sorted(got['reads_changed_files'])}")
    n = len(got["reads"]) + len(got["writes"])
    print(f"{n} verbs checked, {bad} differ" if bad else f"ok   all {n} verb runs match {GOLDEN.name}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

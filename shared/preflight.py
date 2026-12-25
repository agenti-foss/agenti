#!/usr/bin/env python3
"""
preflight.py — security & operational gate for the assessment harness.

Run by systemd as ExecStartPre. Exits NON-ZERO (aborting harness startup) unless
every precondition for safely running an unattended drop box is met:

  1. Clock is sane and synchronized        (window checks & TLS depend on it;
                                             the Pi has no battery-backed RTC)
  2. Data partition is mounted AND LUKS     (scans/logs/keys encrypted at rest)
  3. Secrets file exists, owned by us, 0600
  4. scans/ directory is writable
  5. Outbound TLS to the Claude API works   (no egress -> brain-dead agent)
  6. The organization's engagement — the ONE master scope, read by every run
     — loads for this agent's scope kind, is
     in its authorized window and has a non-empty scope for that kind
     (one engagement for the whole organization, not per agent)
  7. Admin approval, always: an admin has approved the engagement AS IT
     STANDS — the approval is bound to the record's content digest, so an
     edit after approval fails this check until it is re-approved.
     While a change waits for a second admin, the run must fit both
     versions (engagement_context.stricter_of).

All checks run, so the operator sees the full picture, then the script exits 1
if ANY failed. A clean exit (0) is the only thing that lets the harness launch.
"""

import json
import os
import secrets
import socket
import ssl
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Which agent are we gating? The run-slot unit (agenti-instance@.service,
# rendered per agent) sets AGENT_NAME and AGENTI_INSTANCE explicitly; %i there
# is the run slot, not the agent. Both fall back sanely so a hand-run (no
# systemd env at all) still resolves to somewhere sensible: the agent name
# from AGENTI_INSTANCE's own directory name (this script no longer sits
# inside the agent's own tree at all — see MASTER_DIR).
import paths  # noqa: E402  (where Agenti's files live; beside this file)
import scope_kinds  # noqa: E402

AGENTI_ROOT = paths.data_root()
# The organization's engagement record and its approval live in org/: one
# record every agent reads through its own scope kind, root-owned 0640,
# readable by this service account, writable by nobody but root.
ORG_DIR = AGENTI_ROOT / "org"
_INSTANCE_HINT = os.environ.get("AGENTI_INSTANCE")
AGENT_NAME = os.environ.get("AGENT_NAME") or (
    Path(_INSTANCE_HINT).name if _INSTANCE_HINT else "default")
# DATA_ROOT is this run's own slot — runtime state only (scans/reports/
# state/run-target/…). MASTER_DIR is the agent's own CODE — one copy,
# shared by every user: <agent>-agent.py, manifest.json, capabilities.json.
# Immutability means "this uid cannot write MASTER_DIR".
# _INSTANCE_HINT, when set, is the authoritative absolute path for this
# run's own slot directory (…/org/<agent>/instances/<owner>[.<copy>]).
DATA_ROOT = Path(_INSTANCE_HINT) if _INSTANCE_HINT else ORG_DIR / AGENT_NAME
MASTER_DIR = paths.master_dir(AGENT_NAME, AGENTI_ROOT)
SCANS_DIR = DATA_ROOT / "scans"
SHARED_DIR = AGENTI_ROOT / "shared"

# A key file from before 0.1.4 (plain text, before the keys were encrypted):
# if one is still there, its permissions are checked. Keys reach a run only
# through systemd (EnvironmentFile), never by reading this file.
PLAIN_SHARED_KEYS = SHARED_DIR / "secrets.env"

results: list[tuple[bool, str, str]] = []


def run_provider():
    import model_registry
    config = json.loads((DATA_ROOT / "run-config.json").read_text())
    return model_registry.provider_of(config.get("model", ""))


def add(ok: bool, label: str, detail: str = "") -> None:
    results.append((ok, label, detail))


def check_clock() -> None:
    now = datetime.now(timezone.utc)
    if now.year < 2026:
        add(False, "clock", f"system clock looks unset ({now.isoformat()})")
        return
    try:
        out = subprocess.run(
            ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            capture_output=True, text=True, timeout=5,
        )
        synced = out.stdout.strip() == "yes"
        add(synced, "clock", "NTP synchronized" if synced else "NOT NTP-synced")
    except Exception:
        add(True, "clock", f"plausible ({now.date()}); NTP state unknown")


def check_encrypted() -> None:
    """Encryption at rest is reported, not required (operator decision 5,
    audit run 1): the vault is optional, and with neither it nor full-disk
    encryption the run still starts, with the standing warning in its log."""
    import disk_encryption
    st = disk_encryption.status(DATA_ROOT)
    if st["encrypted"]:
        add(True, "encrypted-disk", f"{DATA_ROOT} on {st['device']} ({st['how']} encryption)")
    elif st["encrypted"] is False:
        add(True, "encrypted-disk", f"WARNING: {disk_encryption.WARNING}")
    else:
        add(True, "encrypted-disk", f"WARNING: could not tell whether {DATA_ROOT} is encrypted "
                                    f"(device {st['device'] or 'unknown'})")


def check_secrets() -> None:
    """Two legitimately different secure shapes now, not one:

    - agent-specific / organization-shared tiers: owned outright by this process's
      own account, strictly owner-only (0600) — unchanged from before
      multi-tenancy existed.
    - platform-shared tier: root-owned, group-readable by 'agenti-shared'
      (0640) — the service account is a member, so this ONE file can be a
      fallback for every agent without being world-readable. Bits alone
      don't prove readability here, so this also checks the process is
      actually a member of the owning group.
    """
    # systemd has already loaded every key tier (shared, org, agent, slot and
    # the owner's own, last wins) into this environment; that is the key the
    # run will use, so it is the one to require (audit run 1, N01).
    try:
        provider = run_provider()
    except (OSError, ValueError) as e:
        add(False, "secrets", f"cannot resolve this run's provider: {e}; start again with --model <provider>:<model>")
        return
    import model_registry
    problems = model_registry.setup_problems(provider, os.environ)   # the one readiness rule
    if problems:
        add(False, "secrets", "; ".join(problems))
        return
    found = PLAIN_SHARED_KEYS if PLAIN_SHARED_KEYS.exists() else None
    if found is None:
        add(True, "secrets", "provider credentials present" if provider.key_required else "self-hosted address present (key optional)")
        return
    st = found.stat()
    mode = stat.S_IMODE(st.st_mode)

    if st.st_uid == os.getuid():
        tight = (mode & 0o077) == 0          # no group/other bits at all
        if tight:
            add(True, "secrets", f"{found} {oct(mode)} owner-only")
        else:
            add(False, "secrets",
                f"{found} mode {oct(mode)} uid {st.st_uid} — need owner-only 0600")
        return

    other_denied = (mode & 0o007) == 0
    group_read_only = (mode & 0o070) in (0o040, 0o000)
    root_owned = st.st_uid == 0
    in_group = st.st_gid in (*os.getgroups(), os.getgid())
    if root_owned and other_denied and group_read_only and in_group:
        add(True, "secrets", f"API key present; {found} {oct(mode)} root-owned, group-readable")
    else:
        add(False, "secrets",
            f"{found} mode {oct(mode)} uid {st.st_uid} gid {st.st_gid} — "
            f"expected root-owned 0640 and this process a member of the owning group")


def check_claude_code() -> None:
    """Anthropic's Claude Code program, which agenti-runtime fetches at install
    instead of redistributing it (packaging/runtime/fetch-claude-code)."""
    try:
        if run_provider().engine != "claude":
            add(True, "claude-code", "not needed for this provider")
            return
    except (OSError, ValueError) as e:
        add(False, "claude-code", f"cannot resolve this run's provider: {e}")
        return
    import importlib.util
    spec = importlib.util.find_spec("claude_agent_sdk")
    if spec is None or not spec.origin:
        add(False, "claude-code", "the Claude Agent SDK is not installed — reinstall: sudo apt install --reinstall agenti-runtime")
        return
    exe = os.path.join(os.path.dirname(spec.origin), "_bundled", "claude")
    if os.path.isfile(exe) and os.access(exe, os.X_OK):
        add(True, "claude-code", "present")
    else:
        add(False, "claude-code", f"{exe} is missing (agenti-runtime fetches it at install) — "
                                  "fetch it: sudo /usr/lib/agenti-runtime/fetch-claude-code")


def check_scans() -> None:
    # A file-analysis agent saves its program output under analysis/, not scans/.
    target = DATA_ROOT / "analysis" if agent_scope_kind() == "files" else SCANS_DIR
    try:
        target.mkdir(parents=True, exist_ok=True)
        # A fresh name, created exclusively and never through a link: a fixed
        # name in a folder the run writes could be a link it planted.
        probe = target / f".preflight_write_test.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.write(fd, b"ok")
        os.close(fd)
        probe.unlink()
        add(True, "scans-writable", str(target))
    except Exception as e:
        add(False, "scans-writable", f"{target}: {e}")


def _connect_api(relay: str, api_host: str, api_port: int) -> socket.socket:
    """A TCP connection to the provider's host through the run's relay, the
    only way there (audit run 1, fix 1b; run 3, F31)."""
    hostport = relay.split("://", 1)[-1].rstrip("/")
    host, port = hostport.rsplit(":", 1)
    sock = socket.create_connection((host, int(port)), timeout=8)
    sock.sendall(f"CONNECT {api_host}:{api_port} HTTP/1.1\r\nHost: {api_host}:{api_port}\r\n\r\n".encode())
    reply = b""
    while b"\r\n\r\n" not in reply and len(reply) < 4096:
        chunk = sock.recv(1024)
        if not chunk:
            break
        reply += chunk
    if not reply.startswith((b"HTTP/1.1 200", b"HTTP/1.0 200")):
        sock.close()
        status = reply.split(b"\r\n", 1)[0].decode(errors="replace")
        raise OSError(f"the relay at {hostport} refused: {status}")
    return sock


def check_egress() -> None:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    relay = os.environ.get("AGENTI_RELAY", "")
    if not relay:
        add(False, "api-egress", "this run has no model relay (AGENTI_RELAY is not set): a model is reached "
                                 "only through agenti-relay (audit run 3, F31). Re-render the agent's unit: "
                                 "sudo dpkg-reconfigure agenti")
        return
    via = f" via the relay ({relay})"
    try:
        from urllib.parse import urlsplit
        import model_registry
        provider = run_provider()
        url = urlsplit(model_registry.validate_base_url(provider.base_url or os.environ.get(provider.base_url_env, "")))
        port = url.port or (443 if url.scheme == "https" else 80)
        with _connect_api(relay, url.hostname, port) as raw:
            if url.scheme == "https":
                with ctx.wrap_socket(raw, server_hostname=url.hostname) as tls:
                    tls.getpeercert()
        add(True, "api-egress", f"{url.scheme.upper()} to {url.hostname}:{port}{via} ok")
    except Exception as e:
        add(False, "api-egress", f"cannot reach this run's model provider{via} ({e})"
                                 "  [start the relay: sudo systemctl start agenti-relay]")


def check_scope_fence() -> None:
    """No fence, no run: an IP-scoped run starts only inside its kernel fence
    (the slot's scope.conf drop-in, IPAddressDeny=any plus its networks),
    which also sets AGENTI_SCOPE_FENCE=1. Without it the network is open."""
    if agent_scope_kind() != "cidr":
        return
    if os.environ.get("AGENTI_SCOPE_FENCE") == "1":
        add(True, "scope-fence", "the kernel network fence (scope.conf) is in place")
    else:
        add(False, "scope-fence", "this IP-scoped run has no kernel network fence: its scope.conf "
                                  "drop-in is missing, so it does not start. Start or resume it "
                                  "again with agenti, which writes the fence first.")


def check_code_immutable() -> None:
    """The agent must not be able to modify its own code, its engagement or
    its approval.

    deploy.sh sets this up; preflight re-verifies it on EVERY run, because a
    stray chown/chmod between deploys would silently turn the scope boundary
    into a suggestion. Tested by attempting access, not by reading mode bits,
    so ACLs and group changes are caught too.

    MASTER_DIR is the agent's own code —
    ONE copy, shared by every user, root:agenti-shared and unwritable by
    any of them. Checking it here means code immutability is now proven
    once per agent — the same MASTER_DIR
    that fails this check for the service account fails it
    for every user, because it is the same directory.
    """
    if not MASTER_DIR.is_dir():
        add(False, "code-immutable", f"{MASTER_DIR} missing (vault unlocked? reinstall: sudo apt install --reinstall agenti)")
        return
    if os.access(MASTER_DIR, os.W_OK):
        add(False, "code-immutable",
            f"{MASTER_DIR} is WRITABLE by uid {os.getuid()} — the agent could rewrite "
            f"its own scope. Reset the permissions: sudo dpkg-reconfigure agenti")
        return
    if agent_scope_kind() == "files":
        # A file-analysis agent has no engagement or approval to protect, and
        # runs without one; its code is what must stay unwritable.
        add(True, "code-immutable", f"{MASTER_DIR} read-only to uid {os.getuid()} (file analysis: no engagement)")
        return
    # The file that DEFINES scope is the engagement record, and it
    # must exist and be unwritable by this account, as must the approval
    # record when there is one — an agent that could edit approval.json
    # could approve its own engagement.
    to_check = [ORG_DIR / "engagement.json"]
    for optional in ("approval.json", "engagement-pending.json"):
        if (ORG_DIR / optional).exists():
            to_check.append(ORG_DIR / optional)
    for cfg in to_check:
        if not cfg.exists():
            add(False, "code-immutable",
                f"{cfg} missing — there is no engagement yet; an admin sets one with: "
                f"sudo agenti engagement set ...")
            return
        if os.access(cfg, os.W_OK):
            add(False, "code-immutable", f"{cfg} is WRITABLE — scope or approval could be altered at runtime")
            return
    add(True, "code-immutable",
        f"{MASTER_DIR} and {', '.join(p.name for p in to_check)} read-only to uid {os.getuid()}")


# (the program an agent cannot do without, the others it uses). An agent with a
# manifest needs no entry: its programs are read from there (agent_tools).
AGENT_TOOLS: dict[str, tuple[str | None, list[str]]] = {
    # zeek is deliberately NOT listed, though trafficmon still calls it when
    # present (run_zeek() checks shutil.which and degrades to tshark-derived
    # records). Kali Rolling lists zeek 5.1.1-0kali3 for arm64, but the package
    # pins libc6 (<< 2.38) against this box's libc6 2.43 and is therefore
    # UNINSTALLABLE — `apt-get -s install zeek` reaches conflicting
    # assignments. Warning on every run about a tool that cannot be installed
    # trains an operator to ignore preflight, which costs more than the missing
    # check is worth. Re-add it the day the package is installable again.
    "trafficmon": ("tcpdump", ["tshark", "dumpcap", "suricata"]),
    # None core, empty optional: genuinely zero external binaries (pure
    # Python http.client/html.parser), not "nobody's declared this agent
    # yet" (agent_tools answers None for that).
    "research": (None, []),
}


def _unchecked_programs() -> list[str]:
    """The programs a BUILT recon agent runs without option checks: they run
    in the recon sandbox, so it must start here. A shipped agent never has any
    (recon_runner refuses the field on one)."""
    if MASTER_DIR.parent != paths.built_agents(AGENTI_ROOT):
        return []
    import run_coverage
    return sorted(run_coverage.manifest_unchecked(MASTER_DIR / "manifest.json"))


# Programs whose absence is on purpose, never reported (enum-agent/enum.deps says why).
_FINE_WITHOUT = {"showmount"}


def agent_tools() -> tuple[str | None, list[str]] | None:
    """This agent's programs: AGENT_TOOLS, or its manifest.json (beside its code
    in the master copy). Only enum cannot do without one (nmap): run_scan answers
    a clean "not installed" for any other. None: nobody declared any."""
    if AGENT_NAME in AGENT_TOOLS:
        return AGENT_TOOLS[AGENT_NAME]
    try:
        data = json.loads((MASTER_DIR / "manifest.json").read_text(encoding="utf-8"))
        names = [p["name"] for p in data.get("programs", []) if isinstance(p, dict) and p.get("name")]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    core = "nmap" if AGENT_NAME == "enum" else None
    return (core, [n for n in names if n != core and n not in _FINE_WITHOUT]) if names else None


def check_sandbox() -> None:
    """A file-analysis agent runs every program inside bubblewrap, with a
    syscall filter; so does a built agent with programs whose options are not
    checked, on the run's private network. If the sandbox cannot start here,
    the agent would be refused at its first program; say so before the run
    spends anything. Nothing else needs it.

    This runs the REAL sandbox (shared/sandbox.py), not a hand-built bubblewrap
    command: a probe that differs from what a run does can pass while a run
    fails, and the filter is part of what must start."""
    unchecked = ", ".join(_unchecked_programs())
    if unchecked:
        pnet = os.environ.get("AGENTI_PRIVATE_NET", "")
        if not pnet:
            add(False, "sandbox", f"{unchecked} (options not checked) run only on the run's private "
                "network, and this run has none (no pnet.conf): start it with sudo agenti <agent> start, which "
                "makes it")
            return
        ip = next((p for p in ("/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip") if os.path.exists(p)), "/usr/sbin/ip")
        probe = _sandbox_probe([ip, "-4", "route", "show", "default"], "recon", Path(pnet))
        if probe and "default via" not in probe.stdout:
            add(False, "sandbox", f"the run's private network has no route out ({probe.stdout.strip()[:120] or 'empty'}): "
                "start the run again; sudo agenti verify checks that this machine can make one")
        elif probe:
            add(True, "sandbox", f"bubblewrap can create the sandbox for {unchecked} (options not checked) "
                "on the run's private network, with its syscall filter")
    elif agent_scope_kind() == "files" and _sandbox_probe(["/usr/bin/true"], "light"):
        add(True, "sandbox", "bubblewrap can create the analysis sandbox, with its syscall filter")


def check_capture() -> None:
    """The Traffic monitor's packets come from a service (capture_helper.py)."""
    if AGENT_NAME != "trafficmon":
        return
    sock = Path(os.environ.get("AGENTI_CAPTURE_DIR", "/run/agenti-capture")) / "sock"
    add(sock.is_socket(), "capture", "agenti-capture takes this run's requests" if sock.is_socket() else
        f"{sock} is missing, so nothing can be captured: sudo systemctl start agenti-capture.socket")


def _sandbox_probe(command: list[str], profile: str, private_net: Path | None = None):
    """The result of `command` in the sandbox, or None once a sandbox that
    cannot start has been reported."""
    import sandbox
    try:
        probe = sandbox.run(command, profile, private_net=private_net)
    except sandbox.SandboxUnavailable as e:
        add(False, "sandbox", f"{e}")
        return None
    if probe.ok:
        return probe
    add(False, "sandbox", f"bubblewrap cannot start under this unit ({probe.stderr.strip()[:200] or probe.exit_code}) — "
        f"the unit needs CAP_SYS_ADMIN in its bounding set; re-render it: sudo dpkg-reconfigure agenti")
    return None


def check_tools() -> None:
    """Allow-listed binaries must exist, or the agent burns turns (and tokens)
    rediscovering that they don't."""
    entry = agent_tools()
    if entry is None:
        add(True, "tools", f"no binary checklist defined for agent '{AGENT_NAME}' — unchecked")
        return
    core, optional = entry
    if core is None and not optional:
        add(True, "tools", "no external binaries required (pure Python)")
        return
    import tool_catalog       # finds a program under its distribution name too
    missing_req = [] if (core is None or tool_catalog.which_program(core)) else [core]
    missing_opt = [b for b in optional if tool_catalog.which_program(b) is None]
    if missing_req:
        add(False, "tools", f"missing required: {', '.join(missing_req)}")
    elif missing_opt:
        add(True, "tools", f"{f'{core} present; ' if core else ''}optional missing: {', '.join(missing_opt)}")
    else:
        add(True, "tools", "all allow-listed binaries present")


def check_tool_settings() -> None:
    """An agent whose program list an admin may change must be able to apply
    those changes; anything unreadable stops the start (operator decision
    2026-10-21). The run reads them the same way (tool_settings_store.
    settings_for_run); checking here puts the reason on a FAIL line."""
    import tool_catalog as tc
    import tool_settings_store as tss
    if not tss.has_enforced_list(SHARED_DIR, AGENT_NAME):
        return
    try:
        base, _purposes = tss.baseline(SHARED_DIR, AGENT_NAME)
        _catalog, settings = tss.settings_for_run(ORG_DIR, SHARED_DIR, AGENT_NAME, base)
    except (tc.CatalogError, tss.StoreError) as e:
        add(False, "tool-settings", f"{e}\n       An admin can fix it: save {AGENT_NAME}'s program list "
            f"again (Settings → Agents → {AGENT_NAME} → Tool allow-list, or sudo agenti {AGENT_NAME} "
            f"tool-settings set ...); if the catalog is missing: sudo apt install --reinstall agenti")
        return
    words = {"enable": "added", "disable": "removed", "approvable": "offered for approval"}
    changed = [f"{len(settings[k])} {w}" for k, w in words.items() if settings.get(k)]
    add(True, "tool-settings", f"the admin's program changes apply ({', '.join(changed) or 'none made'})")


def agent_scope_kind() -> str | None:
    """This agent's scope kind, from the root-owned capabilities.json
    deploy.sh writes beside its MASTER copy — the same descriptor the
    CLI's `tools` verb and `engagement-set` already read, never re-derived
    a second way. None when it cannot be determined; the engagement check
    then validates the whole record rather than one kind's view, and says
    so, instead of guessing."""
    try:
        data = json.loads((MASTER_DIR / "capabilities.json").read_text())
        return scope_kinds.LABELS.get(str(data.get("scope_kind") or ""))
    except (OSError, json.JSONDecodeError, AttributeError):
        return None


def check_engagement() -> None:
    if agent_scope_kind() == "files":
        add(True, "engagement", "not applicable: a file-analysis agent touches no network or client asset")
        return
    try:
        # Imported here (it sits beside this file) so a missing or broken copy
        # is a reported check failure, not a crash before any check runs.
        import engagement_context as ec
    except Exception as e:
        add(False, "engagement", f"cannot import engagement_context: {e}")
        return
    kind = agent_scope_kind()
    try:
        if kind:
            eng = ec.load_engagement(kind, org_dir=ORG_DIR, agent=AGENT_NAME)
            note = f"{len(eng.in_scope)} {kind} scope entries"
        else:
            # Scope kind unknown (no capabilities.json yet): validate the record
            # as a whole and check the window on whichever kind has entries.
            # The harness will still refuse if ITS kind turns out empty.
            record = ec.read_record(ORG_DIR / ec.ORG_ENGAGEMENT_FILENAME)
            populated = [k for k in ec.SCOPE_KINDS if record["scope"][k]["in_scope"]]
            eng = ec.engagement_from_record(record, populated[0])
            note = (f"scope kind of this agent unknown (no capabilities.json) — record valid, "
                    f"entries for: {', '.join(populated)}")
        ec.assert_in_window(eng)
    except Exception as e:
        add(False, "engagement", str(e))
        return
    add(True, "engagement",
        f"{eng.engagement_id} in window {eng.valid_from}..{eng.valid_until}, {note}")


def check_approval() -> None:
    """Admin approval gate, bound to CONTENT: `org/approval.json` records the
    digest of the engagement an admin approved, and this check passes only
    while the engagement still has that digest. Editing a scope entry,
    a date or the notes after approval therefore fails the next start until
    an admin approves again — the property that makes approval mean
    something. Always required: a save records its own approval, or a second
    admin approves it. Root-enforced like every other check here: approval.json is written
    only by the root-gated engagement verbs, so the agent cannot approve
    itself.

    Segregation of duties is the CLI's: `engagement-second-approver` (a
    change waits for a DIFFERENT admin) when saving, and
    `require-separate-approver` (the approver may not start runs) at start
    time — preflight runs as the service account and cannot read iam.db.
    """
    if agent_scope_kind() == "files":
        add(True, "approval", "not applicable: no engagement scope to approve")
        return
    try:
        import engagement_context as ec
        record = ec.read_record(ORG_DIR / ec.ORG_ENGAGEMENT_FILENAME)
    except Exception:
        add(True, "approval", "engagement failed to load — reported by the engagement check instead")
        return
    status = ec.approval_status(record, ec.read_approval(ORG_DIR / ec.APPROVAL_FILENAME))
    mismatch = ec.run_approval_mismatch(ORG_DIR, _INSTANCE_HINT)
    if status["current"] and mismatch:
        add(False, "approval", mismatch)
        return
    if status["current"]:
        add(True, "approval", f"'{record['engagement_id']}' {status['reason']}")
        return
    add(False, "approval",
        f"'{record['engagement_id']}' is not approved as it stands: {status['reason']}. "
        f"An admin approves it in Settings → Engagement (Save and close), or runs:\n"
        f"       sudo agenti engagement approve")


def main() -> int:
    for fn in (check_clock, check_encrypted, check_code_immutable,
               check_secrets, check_claude_code, check_scans, check_sandbox, check_capture, check_tools, check_tool_settings,
               check_scope_fence, check_egress, check_engagement, check_approval):
        try:
            fn()
        except Exception as e:                       # a check itself blowing up = fail
            add(False, fn.__name__, f"raised: {e}")

    print("preflight checks:")
    for ok, label, detail in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}: {detail}")

    failed = [r for r in results if not r[0]]
    if failed:
        print(f"\npreflight FAILED ({len(failed)} check(s)); "
              f"harness will NOT start.", file=sys.stderr)
        return 1
    print("\npreflight OK; starting harness.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

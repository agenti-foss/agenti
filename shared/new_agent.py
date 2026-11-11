#!/usr/bin/env python3
"""
new_agent.py — the scaffolding engine behind `agenti new <name>`.

A hand-written agent file and this CLI scaffold produce the SAME shape: an
AgentContract with a non-empty tool list and a real scope boundary. This script is what makes
that shape concrete for the CLI front-end. It does not invent a second
creation path — it generates exactly the file a human would otherwise
write by copying enum-agent.py or research-agent.py and editing it by hand,
with the boilerplate already correct and clearly marked where it is NOT
(the one example tool, which is a stub by design — see its docstring).

WHY THIS IS A SEPARATE PYTHON SCRIPT, NOT BASH: the actual output is
templated Python source, and after writing it this script PY_COMPILES it
and constructs the AgentContract in a subprocess to confirm it doesn't
raise (see `_smoke_test`) — the same validation deploy.sh does at deploy
time, run here instead, at scaffold time, so a broken scaffold is caught
in the two seconds after `agenti new` runs, not the next time someone
tries to deploy it.

WHY THIS RUNS AGAINST SYSTEM PYTHON, NOT THE VAULT'S VENV: unlike every
other agent operation, this one happens BEFORE deployment — the vault may
be locked, or this may be the very first agent ever scaffolded in a fresh
checkout. It only needs the standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

import cli_text
import scope_kinds

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")   # matches deploy.sh's own check


class ScaffoldError(Exception):
    """Raised for any condition that should stop scaffolding with a clear,
    user-facing message — never let a raw traceback be the first thing
    someone sees from a tool meant to be a good first impression."""


def _fail(msg: str) -> NoReturn:
    raise ScaffoldError(msg)


# ---------------------------------------------------------------------------
# validation — every check that can refuse BEFORE anything is written
# ---------------------------------------------------------------------------
def validate_name(name: str) -> None:
    if not name:
        _fail("an agent name is required.\n  usage: agenti new <name> [options]\n"
              "  example: agenti new logtriage")
    if not NAME_RE.match(name):
        _fail(
            f"'{name}' is not a valid agent name.\n"
            f"  allowed: lowercase letters, digits, hyphens; must start with a "
            f"letter; 32 characters max.\n"
            f"  this matches deploy.sh's own requirement, since the name becomes "
            f"a directory name, part of a systemd instance name "
            f"(agenti-{name}-instance@<slot>), and a service-account-readable path — "
            f"those all reject the same things.\n"
            f"  examples of valid names: logtriage, dns-enum, research2"
        )
    # Every word the CLI or the API already uses in an agent's position —
    # mirrors api/cli_bridge.py's RESERVED_NAMES (this file is installed on
    # its own, so it can't import that one), plus the vault's own folders.
    # The SAME set as agent_builder.RESERVED (test_packaging keeps them equal).
    reserved = {
        "shared", "lost+found", "list", "lib", "agents",
        "new", "admin", "vault", "keys", "gui", "help", "docs", "setup", "setup-code", "verify",
        "team", "outputs",
        "engagement", "dashboard", "models", "principals", "users", "bindings", "principal-history",
        "user-history", "rename",
        "context", "instances", "copies",
    }
    if name in reserved:
        _fail(
            f"'{name}' is a reserved name — the CLI or the web API already uses it "
            f"(e.g. `agenti {name}`), so an agent called that could never be "
            f"addressed.\n  pick a different name, e.g. {name}-agent."
        )


def validate_scope(scope: str) -> None:
    if scope not in ("cidr", "domain"):
        _fail(
            f"--scope must be 'cidr' or 'domain', got '{scope}'.\n"
            f"  cidr   — the agent's authorization boundary is IP/CIDR ranges "
            f"(what enum and trafficmon use: shared/scope_cidr.py).\n"
            f"  domain — the agent's authorization boundary is domain names "
            f"(what research uses: shared/scope_domain.py).\n"
            f"  Building a genuinely different boundary (e.g. a set of log "
            f"sources)? Write a new ScopeBoundary implementation first (see "
            f"shared/scope_domain.py's docstring for the interface), then add "
            f"a third choice here — don't force it into cidr or domain."
        )


# `name` was always validated before being embedded into the
# generated agent source; `description` was not. It lands in TWO different
# textual contexts in _agent_py_template()'s output: plain docstring prose
# (name, ` — `, description) and a double-quoted Python string literal
# (argparse's own `description="..."`). A description containing `"""` can
# close the generated file's module docstring early; one containing `"` or
# `\` can break out of the argparse literal — either lets attacker-controlled
# text become executable statements in the scaffolded file, which `_smoke_test`'s
# `py_compile` check does not catch (it only proves the result still parses,
# not that it's the file the template intended). Only the trusted operator
# runs `agenti new`, but the day a web form fed this field it would be code
# execution, so the characters that make either breakout possible are refused
# rather than escaped in two different contexts.
_DESCRIPTION_BAD_CHARS = re.compile(r'["\'\\`\r\n]')


def validate_description(value: str) -> None:
    if not value:
        return
    if len(value) > 200:
        _fail(f"--description is {len(value)} characters; keep it to 200 or fewer "
              f"(it's meant to be a one-line summary, not the task prompt).")
    if _DESCRIPTION_BAD_CHARS.search(value):
        _fail(
            f"--description contains a character that isn't allowed: quotes, "
            f"backslashes, and backticks.\n"
            f"  it gets embedded directly into the generated agent's source "
            f"file (both a docstring and a Python string literal), so those "
            f"characters could break out of one and inject code into the "
            f"scaffolded file.\n"
            f"  rephrase without quotes/backslashes/backticks, e.g.: "
            f"'triages application logs for anomalies'"
        )


# ---------------------------------------------------------------------------
# interactive prompting — used only when a required field is missing AND
# stdin is a real terminal (mirrors the harness's own `[[ -t 0 ]]` checks
# for the vault passphrase and the API key prompt)
# ---------------------------------------------------------------------------
def _prompt(label: str, default: str = "", validator=None) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        try:
            value = input(f"{label}{suffix}: ").strip() or default
        except EOFError:
            _fail(f"no value given for '{label}' and input ended — "
                  f"pass it as a flag instead (see: agenti new --help)")
        if validator:
            try:
                validator(value)
            except ScaffoldError as e:
                print(f"  ✗ {e}", file=sys.stderr)
                continue
        return value


def interactive_fill(args: argparse.Namespace) -> None:
    if not sys.stdin.isatty():
        return   # nothing to prompt into; missing fields will fail validation below
    print(f"Scaffolding a new agent pack. Answers become {args.name}-agent/ — "
          f"press Enter to accept a default in [brackets].\n")
    if not args.scope:
        args.scope = _prompt("scope type (cidr or domain)", "cidr",
                             lambda v: validate_scope(v))
    if not args.description:
        args.description = _prompt(
            "one-line description", f"{args.name} agent (describe its purpose)",
            lambda v: validate_description(v))


# ---------------------------------------------------------------------------
# templates
# ---------------------------------------------------------------------------
def _agent_py_template(name: str, scope: str, description: str) -> str:
    class_name = scope_kinds.CLASS_OF_KIND["cidr" if scope == "cidr" else "domain"]
    scope_module = "scope_cidr" if scope == "cidr" else "scope_domain"

    return f'''#!/usr/bin/env python3
"""
{name}-agent.py — {description}

SCAFFOLDED by `agenti new {name}`. This is a STARTING POINT, not a finished
agent — everything marked TODO below needs your attention before this is
real. Three existing agents show what "finished" looks like for different
shapes: enum-agent.py (active scanner, CIDR scope, one central validator),
trafficmon-agent.py (passive collector, CIDR scope, per-tool inline checks),
research-agent.py (active web fetcher, domain scope, per-tool checks + rate
limits). Read whichever is closest to what you're building.

WHAT'S ALREADY WIRED (do not need to touch, and generally shouldn't):
  - The harness (shared/agent_runtime.py): secrets loading, audit logging,
    SIGTERM handling, run-config parsing, the report skeleton.
  - The scope boundary (shared/{scope_module}.py, via SCOPE below): the
    narrowing rule and per-call containment checks.
  - The contract (shared/agent_contract.py, via CONTRACT below): this is
    what makes it STRUCTURALLY IMPOSSIBLE to deploy this file with no tools
    or no scope — CONTRACT's own __post_init__ raises if you remove the one
    example tool below without adding a replacement.

WHAT YOU MUST EDIT (all marked TODO):
  1. ALLOWED_BINARIES / whatever your validator checks, if you shell out to
     external tools at all — this template's example tool does not.
  2. The example tool (record_note) — replace it with your real tool(s).
     Keep the shape: validate the target against SCOPE before doing
     anything, log REQUESTED/EXECUTING lines, save real output to disk if
     it's large, return a trimmed summary.
  3. TASK / _OPERATIONAL_NOTES — the prompt the agent actually sees.
  4. The organization engagement — set once for every agent by an
     admin (sudo agenti engagement set ..., or the GUI). This is
     the ONE master scope every launch reads. Model and caps are set at
     launch time (agenti ... start --model ...), narrowed by the organization's
     own policy (the SAME engagement record) — there is nothing left to
     hardcode here.
"""

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from agent_tools import tool

from engagement_context import (build_system_prompt, assert_in_window,
                                load_engagement, EngagementError)
import agent_runtime
import paths
import session_runner
from agent_contract import AgentContract
from agent_runtime import Profile
from {scope_module} import {class_name}

# ---------------------------------------------------------------------------
# 0. RUN PROFILE
# ---------------------------------------------------------------------------
SCOPE = {class_name}(agent_name="{name}")

AGENTI_ROOT = paths.data_root()
# Everything lives under the one organization directory.
ORG_DIR = AGENTI_ROOT / "org"
AGENT_NAME = "{name}"
AGENT_DIR = Path(os.environ.get("AGENTI_INSTANCE", str(ORG_DIR / AGENT_NAME)))
SHARED_DIR = AGENTI_ROOT / "shared"


# Placeholder numbers — agent_runtime.load_run_config() ALWAYS overwrites
# every one of these before a run starts, resolved against the organization's
# policy (CLAUDE.md "Current plan"). model=None is never actually used to
# run anything: --model is mandatory at launch, checked there. Still a
# one-entry dict (not a bare Profile) so AgentContract's own "profiles must
# be non-empty" invariant is structurally impossible to bypass by removing it.
PROFILES: dict[str, Profile] = {{
    "run": Profile(
        name="run",
        model=None,
        max_turns=0,
        max_budget_usd=0.0,
        timeout_s=0,
        data_root=AGENT_DIR,
    ),
}}


# ---------------------------------------------------------------------------
# 1. SCOPE + STATE
# ---------------------------------------------------------------------------
ALLOWED_TARGETS: list = []      # populated by configure() — empty means fail closed
ENGAGEMENT = None
PROFILE: Profile | None = None

DATA_DIR: Path | None = None    # set by configure(); reuses scans/ (existing CLI works unchanged)
EXECUTED_ACTIONS: list[dict] = []   # feeds the report's "Actions taken" section

LOG = logging.getLogger("{name}_agent")


# ---------------------------------------------------------------------------
# 2. TOOLS  (the agent's only access to anything — TODO: replace this stub)
# ---------------------------------------------------------------------------
@tool(
    "record_note",
    "STUB — replace this with your real tool(s). Validates `target` against "
    "scope, then records `note` about it. Demonstrates the required shape: "
    "scope check first, audit log, disk-backed output, trimmed response.",
    {{"target": str, "note": str}},
)
async def record_note(args):
    target = str(args.get("target", "")).strip()
    note = str(args.get("note", "")).strip()

    ok, reason = SCOPE.contains(target, ALLOWED_TARGETS)
    LOG.info("REQUESTED | record_note %s | verdict=%s", target, reason)
    if not ok:
        EXECUTED_ACTIONS.append({{"action": f"record_note {{target}}",
                                 "verdict": f"DENIED: {{reason}}"}})
        return {{"content": [{{"type": "text", "text": f"DENIED: {{reason}}"}}],
                "is_error": True}}

    path = DATA_DIR / "notes.jsonl"
    with path.open("a") as f:
        f.write(json.dumps({{"target": target, "note": note,
                            "ts": datetime.now(timezone.utc).isoformat()}}) + "\\n")
    EXECUTED_ACTIONS.append({{"action": f"record_note {{target}}", "verdict": "ok"}})
    return {{"content": [{{"type": "text", "text": f"recorded: {{target}} — {{note}}"}}]}}


# ---------------------------------------------------------------------------
# 3. SYSTEM PROMPT
# ---------------------------------------------------------------------------
# TODO: replace with real guidance for your tools.
_OPERATIONAL_NOTES = """\\
TODO: describe how to use your real tools here. This placeholder only knows
about record_note, the stub tool — replace this whole block once you have
real tools.

If a finding looks critical, stop and summarize it for human review.
"""

RUN_CTX: dict = {{}}       # this run's instruction files, loaded by configure()
SYSTEM_PROMPT = ""        # composed by configure()


# ---------------------------------------------------------------------------
# 4. CONFIGURE  (bind a profile -> engagement -> scope, paths, prompt)
# ---------------------------------------------------------------------------
def _load_run_target(ceiling: list) -> list:
    # required=True: matches enum/research (an active tool should always be
    # pointed at something explicit). Set required=False if this agent is a
    # passive collector where "the whole ceiling" is a legitimate default —
    # see trafficmon-agent.py's own _load_run_target for that shape.
    path = AGENT_DIR / "run-target"
    text = path.read_text() if path.exists() else ""
    return SCOPE.narrow(ceiling, text, required=True)


def configure(profile: Profile) -> Profile:
    global ENGAGEMENT, ALLOWED_TARGETS, DATA_DIR, SYSTEM_PROMPT, PROFILE, RUN_CTX

    PROFILE = profile

    # ONE master scope: the engagement record, viewed through
    # this agent's scope kind — editing/approving it from the GUI is what
    # makes it authoritative for every launch. Every failure names the fix.
    try:
        ENGAGEMENT = load_engagement(SCOPE.kind, org_dir=ORG_DIR,
                                     agent=AGENT_NAME, require_approved=True)
    except EngagementError as e:
        sys.exit(f"REFUSING: {{e}}")

    ALLOWED_TARGETS = SCOPE.ceiling_from_engagement(ENGAGEMENT)

    assert_in_window(ENGAGEMENT)

    if not profile.data_root.exists():
        sys.exit(f"REFUSING: {{profile.data_root}} does not exist. This agent's "
                 f"instance was not provisioned — run:\\n"
                 f"  sudo agenti {{AGENT_NAME}} provision")

    DATA_DIR = (profile.data_root / "scans").resolve()
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        (profile.data_root / "reports").mkdir(parents=True, exist_ok=True)
    except OSError as e:
        sys.exit(f"REFUSING: cannot create {{DATA_DIR}}: {{e}}")
    try:
        agent_runtime.configure_audit_log(LOG, profile.data_root / "audit.log")
    except OSError as e:
        sys.exit(f"REFUSING: cannot open the audit log under {{profile.data_root}}: {{e}}")

    ALLOWED_TARGETS = _load_run_target(ALLOWED_TARGETS)
    profile = agent_runtime.load_run_config(profile, AGENT_DIR, org_dir=ORG_DIR, logger=LOG)
    PROFILE = profile

    agent_runtime.load_secrets(agent_runtime.secrets_path_list(AGENT_DIR, AGENT_NAME, ORG_DIR, SHARED_DIR))
    agent_runtime.require_api_key(AGENT_NAME, profile.model)

    _this_run = (
        "SCOPE FOR THIS RUN\\n"
        f"You may act ONLY on: {{SCOPE.describe(ALLOWED_TARGETS)}}\\n"
        "This is a subset of the engagement scope, selected for this run. Any "
        "action targeting anything else will be denied.\\n"
    )
    # Instruction files: this run's read-only snapshot (shared/context_store.py).
    try:
        RUN_CTX = agent_runtime.load_run_context(AGENT_DIR)
    except agent_runtime.RunContextError as e:
        sys.exit(f"REFUSING: {{e}}")
    SYSTEM_PROMPT = (build_system_prompt(ENGAGEMENT) + "\\n\\n"
                     + _this_run + "\\n" + agent_runtime.run_briefing(AGENT_DIR) + "\\n"
                     + agent_runtime.compose_instructions(RUN_CTX))

    LOG.info("PROFILE | %s | engagement=%s | scope=%s | model=%s | caps=%dt/$%s/%ds",
             profile.name, ENGAGEMENT.engagement_id,
             SCOPE.describe(ALLOWED_TARGETS), profile.model,
             profile.max_turns, profile.max_budget_usd, profile.timeout_s)
    return profile


# ---------------------------------------------------------------------------
# 5. THE DECLARATIVE MANIFEST (CLAUDE.md §3f)
# ---------------------------------------------------------------------------
TASK = "TODO: describe the task for the agent's first message here."

# This agent's own tools; the shared ones are added just below.
_TOOL_NAMES = ("record_note",)      # TODO: your real tool names go here
_TOOLS = (record_note,)             # TODO: your real tool functions go here
# The tools every agent shares (agent_runtime.run_tools); the holder lets
# ask_operator read the StateStore run() creates later.
_STATE_HOLDER = agent_runtime.StateHolder()
_names, _shared = agent_runtime.run_tools(AGENT_DIR, _STATE_HOLDER)
_TOOL_NAMES, _TOOLS = _TOOL_NAMES + _names, _TOOLS + _shared

CONTRACT = AgentContract(
    name=AGENT_NAME,
    tool_names=_TOOL_NAMES,
    tools=_TOOLS,
    mcp_server_name="{name}",
    scope=SCOPE,
    profiles=PROFILES,
    operational_notes=_OPERATIONAL_NOTES,
    task=TASK,
)
MCP_SERVER = None   # built by engine_claude, only for a run on Claude
TOOL_ALLOWLIST_HOOK = CONTRACT.make_tool_allowlist_hook(LOG)


# ---------------------------------------------------------------------------
# 6. REPORT
# ---------------------------------------------------------------------------
def write_report(profile: Profile, result, started: float, status: str,
                 findings: str | None = None, note: str | None = None,
                 resumed_from: str | None = None) -> Path | None:
    if ENGAGEMENT is None or PROFILE is None:
        return None
    now = datetime.now(timezone.utc)
    reports = profile.data_root / "reports"
    try:
        reports.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    path = reports / f"{{ENGAGEMENT.engagement_id}}-{{now:%Y%m%d-%H%M%S}}.md"

    findings = findings or agent_runtime.findings_text(result)

    L = agent_runtime.report_header(
        title="{name} Report", engagement=ENGAGEMENT, status=status,
        agent_name=AGENT_NAME, profile=profile, scope_label="acted on",
        scope_desc=SCOPE.describe(ALLOWED_TARGETS), started=started, result=result,
        resumed_from=resumed_from,
    )
    if note:
        L += ["", f"> **Note:** {{note}}"]

    # Every note and steering message this run received (CLAUDE.md §3h).
    L += agent_runtime.report_inputs(AGENT_DIR, since=started)

    L += ["", "---", "", "## Findings", ""]
    L.append(findings.strip() if findings else
            "_No findings were produced — the run did not reach a summary._")

    L += ["", "---", "", "## Actions taken", ""]
    if EXECUTED_ACTIONS:
        for a in EXECUTED_ACTIONS:
            L.append(f"- `{{a['action']}}` — {{a['verdict']}}")
    else:
        L.append("_No actions were taken._")

    L += agent_runtime.context_versions_markdown(RUN_CTX)
    L += ["", "---", "", f"_Generated {{now:%Y-%m-%d %H:%M:%S}} UTC._", ""]

    try:
        path.write_text("\\n".join(L))
    except OSError as e:
        print(f"[warn] could not write report: {{e}}")
        return None
    return path


# ---------------------------------------------------------------------------
# 7. RUN
# ---------------------------------------------------------------------------
async def run(profile: Profile) -> int:
    """The run loop (state, resume, the turn pump, interrupt, the timeout and a
    report on EVERY outcome) is shared with every other agent: shared/
    session_runner.py. What is specific to this agent is handed over here."""
    return await session_runner.run_session(session_runner.Session(
        profile=profile, contract=CONTRACT, mcp_server=MCP_SERVER,
        allowlist_hook=TOOL_ALLOWLIST_HOOK, system_prompt=SYSTEM_PROMPT,
        agent_dir=AGENT_DIR, org_dir=ORG_DIR, log=LOG, state_holder=_STATE_HOLDER,
        engagement_id=ENGAGEMENT.engagement_id,
        target_label=SCOPE.describe(ALLOWED_TARGETS),
        write_report=write_report))


def main() -> int:
    agent_runtime.install_sigterm_handler()
    ap = argparse.ArgumentParser(allow_abbrev=False,
        description="{description} Model and caps are set at launch "
                    "(agenti ... start --model ...), not by a flag here.")
    ap.parse_args()

    profile = PROFILES["run"]
    profile = configure(profile)
    return agent_runtime.run_agent(run(profile))


if __name__ == "__main__":
    sys.exit(main())
'''


# ---------------------------------------------------------------------------
# writing + self-check
# ---------------------------------------------------------------------------
def _smoke_test(agent_py: Path) -> None:
    """py_compile the generated file. Catches a broken template immediately —
    the scaffold should never hand someone a syntax error as their first
    experience. (Constructing the actual AgentContract requires
    claude_agent_sdk, which may not be installed outside the vault's venv, so
    that deeper check happens at `agenti <name> verify` / deploy time instead —
    this is the check that's always possible, right here, right now.)"""
    result = subprocess.run([sys.executable, "-m", "py_compile", str(agent_py)],
                            capture_output=True, text=True)
    if result.returncode != 0:
        _fail(
            f"the generated {agent_py.name} does not even parse — this is a bug "
            f"in new_agent.py's template, not something you did:\n"
            f"{result.stderr}\n"
            f"Please report this rather than hand-fixing it silently."
        )


def scaffold(args: argparse.Namespace) -> Path:
    validate_name(args.name)
    interactive_fill(args)
    validate_scope(args.scope or "")
    # Re-validated here even though interactive_fill's prompt already ran a
    # validator: --description on the command line (the non-interactive path)
    # never goes through interactive_fill's validator at all.
    validate_description(args.description or "")

    out_dir = Path(args.dir) / f"{args.name}-agent"
    if out_dir.exists():
        _fail(
            f"{out_dir} already exists — refusing to overwrite it.\n"
            f"  remove it first if you really want to re-scaffold, or pick a "
            f"different name."
        )

    # Filesystem errors here (a read-only --dir, a missing parent, a
    # permission problem) are real and not rare — a typo'd --dir is the most
    # likely way to hit this. Wrapped so the operator sees WHAT failed and
    # WHERE, not a Python traceback through pathlib's internals. If we got
    # far enough to create the directory before failing, clean it up too, so
    # a retry doesn't immediately hit "already exists" from the dead attempt.
    created_dir = False
    try:
        out_dir.mkdir(parents=True)
        created_dir = True
        agent_py = out_dir / f"{args.name}-agent.py"
        agent_py.write_text(_agent_py_template(args.name, args.scope,
                                               args.description or f"{args.name} agent"))
        # The shipped default system prompt: what an admin edits in Settings →
        # Agents once the agent is deployed. Required — a run without one is refused.
        (out_dir / "context").mkdir()
        (out_dir / "context" / "system-prompt.md").write_text(
            "## Objective\n\n"
            f"{args.description or args.name + ' agent'}. TODO: describe what this agent "
            "should achieve and what its final summary should contain.\n\n"
            "## How you work\n\n"
            "TODO: describe how to use your real tools here. This placeholder only "
            "knows about record_note, the stub tool.\n\n"
            "If a finding looks critical, stop and summarize it for human review.\n")
    except OSError as e:
        if created_dir:
            import shutil
            shutil.rmtree(out_dir, ignore_errors=True)
        _fail(
            f"could not write {out_dir}: {e}\n"
            f"  check that {args.dir!r} exists and you have permission to "
            f"write into it — pass a different --dir if not."
        )

    _smoke_test(agent_py)

    return out_dir


# ---------------------------------------------------------------------------
_JsonAwareArgumentParser = cli_text.JsonAwareArgumentParser   # a bad field is a JSON message, not an empty stdout and a 500


def build_parser() -> argparse.ArgumentParser:
    ap = _JsonAwareArgumentParser(allow_abbrev=False, 
        prog="agenti new",
        description="Scaffold a new agent pack from the same contract every "
                    "agent is built from (CLAUDE.md §3f). Generates "
                    "<name>-agent/ with a working, runnable skeleton.",
        epilog="Fields not given as flags are prompted for interactively "
              "when run from a terminal. Example:\n"
              "  agenti new logtriage --scope domain \\\n"
              "      --description 'triages application logs for anomalies'",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("name", help="agent name — lowercase letters, digits, "
                    "hyphens; becomes <name>-agent/ and part of the systemd "
                    "unit name agenti-<name>-instance@<slot>")
    ap.add_argument("--scope", choices=("cidr", "domain"),
                    help="the agent's authorization boundary type: 'cidr' for "
                        "IP/network-based agents, 'domain' for web/OSINT-based "
                        "agents. See shared/scope_cidr.py / scope_domain.py.")
    ap.add_argument("--description", metavar="TEXT",
                    help="one-line description, used in the generated "
                        "docstring and --help text")
    ap.add_argument("--dir", default=".", metavar="PATH",
                    help="where to create <name>-agent/ (default: current "
                        "directory — run this from your source checkout)")
    ap.add_argument("--json", action="store_true",
                    help="emit one JSON object on stdout instead of the "
                        "human-readable next-steps text; errors become "
                        '{"error": "..."} with a non-zero exit, the same '
                        "one-stream contract every other agenti verb keeps")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        out_dir = scaffold(args)
    except ScaffoldError as e:
        if args.json:
            print(json.dumps({"error": str(e)}))
        else:
            print(f"\nerror: {e}\n", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({
            "name": args.name,
            "dir": str(out_dir),
            "files": sorted(p.name for p in out_dir.iterdir() if p.is_file()),
            "created": True,
            # Said in the payload, not just in the prose below, because the
            # GUI shows this to someone who cannot see a terminal: a scaffold
            # is a starting point, and nothing runs it until a human edits
            # its tools and an admin deploys it.
            "runnable": False,
            "next_steps": (f"edit {out_dir.name}/{args.name}-agent.py (its record_note "
                           f"stub is the only tool it has), then on the host: "
                           f"sudo ./shared/deploy.sh"),
        }))
        return 0

    print(f"""
scaffolded: {out_dir}/
  {args.name}-agent.py

This is a STARTING POINT — every TODO in {args.name}-agent.py needs your
attention before it does anything real.

  1. Review and edit {out_dir}/{args.name}-agent.py — especially the
     record_note stub tool (section 2).
  2. When it's ready for the hardened layout (from the source checkout):
       sudo ./shared/deploy.sh
  3. Set and approve the engagement, once for every agent in it —
     every launch reads this SAME record, and an admin's own policy on it
     (agenti engagement set --allowed-models ..., caps, whether
     approval is even required) governs what an operator may launch with:
       sudo agenti engagement set --engagement-id <id> --client <name> ...
       sudo agenti engagement approve
     (or Settings → Engagement in the GUI).
  4. Run it:
       sudo agenti {args.name} start -t <target> --model sonnet
     (--model is mandatory, from the organization's allowed list set in step 3.)

There is no standalone "run it by hand, no deployment needed" shortcut any
more (CLAUDE.md "Current plan"): the model and caps are resolved from the
organization's own engagement record at launch, so a real deployment is what
makes a run of ANY kind possible now, not an extra step for commercial use.
""")
    return 0


if __name__ == "__main__":
    sys.exit(main())

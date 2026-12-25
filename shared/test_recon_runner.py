#!/usr/bin/env python3
"""test_recon_runner.py — the generic recon runner (shared/recon_runner.py).

    python3 shared/test_recon_runner.py

No root, no vault, no SDK (a structural fake of claude_agent_sdk is installed
first, the same way test_tool_registry.py does it). What matters:
  * a manifest binds the runner to ONE agent and ONE program allow-list;
  * every program is re-checked at run time against the baseline list and the
    reviewed catalog — a hand-edited manifest cannot smuggle in a program the
    catalog refuses (shells, exploitation tooling, anything blocked);
  * the denied argument patterns and the tool set are fixed, never from the
    manifest;
  * the commands the run's tools will actually accept are exactly the
    manifest's programs, with the catalog's own extra refusals applied.
"""
import json
import os
import sys
import tempfile
from types import SimpleNamespace
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

# ---- a structurally faithful fake of claude_agent_sdk, before any import ----
_fake = types.ModuleType("claude_agent_sdk")


def _tool(name, description, schema):
    def deco(fn):
        fn.tool_name, fn.description, fn.input_schema = name, description, schema
        return fn
    return deco


class _Stub:
    def __init__(self, *a, **k):
        pass


_fake.tool = _tool
_fake.ClaudeAgentOptions = _Stub
_fake.ClaudeSDKClient = _Stub
_fake.HookMatcher = _Stub
_fake.ResultMessage = type("ResultMessage", (), {})
_fake.create_sdk_mcp_server = lambda **kw: types.SimpleNamespace(**kw)
sys.modules["claude_agent_sdk"] = _fake

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


root = Path(tempfile.mkdtemp(prefix="agenti-test-recon-"))
(root / "shared").mkdir()
(root / "default").mkdir()
os.environ["AGENTI_ROOT"] = str(root)
os.environ.pop("AGENTI_INSTANCE", None)

import tool_catalog as tc  # noqa: E402

# the real shipped catalog, so the test covers what is actually deployed, in
# the code folder where the package installs it
(root / "lib").mkdir()
os.environ["AGENTI_LIBDIR"] = str(root / "lib")
CATALOG = root / "lib" / "tool-catalog.json"
CATALOG.write_text((HERE / "tool-catalog.json").read_text())
import recon_runner as rr  # noqa: E402


def write_manifest(name, programs, folder=None, **extra):
    d = root / "agents" / (folder or name); d.mkdir(parents=True, exist_ok=True)
    m = {"name": name, "title": name.title(), "description": "test", "kind": "recon",
         "scope_kind": "cidr", "tool_names": ["run_scan", "read_scan"], "programs": programs, **extra}
    p = d / "manifest.json"; p.write_text(json.dumps(m)); return p


def refuses(fn):
    try:
        fn()
    except SystemExit as e:
        return str(e)
    except rr.ManifestError as e:
        return str(e)
    return None


section("the shipped enum manifest binds the runner to enum")
(root / "agents" / "enum").mkdir(parents=True)
(root / "agents" / "enum" / "manifest.json").write_text((HERE.parent / "enum-agent" / "manifest.json").read_text())
rr.setup(root / "agents" / "enum" / "manifest.json")
check("agent name", rr.AGENT_NAME, "enum")
check("scope is a CIDR boundary", rr.SCOPE.kind, "cidr")
check("every baseline program is allowed",
      rr.ALLOWED_BINARIES, {p["name"] for p in tc.baseline_programs(tc.load_catalog(CATALOG))})
check("the tools are exactly run_scan and read_scan (plus the harness's own)",
      [n for n in rr.CONTRACT.tool_names if n in ("run_scan", "read_scan")], ["run_scan", "read_scan"])
_real = tc.which_program
tc.which_program = lambda n: None if n == "nikto" else f"/usr/bin/{n}"
rr.setup(root / "agents" / "enum" / "manifest.json")
tc.which_program = _real
check("the agent is told every installed program it has, and not a missing one",
      sorted(n for n in rr.ALLOWED_BINARIES if f"- {n}: " in rr.PROGRAMS_BRIEFING), sorted(rr.ALLOWED_BINARIES - {"nikto"}))
check("ask_operator and suggest_preference are always offered",
      {"ask_operator", "suggest_preference"} <= set(rr.CONTRACT.tool_names), True)
check("no team tools for a solo run", {"team_message", "propose_complete"} & set(rr.CONTRACT.tool_names), set())
check("the denied patterns are the fixed shared constant", rr.DENIED_PATTERNS, list(rr.tool_registry.RECON_DENIED_PATTERNS))

section("a built agent: only the programs it was given")
rr.setup(write_manifest("dns-check", [{"name": "dig", "purpose": "DNS lookups"},
                                       {"name": "ping", "purpose": "reachability"}]))
check("identity follows the manifest", (rr.AGENT_NAME, rr.AGENT_TITLE), ("dns-check", "Dns-Check"))
check("allow-list is exactly the two programs", rr.ALLOWED_BINARIES, {"dig", "ping"})
check("purposes are kept for the panel", rr.TOOL_PURPOSES["dig"], "DNS lookups")

section("the catalog's own refusals apply to a catalog program baked into a manifest")
rr.setup(write_manifest("web-check", [{"name": "curl", "purpose": "fetch headers"}]))
check("curl is allowed", rr.ALLOWED_BINARIES, {"curl"})
from tool_registry import check_shell_command  # noqa: E402


def judged(command, **kw):
    return check_shell_command(command, **kw)[:2]


ok1, why1 = judged("curl -I http://10.0.0.5/", allowed_binaries=rr.ALLOWED_BINARIES,
                                   denied_patterns=rr.DENIED_PATTERNS + tc.patterns_for_programs({"curl"}, tc.load_catalog(CATALOG)),
                                   scope=rr.SCOPE, scope_ceiling=rr.SCOPE.ceiling_from_engagement(
                                       types.SimpleNamespace(in_scope=["10.0.0.0/24"], out_of_scope=[])))
check("a plain header request to an in-scope host passes", ok1, True)

section("a program's own rules judge only that program (live, 2026-12-22)")
_cat = tc.load_catalog(CATALOG)
_every = {p["name"] for p in _cat["programs"]} | {p["name"] for p in tc.baseline_programs(_cat)}
_rules = rr.DENIED_PATTERNS + tc.patterns_for_programs(_every, _cat) + tc.builtin_extra_denied(_cat, _every)


def _verdict(cmd):
    return judged(cmd, allowed_binaries=_every, denied_patterns=_rules, scope=rr.SCOPE,
                                  scope_ceiling=rr.SCOPE.ceiling_from_engagement(
                                      types.SimpleNamespace(in_scope=["10.0.0.0/24"], out_of_scope=[])))


check("nmap -p works for an agent that also has smbmap", _verdict("nmap -sT -sV -p 21,22,445 10.0.0.5"), (True, "ok"))
import recon_programs as _rp  # noqa: E402
for _p in sorted(_every):
    _prog = _rp.program_for(_p)
    for _ex in (_prog.examples if _prog else ()):
        check(f"with every catalog program enabled, still runs: {_ex}", _verdict(_ex)[0], True)
check("smbmap's rule still holds for smbmap", "denied pattern" in _verdict("smbmap -H 10.0.0.5 -p secret")[1], True)
check("...by path and quoted too", ["denied pattern" in _verdict(c)[1] for c in ("/usr/bin/smbmap -p x -H 10.0.0.5", "'smbmap' -p x -H 10.0.0.5")], [True, True])
for _c in ("smbmap -H 10.0.0.5 --password secret", "smbmap -H 10.0.0.5 --username=bob", "smbmap -H 10.0.0.5 -p 'sec ret'", "smbmap -H 10.0.0.5 '-p' secret",
           "netexec smb 10.0.0.5 '-x' id", "netexec smb 10.0.0.5 -\\x id", "netexec smb 10.0.0.5 '-xhostname /a'", "netexec smb 10.0.0.5 -kx id",
           "netexec smb 10.0.0.5 --exe smbexec", "netexec smb 10.0.0.5 --nt", "netexec smb 10.0.0.5 '--sam'"):
    check(f"a blocked argument is blocked however it is written (run 4, F72): {_c}", "denied pattern" in _verdict(_c)[1], True)
check("...and what is allowed still is", [_verdict(c)[0] for c in ("smbmap -H 10.0.0.5 -u '' -p ''", "netexec smb 10.0.0.5 -u '' -p '' --shares --users")], [True, True])
check("netexec's by its other name", "denied pattern" in _verdict("nxc smb 10.0.0.5 -x id")[1], True)
check("a rule that lost its program judges everything", judged(
    "nmap -p 80 10.0.0.5", allowed_binaries=_every, denied_patterns=[str.__str__(r) + "" for r in _rules], scope=rr.SCOPE,
    scope_ceiling=[])[0], False)
ok2, why2 = judged("curl -X POST http://10.0.0.5/", allowed_binaries=rr.ALLOWED_BINARIES,
                                   denied_patterns=rr.DENIED_PATTERNS + tc.patterns_for_programs({"curl"}, tc.load_catalog(CATALOG)),
                                   scope=rr.SCOPE, scope_ceiling=rr.SCOPE.ceiling_from_engagement(
                                       types.SimpleNamespace(in_scope=["10.0.0.0/24"], out_of_scope=[])))
check("curl's own extra refusal (POST) still applies", ok2, False)

section("a hand-edited manifest cannot smuggle a program in")
for bad, why in (("bash", "block list"), ("sqlmap", "never"), ("python3", "block list"),
                 ("definitely-not-a-listed-tool", "not in the baseline")):
    msg = refuses(lambda b=bad: rr.setup(write_manifest("evil", [{"name": b, "purpose": "x"}])))
    check(f"{bad!r} refused", msg is not None and "REFUSING" in msg, True)
msg = refuses(lambda: rr.setup(write_manifest("evil", [])))
check("an empty program list refused", msg is not None, True)
try:
    rr.setup(root / "agents" / "no-such-agent" / "manifest.json")
    _how = "ran"
except SystemExit as e:
    _how = "refusing" if str(e).startswith("REFUSING:") else str(e)
except Exception as e:      # noqa: BLE001 — the point: no traceback-class exception escapes
    _how = f"raised {type(e).__name__}"
check("an unreadable manifest is a REFUSING line, not a traceback", _how, "refusing")
msg = refuses(lambda: rr.setup(write_manifest("evil", [{"name": "nmap", "purpose": "x"}], scope_kind="domain")))
check("a non-network scope kind refused", msg is not None and "cidr" in msg, True)
msg = refuses(lambda: rr.setup(write_manifest("Bad Name", [{"name": "nmap", "purpose": "x"}], folder="bad-name")))
check("an invalid agent name refused", msg is not None, True)
msg = refuses(lambda: rr.setup(write_manifest("enum", [{"name": "nmap", "purpose": "x"}], folder="other-agent")))
check("a manifest in another agent's folder is refused", msg is not None and "must match" in msg, True)

section("options unchecked: only a built agent, only its own programs, never a blocked one (2026-12-17)")
msg = refuses(lambda: rr.setup(write_manifest("enum", [{"name": "nmap", "purpose": "x"}], unchecked=["nmap"])))
check("a shipped agent's manifest (enum) can never switch option checks off",
      msg is not None and "always keep their option checks" in msg, True)


def write_built(name, programs, **extra):
    return write_manifest(name, programs, folder=f"../shared/agents/{name}", **extra)


rr.setup(write_built("web-unlocked", [{"name": "nmap", "purpose": "x"}, {"name": "mytool", "purpose": "y"}],
                     unchecked=["nmap", "mytool"]))
check("a built agent's unchecked programs are bound to the run, an unreviewed one included",
      (sorted(rr.UNCHECKED), "mytool" in rr.ALLOWED_BINARIES), (["mytool", "nmap"], True))
check("...and it may not run unless the engagement allows intrusive testing",
      "Intrusive testing allowed" in rr.intrusive_refusal(SimpleNamespace(enabled_capabilities=[])), True)
check("...but runs while it does", rr.intrusive_refusal(SimpleNamespace(enabled_capabilities=["exploit"])), "")
msg = refuses(lambda: rr.setup(write_built("web-shell", [{"name": "bash", "purpose": "x"}], unchecked=["bash"])))
check("a blocked program stays blocked even unchecked", msg is not None and "block list" in msg, True)
msg = refuses(lambda: rr.setup(write_built("web-odd", [{"name": "nmap", "purpose": "x"}], unchecked=["dig"])))
check("unchecked must name the agent's own programs", msg is not None and "own programs" in msg, True)
msg = refuses(lambda: rr.setup(write_built("web-stray", [{"name": "mytool", "purpose": "x"}])))
check("an unreviewed program that is not unchecked is refused, as before",
      msg is not None and "reviewed catalog" in msg, True)
rr.setup(write_built("web-locked", [{"name": "nmap", "purpose": "x"}]))
check("a built agent with every check on needs no capability", (rr.UNCHECKED, rr.intrusive_refusal(SimpleNamespace(enabled_capabilities=[]))),
      (frozenset(), ""))

print(f"\n{'=' * 52}\n  {PASS} passed, {FAIL} failed\n{'=' * 52}")
sys.exit(1 if FAIL else 0)

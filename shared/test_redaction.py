#!/usr/bin/env python3
"""test_redaction.py — the engagement's data terms, enforced (audit run 3,
F14; owner decisions 3 and 5): redaction terms replaced everywhere text is
stored or sent to the model, and retention_days shortening the working-data
sweep.

    python3 shared/test_redaction.py

No dependencies, no root, no network: temp folders only.
"""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import redaction  # noqa: E402
import retention  # noqa: E402
import engagement_context as ec  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


M = redaction.MARK
tmp = Path(tempfile.mkdtemp(prefix="agenti-redact-"))
try:
    section("matching: exact, any case, URL-encoded; nothing guessed")
    r = redaction.Redactor(["Project Bluebird", "acme-int"])
    check("as written", r("see Project Bluebird now"), f"see {M} now")
    check("any letter case", r("PROJECT BLUEBIRD and project bluebird"), f"{M} and {M}")
    check("percent-encoded space", r("/q?name=Project%20Bluebird&x=1"), f"/q?name={M}&x=1")
    check("...in lower-case hex", r("/q?name=project%20bluebird"), f"/q?name={M}")
    check("plus for space", r("q=Project+Bluebird"), f"q={M}")
    check("a term inside a host name", r("https://ACME-INT.example/"), f"https://{M}.example/")
    check("base64 is not caught (the help says so)", r("UHJvamVjdCBCbHVlYmlyZA=="),
          "UHJvamVjdCBCbHVlYmlyZA==")
    check("a term split by a line break is not caught", r("Project\nBluebird"), "Project\nBluebird")
    check("text without a term is unchanged", r("nothing here"), "nothing here")
    check("regex characters in a term are literal",
          redaction.Redactor(["a.b*c"])("a.b*c axbbc"), f"{M} axbbc")
    check("longest form wins (no half-replaced term)",
          redaction.Redactor(["abc", "abcdef"])("abcdef"), M)
    enc = redaction.Redactor(["a/b c"])
    check("encoded with '/' kept and with '/' encoded",
          (enc("a/b%20c"), enc("a%2Fb%20c"), enc("a%2fb+c")), (M, M, M))
    check("no terms: everything passes through", redaction.Redactor([])("Project Bluebird"),
          "Project Bluebird")
    check("blank terms are ignored", redaction.Redactor(["", "  "]).terms, [])

    section("JSON-like values: every string, dict keys too")
    got = r.obj({"Project Bluebird": ["x acme-int y", 3, None, ("PROJECT BLUEBIRD",)],
                 "n": 1.5, "ok": True})
    check("nested values and keys", got, {M: [f"x {M} y", 3, None, (M,)], "n": 1.5, "ok": True})

    section("the process-wide list")
    redaction.configure(["secret-client"])
    check("redact() uses the active list", redaction.redact("for Secret-Client"), f"for {M}")
    check("redact_obj() too", redaction.redact_obj({"a": "secret-client"}), {"a": M})
    redaction.configure([])
    check("cleared again", redaction.redact("secret-client"), "secret-client")

    section("terms come from the record AND a change waiting for approval")
    org = tmp / "org"; org.mkdir()
    check("no record: no terms", redaction.terms_from_org(org), [])
    (org / "engagement.json").write_text(json.dumps({"redact": ["alpha-co", "beta"]}))
    (org / "engagement-pending.json").write_text(json.dumps({"record": {"redact": ["beta", "gamma-x"]}}))
    check("both versions' terms, once each", redaction.terms_from_org(org), ["alpha-co", "beta", "gamma-x"])
    redaction.load_for_run(org)
    check("load_for_run makes them active", redaction.redact("GAMMA-X alpha-co"), f"{M} {M}")
    redaction.configure([])
    (org / "engagement.json").write_text("{not json")
    try:
        redaction.terms_from_org(org); check("an unreadable record raises", "no error", "RedactionError")
    except redaction.RedactionError as e:
        check("an unreadable record raises (never read as 'no terms')", "cannot be read" in str(e), True)
    (org / "engagement.json").write_text(json.dumps({"redact": "beta"}))
    try:
        redaction.terms_from_org(org); check("a list that is not a list raises", "no error", "RedactionError")
    except redaction.RedactionError:
        check("a list that is not a list raises", True, True)
    if os.geteuid() != 0:
        (org / "engagement.json").write_text("{}")
        (org / "engagement.json").chmod(0)
        try:
            redaction.terms_from_org(org); check("an unreadable file raises", "no error", "RedactionError")
        except redaction.RedactionError:
            check("an unreadable file raises", True, True)
        (org / "engagement.json").chmod(0o600)

    section("the choke points")
    redaction.configure(["Project Bluebird"])
    import agent_tools

    @agent_tools.tool("t", "d", {})
    async def handler(args):
        return {"content": [{"type": "text", "text": "found Project%20Bluebird on the host"}]}
    out = asyncio.run(handler.handler({}))
    check("a tool answer is redacted before any engine sees it",
          out["content"][0]["text"], f"found {M} on the host")
    import agent_runtime
    rep = tmp / "report.md"
    agent_runtime.write_report_text(rep, "# Report for project bluebird\n")
    check("a report is redacted on write", rep.read_text(), f"# Report for {M}\n")
    check("operator messages shown to the model are redacted",
          M in (agent_runtime.format_messages([{"kind": "message", "author": "op", "body": "Project Bluebird"}]) or ""),
          True)
    import logging
    log = tmp / "audit.log"
    lg = logging.getLogger("test-redaction")
    h = logging.FileHandler(log); h.setFormatter(agent_runtime._OneLineFormatter("%(message)s"))
    lg.addHandler(h); lg.setLevel(logging.INFO)
    lg.info("scanning project bluebird")
    h.close()
    check("the audit log is redacted", log.read_text().strip(), f"scanning {M}")
    h = logging.FileHandler(log, mode="w"); h.setFormatter(agent_runtime._OneLineFormatter("%(asctime)s %(message)s"))
    lg.addHandler(h)
    redaction.configure(["Project Bluebird", "202"])
    try:
        raise RuntimeError("HTTP 400: x\n2026-01-01 EXECUTING | nmap project bluebird")
    except RuntimeError:
        lg.exception("run failed")
    h.close()
    text = log.read_text()
    check("a traceback stays on its record's one line, redacted, the time stamp whole (audit run 4)",
          (text.count("\n"), "bluebird" in text, text[:3]), (1, False, "202"))

    section("a run's instructions (audit run 4)")
    redaction.configure(["Acme", "Project Bluebird"], ["acme.example (web shop)", "10.0.0.0/24 (office)"])
    check("every term is out of them but in the scope's own entries",
          redaction.redact_prompt("Client: Acme, Project Bluebird. Scope: ACME.example, 10.0.0.0/24"),
          f"Client: {M}, {M}. Scope: ACME.example, 10.0.0.0/24")
    import model_session
    import types as _types
    sent = []
    real, model_session.model_registry = sys.modules.get("engine_openai"), None
    sys.modules["engine_openai"] = _types.SimpleNamespace(open_session=lambda spec, provider: sent.append(spec.system_prompt))
    model_session.open_session(model_session.SessionSpec(
        model="openai:gpt-5.1", system_prompt="For Acme.", contract=None, pre_tool_hook=None, post_tool_hook=None,
        max_turns=1, max_budget_usd=1.0, state_dir=tmp))
    sys.modules.pop("engine_openai") if real is None else sys.modules.__setitem__("engine_openai", real)
    check("...for every engine and every subagent: where a session is opened", sent, [f"For {M}."])
    redaction.configure([])

    section("files a program wrote straight to disk (redact_file)")
    redaction.configure(["Project Bluebird", "bluebird-plans"])
    pipe = tmp / "pipe.txt"
    os.mkfifo(pipe)
    try:
        redaction.redact_file(pipe); got = "accepted"
    except OSError:
        got = "refused"
    check("a pipe left in its place is refused at once and removed (audit run 4)", (got, pipe.exists()), ("refused", False))
    f = tmp / "out.txt"
    f.write_bytes(b"host bluebird-plans.example\nGET /Project%20Bluebird/x\nraw \xff\xfe bytes\n")
    f.chmod(0o640)
    redaction.redact_file(f)
    check("every line redacted, other bytes kept as they were", f.read_bytes(),
          f"host {M}.example\nGET /{M}/x\nraw ".encode() + b"\xff\xfe bytes\n")
    check("the mode is kept", f.stat().st_mode & 0o777, 0o640)
    check("no temp file left behind", sorted(x.name for x in tmp.iterdir() if x.name.startswith("out.")), ["out.txt"])
    j = tmp / "eve.json"
    j.write_text('{"http":{"hostname":"\\u0062luebird-plans.example","n":1}}\nnot json Project Bluebird\n')
    redaction.redact_file(j, json_lines=True)
    lines = j.read_text().splitlines()
    check("a JSON line is parsed: an escaped term is caught", json.loads(lines[0]),
          {"http": {"hostname": f"{M}.example", "n": 1}})
    check("a line that is not JSON is redacted as text", lines[1], f"not json {M}")
    link = tmp / "link.txt"
    link.symlink_to(f)
    try:
        redaction.redact_file(link); check("a link is refused", "followed", "refused")
    except OSError:
        check("a link is refused, and the link removed (never kept unredacted)",
              (link.is_symlink(), f.exists()), (False, True))
    redaction.configure([])
    g = tmp / "plain.txt"
    g.write_text("Project Bluebird")
    before = g.stat().st_mtime_ns
    redaction.redact_file(g)
    check("no terms: the file is not touched", (g.read_text(), g.stat().st_mtime_ns), ("Project Bluebird", before))

    section("trafficmon's evidence and Suricata's harvested logs")
    import importlib.util
    os.environ.setdefault("AGENTI_INSTANCE", str(tmp / "slot"))
    spec = importlib.util.spec_from_file_location("trafficmon_agent", HERE.parent / "trafficmon-agent" / "trafficmon-agent.py")
    tm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tm)
    redaction.configure(["bluebird-plans", "Project Bluebird"])
    raw = tmp / "eve-raw.json"
    raw.write_text(json.dumps({"event_type": "http", "http": {"hostname": "bluebird-plans.example",
                                                              "url": "/a", "http_user_agent": "Project Bluebird/1"}}) + "\n")
    ev = json.loads(tm._filter_eve(raw, tmp / "eve-kept.json").read_text())
    check("eve.json: hostname and user agent redacted",
          (ev["http"]["hostname"], ev["http"]["http_user_agent"]), (f"{M}.example", f"{M}/1"))
    zraw = tmp / "http.log"
    zraw.write_text("#fields\tts\thost\turi\tuser_agent\n1.0\tbluebird-plans.example\t/x\tProject Bluebird\n")
    z = tm._scrub_zeek_log(zraw, tmp / "zeek-http.log").read_text()
    check("Zeek http.log: host and user agent redacted", z.splitlines()[1], f"1.0\t{M}.example\t/x\t{M}")
    import suricata_offline
    logdir = tmp / "suri-log"; logdir.mkdir()
    (logdir / "eve.json").write_text(json.dumps({"dns": {"rrname": "bluebird-plans.example"}}) + "\n")
    (logdir / "fast.log").write_text("alert for PROJECT BLUEBIRD\n")
    dest = tmp / "suri-out"; dest.mkdir()
    got = suricata_offline.harvest(logdir, dest, "cap")
    check("harvest: eve.json redacted", json.loads(got["eve.json"].read_text()), {"dns": {"rrname": f"{M}.example"}})
    check("harvest: fast.log redacted", got["fast.log"].read_text(), f"alert for {M}\n")
    redaction.configure([])

    section("the briefing never lists the terms")
    eng = ec.Engagement("E-1", "Client", "A. Person", "CISO", "2026-01-01", "2099-01-01",
                        ["10.0.0.0/24"], redact=["Project Bluebird"])
    text = ec.build_system_prompt(eng)
    check("the briefing counts the terms but never prints them",
          ("Project Bluebird" in text, "1 term(s)" in text), (False, True))

    section("saving a term under 3 characters is refused; an old record still reads")
    try:
        ec.check_redaction_terms({"redact": ["ok-term", "ab"]})
        check("a 2-character term is refused on save", "saved", "refused")
    except ec.EngagementError as e:
        check("a 2-character term is refused on save, naming it", "'ab'" in str(e), True)
    ec.check_redaction_terms({"redact": ["abc"]})
    check("3 characters is enough", True, True)
    sample = {"engagement_id": "E-1", "client": "C", "authorizing_party": "A", "authorizing_title": "T",
              "valid_from": "2026-01-01", "valid_until": "2099-01-01", "redact": ["ab"],
              "scope": {"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []}}}
    try:
        check("normalize_record (every read) still accepts an old short term",
              ec.normalize_record(sample)["redact"], ["ab"])
    except ec.EngagementError as e:
        check("normalize_record (every read) still accepts an old short term", str(e), ["ab"])

    section("retention_days shortens the working-data sweep")
    def org_with(records):
        d = Path(tempfile.mkdtemp(dir=tmp))
        live, pending = records
        (d / "engagement.json").write_text(json.dumps(live))
        if pending:
            (d / "engagement-pending.json").write_text(json.dumps({"record": pending}))
        return d

    real = ec._records_in_play
    def fake(records):
        ec._records_in_play = lambda _org: list(records)
    try:
        fake([{"retention_days": 7, "valid_until": "2099-01-01"}])
        check("N days, shorter than the platform's: N",
              retention.engagement_working_days(tmp, 30, today="2026-11-22")[0], 7)
        fake([{"retention_days": 90, "valid_until": "2099-01-01"}])
        check("N longer than the platform's 30: still 30",
              retention.engagement_working_days(tmp, 30, today="2026-11-22")[0], 30)
        fake([{"retention_days": 0, "valid_until": "2099-01-01"}])
        check("0 while the engagement runs: the usual period",
              retention.engagement_working_days(tmp, 30, today="2026-11-22")[0], 30)
        fake([{"retention_days": 0, "valid_until": "2026-11-21"}])
        days, why = retention.engagement_working_days(tmp, 30, today="2026-11-22")
        check("0 once the end date has passed: nothing kept, and it says why",
              (days, "closed on 2026-11-21" in why), (0, True))
        fake([{"retention_days": 20, "valid_until": "2099-01-01"},
              {"retention_days": 5, "valid_until": "2099-01-01"}])
        check("a change waiting for approval: the stricter wins",
              retention.engagement_working_days(tmp, 30, today="2026-11-22")[0], 5)
        def broken(_org):
            raise ec.EngagementError("no engagement record")
        ec._records_in_play = broken
        days, why = retention.engagement_working_days(tmp, 30, today="2026-11-22")
        check("no readable engagement: the platform's period", (days, "no readable" in why), (30, True))
    finally:
        ec._records_in_play = real

    now = time.time()
    agent = tmp / "slot"
    for sub in ("scans", "reports"):
        (agent / sub).mkdir(parents=True)
    (agent / "scans" / "old.xml").write_text("x")
    (agent / "scans" / "new.xml").write_text("x")
    (agent / "reports" / "report.md").write_text("r")
    t = now - 10 * 86400
    os.utime(agent / "scans" / "old.xml", (t, t))
    os.utime(agent / "reports" / "report.md", (t, t))
    retention.sweep_agent(agent, now=now, retention_days=30, working_days=7)
    check("working_days=7 removes a 10-day-old scan, keeps a new one and the report",
          (agent.joinpath("scans/old.xml").exists(), agent.joinpath("scans/new.xml").exists(),
           agent.joinpath("reports/report.md").exists()), (False, True, True))
    (agent / "scans" / "old.xml").write_text("x"); os.utime(agent / "scans" / "old.xml", (t, t))
    retention.sweep_agent(agent, now=now, retention_days=30, working_days=None)
    check("no engagement limit: the platform's 30 days keep it", agent.joinpath("scans/old.xml").exists(), True)
    retention.sweep_agent(agent, now=time.time() + 1, retention_days=30, working_days=0)
    check("working_days=0 (closed, destroy on close): every scan goes, the report stays",
          (sorted(p.name for p in (agent / "scans").iterdir()), agent.joinpath("reports/report.md").exists()),
          ([], True))

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)
finally:
    redaction.configure([])
    shutil.rmtree(tmp, ignore_errors=True)

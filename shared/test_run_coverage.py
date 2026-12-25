#!/usr/bin/env python3
"""test_run_coverage.py — which live runs an engagement change takes cover
from (shared/run_coverage.py, audit run 1 F04: stop only what lost cover).

    python3 shared/test_run_coverage.py

No root, no systemd: builds a real org folder with an engagement record and
asks the same function the CLI asks after every engagement change."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The key store reads $AGENTI_STATE/keys and $AGENTI_KEYS_RUN (default
# /var/lib/agenti, /run/agenti-keys): empty folders here (the CLI calls inherit them), so a
# machine with Agenti installed cannot change the answer.
os.environ["AGENTI_STATE"] = tempfile.mkdtemp(prefix="agenti-coverage-state-")
os.environ["AGENTI_KEYS_RUN"] = tempfile.mkdtemp(prefix="agenti-coverage-keys-run-")
sys.path.insert(0, str(HERE))
import engagement_context as ec  # noqa: E402
import run_coverage  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


def record(**over):
    d = {"engagement_id": "COV-1", "client": "Acme", "authorizing_party": "Jane",
         "authorizing_title": "CISO", "authorization_ref": "SOW-1",
         "valid_from": "2020-01-01", "valid_until": "2099-12-31",
         "emergency_contact": "soc@acme.example", "notes": "",
         "scope": {"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []},
                   "domain": {"in_scope": ["acme.example"], "out_of_scope": []}}}
    d.update(over)
    return d


org = Path(tempfile.mkdtemp(prefix="agenti-test-coverage-")) / "org"   # its parent is the data root
org.mkdir()


def save(rec):
    (org / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps(rec))


def save_approved(rec):
    """A record and its approval (what every save writes now, policy off)."""
    save(rec)
    (org / ec.APPROVAL_FILENAME).write_text(json.dumps(
        {"engagement_id": rec["engagement_id"], "digest": ec.record_digest(ec.normalize_record(rec)),
         "approved_by": "alice", "approved_at": 1700000000}))


def unapprove():
    (org / ec.APPROVAL_FILENAME).unlink(missing_ok=True)


def pending(rec, author="carol"):
    """A change waiting for a second admin (engagement_store.py's file)."""
    norm = ec.normalize_record(rec)
    (org / ec.PENDING_FILENAME).write_text(json.dumps(
        {"format": 1, "record": norm, "digest": ec.record_digest(norm), "base_digest": None,
         "author": author, "authors": [author], "authored_at": 1.0, "opened_at": 1.0, "via": "api"}))


def no_pending():
    (org / ec.PENDING_FILENAME).unlink(missing_ok=True)


def why(agent, kind, target):
    return run_coverage.why_uncovered(org, agent, kind, target)


section("a run the record still covers keeps going")
save(record())
check("enum on 10.0.0.5 is covered", why("enum", "cidr", "10.0.0.5"), "")
save(record(notes="a typo fixed after approval"))
check("an edit that still covers it (notes) does not stop it", why("enum", "cidr", "10.0.0.5"), "")
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/16"]}, "domain": {"in_scope": ["acme.example"]}}))
check("a wider scope (awaiting approval) does not stop it", why("enum", "cidr", "10.0.0.5"), "")
check("trafficmon with no target is covered by the whole ceiling", why("trafficmon", "cidr", ""), "")

section("a run that lost cover is named, with the reason")
save(record(scope={"cidr": {"in_scope": ["10.0.1.0/24"]}, "domain": {"in_scope": ["acme.example"]}}))
check("scope cut: the target is out", why("enum", "cidr", "10.0.0.5").startswith("its target is no longer in scope"), True)
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.5"]},
                   "domain": {"in_scope": ["acme.example"]}}))
check("the target is now excluded", "no longer in scope" in why("enum", "cidr", "10.0.0.5"), True)
check("...a neighbor that is not excluded is still covered", why("enum", "cidr", "10.0.0.6"), "")
save(record(valid_until="2021-01-01"))
check("the window ended", "authorized window" in why("enum", "cidr", "10.0.0.5"), True)
save(record())
check("exploit with the capability off is stopped", why("exploit", "cidr", "10.0.0.5"),
      "the engagement no longer enables 'exploit'")
save(record(enabled_capabilities=["exploit"]))
check("...and covered while it is on", why("exploit", "cidr", "10.0.0.5"), "")
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"]}, "domain": {"in_scope": ["other.example"]}}))
check("domain: research on acme.example after the domain was dropped",
      "no longer in scope" in why("research", "domain", "acme.example"), True)
check("a file-analysis kind is never stopped", why("cracker", "files", ""), "")

section("the command line the CLI runs")
tf = org / "run-target"; tf.write_text("10.0.0.5\n")
save(record(scope={"cidr": {"in_scope": ["10.0.1.0/24"]}, "domain": {"in_scope": ["acme.example"]}}))
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "check", "--org-dir", str(org),
                    "--agent", "enum", "--kind", "cidr", "--target-file", str(tf)], capture_output=True, text=True)
check("exit 3 and one line of reason when uncovered",
      (r.returncode, len(r.stdout.strip().splitlines())), (3, 1))
save(record())
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "check", "--org-dir", str(org),
                    "--agent", "enum", "--kind", "cidr", "--target-file", str(tf)], capture_output=True, text=True)
check("exit 0 and 'covered' when covered", (r.returncode, r.stdout.strip()), (0, "covered"))

section("audit run 2: a domain exclusion added UNDER a live run's target stops it")
dom = lambda out: record(scope={"cidr": {"in_scope": ["10.0.0.0/24"]},
                                "domain": {"in_scope": ["acme.example"], "out_of_scope": out}})
save(dom(["payroll.acme.example"]))
check("a new exclusion under the target: stopped",
      "payroll.acme.example is now excluded" in why("research", "domain", "acme.example"), True)
check("...the same exclusion in force at start: covered",
      run_coverage.why_uncovered(org, "research", "domain", "acme.example",
                                 frozenset({"payroll.acme.example"})), "")
check("...a run on a sibling the exclusion does not touch: covered",
      why("research", "domain", "www.acme.example"), "")
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "exclusions", "--org-dir", str(org),
                    "--agent", "research"], capture_output=True, text=True)
check("'exclusions' prints the effective list for the run-excluded marker",
      (r.returncode, r.stdout.split()), (0, ["payroll.acme.example"]))
dtf = org / "d-run-target"; dtf.write_text("acme.example\n")
mark = org / "run-excluded"; mark.write_text(r.stdout)
cli = [sys.executable, str(HERE / "run_coverage.py"), "check", "--org-dir", str(org), "--agent", "research",
       "--kind", "domain", "--target-file", str(dtf)]
check("the CLI: covered with the start-time marker",
      subprocess.run(cli + ["--excluded-file", str(mark)], capture_output=True).returncode, 0)
check("...and stopped with no marker (fails closed)",
      subprocess.run(cli + ["--excluded-file", str(org / "missing")], capture_output=True).returncode, 3)

section("audit run 3, F48/F51: a new exclusion the live run would still read stops it")
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []},
                   "domain": {"in_scope": ["acme.example", "partner.example"], "out_of_scope": []}}))
started = run_coverage.engagement_marker(org)
check("the start-time marker lists every client host", started.split(), ["host", "acme.example", "host",
                                                                         "partner.example"])
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []},
                   "domain": {"in_scope": ["acme.example"], "out_of_scope": ["vendor.example"]}}))
check("a new exclusion outside every host it loaded: stopped",
      "vendor.example is now excluded" in run_coverage.why_uncovered(
          org, "research", "domain", "www.acme.example", started_engagement=started), True)
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []},
                   "domain": {"in_scope": ["acme.example"], "out_of_scope": ["partner.example"]}}))
check("an exclusion of a host it loaded (fetch_external already refuses it): covered",
      run_coverage.why_uncovered(org, "research", "domain", "www.acme.example", started_engagement=started), "")
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []},
                   "domain": {"in_scope": ["acme.example"], "out_of_scope": ["payroll.acme.example"]}}))
check("a sibling inside a loaded host, not under the target: covered",
      run_coverage.why_uncovered(org, "research", "domain", "www.acme.example", started_engagement=started), "")
check("...the same exclusion with no marker at all (fails closed): stopped",
      bool(run_coverage.why_uncovered(org, "research", "domain", "www.acme.example", started_engagement="")), True)
save(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["93.184.216.9"]},
                   "domain": {"in_scope": ["acme.example"], "out_of_scope": []}}))
check("a newly excluded network stops a domain run",
      "93.184.216.9/32 is now excluded" in run_coverage.why_uncovered(
          org, "research", "domain", "www.acme.example", started_engagement=started), True)
check("...and one in force at start does not",
      run_coverage.why_uncovered(org, "research", "domain", "www.acme.example",
                                 started_engagement=run_coverage.engagement_marker(org)), "")
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "engagement", "--org-dir", str(org),
                    "--agent", "research"], capture_output=True, text=True)
check("'engagement' prints the marker the CLI writes", (r.returncode, r.stdout), (0, run_coverage.engagement_marker(org)))
ef = org / "run-engagement"; ef.write_text(started)
dtf.write_text("www.acme.example\n")
check("the CLI passes the marker: a new excluded network stops the run",
      subprocess.run(cli + ["--engagement-file", str(ef)], capture_output=True).returncode, 3)
check("...and a missing marker file stops it too",
      subprocess.run(cli + ["--engagement-file", str(org / "missing")], capture_output=True).returncode, 3)
pend_rec = record(scope={"cidr": {"in_scope": ["10.0.0.0/24"]},
                         "domain": {"in_scope": ["acme.example"], "out_of_scope": ["secret.example"]}})
save(record())
pending(pend_rec, author="bob")
try:
    check("F47: the whole engagement includes a pending change's hosts",
          "secret.example" in ec.engagement_entries("domain", org_dir=org), True)
finally:
    (org / ec.PENDING_FILENAME).unlink()


section("precheck: a start that would be refused is refused before a run slot exists")
pre = lambda kind, target, model: run_coverage.why_refused(org, "enum" if kind == "cidr" else "research",
                                                           kind, target, model)
save_approved(record())
check("in scope, an allowed model: nothing to say", pre("cidr", "10.0.0.5", "sonnet"), [])
check("a domain run in scope: nothing to say", pre("domain", "www.acme.example", "sonnet"), [])
check("out of scope: one reason, phrased for a start",
      [r.split(":")[0] for r in pre("cidr", "192.0.2.1", "sonnet")], ["the target is not in scope"])
check("a wider range than the engagement: refused",
      len(pre("cidr", "10.0.0.0/16", "sonnet")), 1)
check("a model off the list: refused, naming the allowed ones",
      "Allowed:" in " ".join(pre("cidr", "10.0.0.5", "gpt-4")), True)
check("both wrong: both reasons", len(pre("cidr", "192.0.2.1", "gpt-4")), 2)
check("a file-analysis agent: only the model is checked", run_coverage.why_refused(org, "cracker", "files", "", "sonnet"), [])
save_approved(record(valid_until="2021-01-01"))
check("outside the engagement's dates: refused", len(pre("cidr", "10.0.0.5", "sonnet")), 1)
save(record()); unapprove()
check("approval required and missing: refused, naming the command",
      "sudo agenti engagement approve" in " ".join(pre("cidr", "10.0.0.5", "sonnet")), True)
save_approved(record())
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "precheck", "--org-dir", str(org),
                    "--owner", "tester", "--agent", "enum", "--kind", "cidr", "--target", "192.0.2.1", "--model", "gpt-4"],
                   capture_output=True, text=True)
check("the CLI: exit 3 and one reason per line", (r.returncode, len(r.stdout.strip().splitlines())), (3, 2))
keyfile = org / "secrets.env"
keyfile.write_text("ANTHROPIC_API_KEY=test-fixture\n")
keyfile.chmod(0o600)
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "precheck", "--org-dir", str(org),
                    "--owner", "tester", "--agent", "enum", "--kind", "cidr", "--target", "10.0.0.5", "--model", "sonnet"],
                   capture_output=True, text=True)
check("...exit 0 and 'ok'", (r.returncode, r.stdout.strip()), (0, "ok"))

section("a change waiting for a second admin: what it takes away applies at once")
save_approved(record(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": []},
                            "domain": {"in_scope": ["acme.example"], "out_of_scope": []}},
                     enabled_capabilities=["exploit"], capture_payloads=True))
pending(record(scope={"cidr": {"in_scope": ["10.0.0.0/25"], "out_of_scope": []},
                      "domain": {"in_scope": ["acme.example"], "out_of_scope": []}},
               enabled_capabilities=["exploit"], capture_payloads=True))
w = why("enum", "cidr", "10.0.0.200")
check("a target the change cuts out: stopped, the reason names the change and its author",
      ("carol" in w and "waiting for another admin" in w and "both versions" in w), True)
check("a target both versions cover: still covered", why("enum", "cidr", "10.0.0.5"), "")
pending(record(scope={"cidr": {"in_scope": ["10.0.0.0/16"], "out_of_scope": ["10.0.0.7/32"]},
                      "domain": {"in_scope": ["acme.example"], "out_of_scope": []}},
               enabled_capabilities=["exploit"], capture_payloads=True))
check("a change that only widens does not stop anything", why("enum", "cidr", "10.0.0.5"), "")
check("...but an exclusion it adds applies at once", why("enum", "cidr", "10.0.0.7") != "", True)
check("...and a start in the widened part waits for approval",
      "the target is not in scope" in " ".join(run_coverage.why_refused(org, "enum", "cidr", "10.0.200.1", "sonnet")), True)
pending(record(enabled_capabilities=[], capture_payloads=True))
check("exploit switched off by the change: an exploit run stops",
      "no longer enables 'exploit'" in run_coverage.why_uncovered(org, "exploit", "cidr", "10.0.0.5"), True)
pending(record(enabled_capabilities=["exploit"], capture_payloads=False))
check("payload capture switched off by the change: a capture that started with payloads stops",
      "payload contents" in run_coverage.why_uncovered(org, "trafficmon", "cidr", "10.0.0.5", started_payloads="on"), True)
check("...one that started without payloads keeps going",
      run_coverage.why_uncovered(org, "trafficmon", "cidr", "10.0.0.5", started_payloads="off"), "")
pl = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "payloads", "--org-dir", str(org),
                     "--agent", "trafficmon", "--kind", "cidr"], capture_output=True, text=True)
check("'payloads' says what a run starting now may do (off: the change says no)", pl.stdout.strip(), "off")
no_pending()
pl = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "payloads", "--org-dir", str(org),
                     "--agent", "trafficmon", "--kind", "cidr"], capture_output=True, text=True)
check("...and on once nothing is waiting", pl.stdout.strip(), "on")
save_approved(record(capture_payloads=False))
check("a direct save switching payloads off stops such a run too",
      "payload contents" in run_coverage.why_uncovered(org, "trafficmon", "cidr", "10.0.0.5", started_payloads="on"), True)
ptf = org / "run-payloads"; ptf.write_text("on\n")
tf = org / "c-run-target"; tf.write_text("10.0.0.5\n")
r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), "check", "--org-dir", str(org), "--agent", "trafficmon",
                    "--kind", "cidr", "--target-file", str(tf), "--payloads-file", str(ptf)], capture_output=True, text=True)
check("the CLI's check reads the run-payloads marker", (r.returncode, "payload" in r.stdout), (3, True))
(org / ec.PENDING_FILENAME).write_text("{broken")
check("an unreadable pending change stops runs (fail closed)", why("enum", "cidr", "10.0.0.5") != "", True)
no_pending()

section("a built agent with programs unchecked needs 'Intrusive testing allowed' (2026-12-17)")
_built = org.parent / "shared" / "agents"
for _n, _extra in (("web-unlocked", {"unchecked": ["nmap"]}), ("web-locked", {})):
    (_built / _n).mkdir(parents=True, exist_ok=True)
    (_built / _n / "manifest.json").write_text(json.dumps({"name": _n, "programs": [{"name": "nmap"}], **_extra}))
save(record())
check("off: an unlocked built agent is refused before it starts, in words",
      run_coverage.why_uncovered(org, "web-unlocked", "cidr", "10.0.0.5", starting=True),
      "it runs programs without option checks, and the engagement does not allow intrusive testing "
      "(Settings → Engagement → Intrusive testing allowed)")
check("...and a running one stops when it is switched off",
      "no longer allows intrusive testing" in why("web-unlocked", "cidr", "10.0.0.5"), True)
check("...a built agent with every check on is not affected", why("web-locked", "cidr", "10.0.0.5"), "")
save(record(enabled_capabilities=["exploit"]))
check("on: the unlocked agent is covered", why("web-unlocked", "cidr", "10.0.0.5"), "")
save(record())

section("audit run 4: what a live run started with counts, not what the agent's page says now")
def _cli(*a):
    r = subprocess.run([sys.executable, str(HERE / "run_coverage.py"), *a], capture_output=True, text=True)
    return r.returncode, r.stdout.strip()


_check = ("check", "--org-dir", str(org), "--agent", "web-locked", "--kind", "cidr", "--target-file", str(tf))
check("checks turned back on, then intrusive testing off: a run that started unlocked stops",
      (_cli(*_check)[0], _cli(*_check, "--started-unchecked")[0]), (0, 3))
save(record(redact=["Bluebird"]))
_tf = org / "run-terms"
_tf.write_text(_cli("terms", "--org-dir", str(org), "--agent", "enum")[1])
check("the marker holds digests, never the words", ("bluebird" in _tf.read_text().lower(), len(_tf.read_text().split())), (False, 1))
_files = ("check", "--org-dir", str(org), "--agent", "pcap-analyser", "--kind", "files", "--terms-file", str(_tf))
check("the same terms, in another case: covered", (save(record(redact=["bluebird"])), _cli(*_files)[0])[1], 0)
save(record(redact=["Bluebird", "Nightjar"]))
check("a term added stops a live run, a file analysis too, without printing the word",
      (_cli(*_files)[0], "1 redaction term was added" in _cli(*_files)[1], "Nightjar" in _cli(*_files)[1]), (3, True, False))
save(record())
check("a term taken away does not", _cli(*_files)[0], 0)
(org / ec.PENDING_FILENAME).write_text(json.dumps({"record": {"redact": ["Nightjar"]}}))
check("one in a change waiting for approval counts at once", _cli(*_files)[0], 3)
no_pending()

section("a model the key does not offer is refused before start, with the nearest name (2026-12-17)")
_live = run_coverage.key_models
_asked = []
run_coverage.key_models = lambda p, v: _asked.append(p.name) or ["openai:gpt-6.2-sol", "openai:gpt-5.4-mini"]
try:
    check("a misspelt model is refused, naming the one it was probably meant to be",
          run_coverage.unknown_model("openai:gpt-6.2-sool", {}, None),
          ["model 'openai:gpt-6.2-sool' is not one this ChatGPT (OpenAI) key can use (did you mean openai:gpt-6.2-sol?). "
           "See the models it can use: sudo agenti models --provider openai"])
    _asked.clear()
    check("a priced (known) model is not looked up at all: a start stays quick",
          (run_coverage.unknown_model("openai:gpt-6.2-sol", {}, None), _asked), ([], []))
    check("a model the key lists runs, priced or not", run_coverage.unknown_model("openai:gpt-5.4-mini", {}, {}), [])
    check("a self-hosted model is never looked up (its server names its own)",
          run_coverage.unknown_model("local:qwen3:32b", {}, None), [])

    def _down(p, v):
        raise RuntimeError("could not reach OpenAI")
    run_coverage.key_models = _down
    check("when the list cannot be had, nothing is refused here", run_coverage.unknown_model("openai:gpt-6.2-sool", {}, None), [])
finally:
    run_coverage.key_models = _live

print(f"\n{'=' * 52}\n  {PASS} passed, {FAIL} failed\n{'=' * 52}")
sys.exit(1 if FAIL else 0)

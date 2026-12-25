#!/usr/bin/env python3
"""test_engagement.py — the TENANT engagement record (CLAUDE.md "Current
plan", phase 1 of the cybersecurity refocus): shared/engagement_context.py's
schema, validators, per-kind view, content digest and loaders, and
shared/engagement_store.py's set/approve/show/history CLI.

    python3 shared/test_engagement.py

No dependencies, no root, no vault. Two properties matter most and are
pinned here because a regression in either would be SILENT: (1) an agent
gets only ITS kind's scope entries from the shared record (a CIDR agent
must never inherit a domain, nor vice versa), and (2) an approval is bound
to the record's CONTENT — editing a single scope entry, date or note after
approval must make approval_status().current false, or the approval gate
would be theater. The store CLI is exercised as a real subprocess, exactly
as shared/agenti calls it.
"""
import json
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import engagement_context as ec  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print(f"  [ OK ] {label}")
    else:
        FAIL += 1; print(f"  [FAIL] {label}\n         got  {got!r}\n         want {want!r}")


def section(t): print(f"\n=== {t} ===")


def refuses(label, fn, *needle):
    try:
        fn()
    except ec.EngagementError as e:
        ok = all(n in str(e) for n in needle)
        check(f"{label} (refused: {str(e)[:70]}…)" if ok else f"{label} — refused, but message lacks {needle}: {e}", ok, True)
    except Exception as e:  # noqa: BLE001
        check(f"{label} — wrong exception type {type(e).__name__}: {e}", False, True)
    else:
        check(f"{label} — was NOT refused", False, True)


def base(**over) -> dict:
    d = {
        "engagement_id": "ACME-01", "client": "Acme", "authorizing_party": "Jane Doe",
        "authorizing_title": "CISO",
        "valid_from": "2026-01-01", "valid_until": "2026-12-31",
        "emergency_contact": "soc@acme.example", "notes": "",
        "scope": {"cidr": {"in_scope": ["10.0.0.0/24 (lab)"], "out_of_scope": ["10.0.5.0/24 (payroll)"]},
                  "domain": {"in_scope": ["acme.example (web)"], "out_of_scope": []}},
    }
    d.update(over)
    return d


tmp = Path(tempfile.mkdtemp(prefix="agenti-test-engagement-"))
try:
    section("validators")
    check("valid_iso_date accepts a real date", ec.valid_iso_date("2026-02-28", "x"), "2026-02-28")
    refuses("valid_iso_date refuses a non-date", lambda: ec.valid_iso_date("soon", "valid_from"), "valid_from", "YYYY-MM-DD")
    refuses("valid_iso_date refuses a non-string", lambda: ec.valid_iso_date(20260101, "valid_from"), "valid_from")
    refuses("valid_iso_date refuses Feb 30", lambda: ec.valid_iso_date("2026-02-30", "valid_until"), "valid_until")
    for _v in ("2026-W01-1", "2026-W53", "2026-1-5", "\uff12\uff10\uff12\uff16-06-15", "20260615", "2026-06-15T00:00"):
        refuses(f"valid_iso_date refuses {_v!r} (only canonical YYYY-MM-DD: run 3, F29)",
                lambda _v=_v: ec.valid_iso_date(_v, "valid_until"), "valid_until")
    check("valid_scope_entry cidr: CIDR + label ok", ec.valid_scope_entry(" 10.0.0.0/24 (lab) ", "cidr"), "10.0.0.0/24 (lab)")
    check("valid_scope_entry cidr: bare host ok", ec.valid_scope_entry("192.0.2.199", "cidr"), "192.0.2.199")
    refuses("valid_scope_entry cidr refuses a domain", lambda: ec.valid_scope_entry("acme.example", "cidr"), "IP/CIDR")
    check("valid_scope_entry domain ok", ec.valid_scope_entry("mail.acme.example (mx)", "domain"), "mail.acme.example (mx)")
    refuses("valid_scope_entry domain refuses a CIDR", lambda: ec.valid_scope_entry("10.0.0.0/24", "domain"), "domain")
    refuses("valid_scope_entry domain refuses a bad label", lambda: ec.valid_scope_entry("-bad.example", "domain"), "domain")
    refuses("valid_scope_entry refuses blank", lambda: ec.valid_scope_entry("   ", "cidr"), "blank")
    refuses("valid_scope_entry refuses an unknown kind", lambda: ec.valid_scope_entry("x", "ports"), "unknown scope kind")

    section("one address, network or domain per scope entry (audit run 4, F04)")
    _MORE = ("10.0.0.5 - 10.0.0.9 (fragile)", "10.0.0.5 -9", "10.0.0.5, 10.0.0.6", "10.0.0.5 10.0.0.6", "10.0.0.0 255.255.255.0", "10.0.0.0 /24",
             "10.0.0.5 and 10.0.0.7-10.0.0.9", "10.0.0.5 (also 10.0.0.6)", "2001:db8::1 - 2001:db8::9")
    _ONE = ("10.0.0.5", "10.0.0.0/24 (lab 2.0, floor 3)", "10.0.0.5 - payroll server", "10.0.0.5 - 2nd floor", "2001:db8::1 (printer: old)")
    for _e in _MORE:
        for _list in ("in_scope", "out_of_scope"):
            _rec = base(); _rec["scope"]["cidr"][_list] = [_e]
            refuses(f"saving {_e!r} in {_list} is refused", lambda _rec=_rec: ec.check_exclusions(_rec), "more than one address", "per line")
        try:
            __import__('scope_cidr').CIDRScope('a').ceiling_from_engagement(__import__('types').SimpleNamespace(in_scope=["10.0.0.0/8", "2001:db8::/32"], out_of_scope=[_e]))
            check(f"a stored exclusion {_e!r} stops a run", "ran", "refused")
        except SystemExit as _x:
            check(f"a stored exclusion {_e!r} stops a run", str(_x).startswith("REFUSING"), True)
    for _e in _ONE:
        check(f"an ordinary note is fine: {_e!r}", ec.names_more(_e, "cidr"), "")
    check("domains: a second one is seen, a note is not", [bool(ec.names_more(_e, "domain")) for _e in (
        "a.example.com, b.example.com", "a.example.com b.example.com (x)", "a.example.com (mail, v2.0)", "a.example.com - shop")], [True, True, False, False])

    section("normalize_record(): happy path fills defaults, keeps audit fields")
    rec = ec.normalize_record(base(updated_at=1.0, updated_by="alice"))
    check("engagement_id kept", rec["engagement_id"], "ACME-01")
    check("capture_payloads defaults False", rec["capture_payloads"], False)
    check("retention_days defaults 0", rec["retention_days"], 0)
    check("redact defaults []", rec["redact"], [])
    check("both kinds present", sorted(rec["scope"]), ["cidr", "domain"])
    check("entries stripped", rec["scope"]["cidr"]["in_scope"], ["10.0.0.0/24 (lab)"])
    check("audit fields preserved", (rec["updated_at"], rec["updated_by"]), (1.0, "alice"))
    only_cidr = ec.normalize_record(base(scope={"cidr": {"in_scope": ["10.0.0.0/24"]}}))
    check("a record with only a cidr scope is valid; domain filled empty", only_cidr["scope"]["domain"], {"in_scope": [], "out_of_scope": []})
    check("out_of_scope is advisory text: free text accepted",
          ec.normalize_record(base(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["the operator's own SSH session"]}}))["scope"]["cidr"]["out_of_scope"],
          ["the operator's own SSH session"])

    section("normalize_record(): every refusal, against the real function")
    refuses("not an object", lambda: ec.normalize_record([1]), "JSON object")
    refuses("unknown top-level key", lambda: ec.normalize_record(base(color="red")), "unknown field", "color")
    refuses("bad engagement_id (space)", lambda: ec.normalize_record(base(engagement_id="LAB 01")), "engagement_id")
    refuses("bad engagement_id (leading dash)", lambda: ec.normalize_record(base(engagement_id="-x")), "engagement_id")
    refuses("empty client", lambda: ec.normalize_record(base(client="  ")), "client cannot be empty")
    refuses("missing authorizing_party", lambda: ec.normalize_record({k: v for k, v in base().items() if k != "authorizing_party"}), "authorizing_party")
    refuses("bad valid_from", lambda: ec.normalize_record(base(valid_from="2026-13-01")), "valid_from")
    refuses("from after until", lambda: ec.normalize_record(base(valid_from="2026-12-31", valid_until="2026-01-01")), "after valid_until")
    refuses("no scope at all", lambda: ec.normalize_record(base(scope={})), "authorizes nothing")
    refuses("both kinds empty", lambda: ec.normalize_record(base(scope={"cidr": {"in_scope": []}, "domain": {"in_scope": []}})), "authorizes nothing")
    refuses("unknown scope kind", lambda: ec.normalize_record(base(scope={"ports": {"in_scope": ["22"]}})), "unknown scope kind", "ports")
    refuses("domain in the cidr list", lambda: ec.normalize_record(base(scope={"cidr": {"in_scope": ["acme.example"]}})), "IP/CIDR")
    refuses("cidr in the domain list", lambda: ec.normalize_record(base(scope={"domain": {"in_scope": ["10.0.0.0/24"]}})), "domain")
    refuses("scope kind not an object", lambda: ec.normalize_record(base(scope={"cidr": ["10.0.0.0/24"]})), "scope.cidr")
    refuses("unknown key inside a kind", lambda: ec.normalize_record(base(scope={"cidr": {"in_scope": ["10.0.0.0/24"], "allow": []}})), "scope.cidr", "allow")
    refuses("too many entries", lambda: ec.normalize_record(base(scope={"cidr": {"in_scope": [f"10.0.{i}.0/24" for i in range(ec.MAX_SCOPE_ENTRIES + 1)]}})), "too many")
    refuses("negative retention", lambda: ec.normalize_record(base(retention_days=-1)), "negative")
    refuses("retention not an int", lambda: ec.normalize_record(base(retention_days="7")), "retention_days")
    refuses("capture_payloads not a bool", lambda: ec.normalize_record(base(capture_payloads="yes")), "capture_payloads")
    refuses("redact not a list of strings", lambda: ec.normalize_record(base(redact=[1])), "redact")
    refuses("notes too long", lambda: ec.normalize_record(base(notes="x" * (ec.MAX_TEXT_LEN + 1))), "notes", "too long")

    section("record_digest(): content-bound, audit-blind")
    d1 = ec.record_digest(base())
    check("stable across calls", ec.record_digest(base()), d1)
    reordered = dict(reversed(list(base().items())))
    check("key order does not matter", ec.record_digest(reordered), d1)
    check("audit fields do not matter", ec.record_digest(base(updated_at=99.0, updated_by="bob", updated_via="api")), d1)
    check("entry whitespace does not matter (normalized first)",
          ec.record_digest(base(scope={"cidr": {"in_scope": ["  10.0.0.0/24 (lab)  "], "out_of_scope": ["10.0.5.0/24 (payroll)"]},
                                      "domain": {"in_scope": ["acme.example (web)"], "out_of_scope": []}})), d1)
    check("one more CIDR changes it", ec.record_digest(base(scope={"cidr": {"in_scope": ["10.0.0.0/24 (lab)", "10.0.1.0/24"], "out_of_scope": ["10.0.5.0/24 (payroll)"]}, "domain": {"in_scope": ["acme.example (web)"], "out_of_scope": []}})) != d1, True)
    check("a date change changes it", ec.record_digest(base(valid_until="2027-01-01")) != d1, True)
    check("a notes change changes it", ec.record_digest(base(notes="fragile DC")) != d1, True)
    check("a label change on an entry changes it (the label is part of what was approved)",
          ec.record_digest(base(scope={"cidr": {"in_scope": ["10.0.0.0/24 (prod)"], "out_of_scope": ["10.0.5.0/24 (payroll)"]}, "domain": {"in_scope": ["acme.example (web)"], "out_of_scope": []}})) != d1, True)
    check("64 hex chars", (len(d1), all(c in "0123456789abcdef" for c in d1)), (64, True))
    check("policy is excluded from the digest entirely",
          ec.record_digest(base(policy={"max_turns_ceiling": 5, "allowed_models": ["haiku"]})), d1)

    section("policy: _validate_policy/resolve_policy/canonical_model/model_allowed "
            "(CLAUDE.md \"Current plan\" — replaces the retired --dev/commercial split)")
    check("absent policy resolves to the platform default, unchanged",
          ec.resolve_policy(None), ec.PLATFORM_DEFAULT_POLICY)
    check("empty policy object resolves to the platform default too",
          ec.resolve_policy({"policy": {}}), ec.PLATFORM_DEFAULT_POLICY)
    partial = ec.resolve_policy({"policy": {"max_turns_ceiling": 5}})
    check("a partial override narrows just that field", partial["max_turns_ceiling"], 5)
    check("...and leaves every other field at the platform default",
          (partial["max_budget_usd_ceiling"], partial["timeout_s_ceiling"], partial["allowed_models"]),
          (ec.PLATFORM_DEFAULT_POLICY["max_budget_usd_ceiling"], ec.PLATFORM_DEFAULT_POLICY["timeout_s_ceiling"],
           ec.PLATFORM_DEFAULT_POLICY["allowed_models"]))
    check("the retired require_approval is not part of the effective policy",
          "require_approval" in ec.resolve_policy({"policy": {"require_approval": False}}), False)
    check("...but a stored record carrying it still loads, and drops it",
          "require_approval" in ec.normalize_record(base(policy={"require_approval": False}))["policy"], False)
    check("an empty allowed_models list is treated as unset (falls back to the platform default)",
          ec.resolve_policy({"policy": {"allowed_models": []}})["allowed_models"], ec.PLATFORM_DEFAULT_POLICY["allowed_models"])
    check("canonical_model resolves a curated alias", ec.canonical_model("haiku"), "claude-haiku-4-5-20251001")
    check("canonical_model passes an already-canonical id through unchanged",
          ec.canonical_model("claude-sonnet-5"), "claude-sonnet-5")
    check("canonical_model passes an unrecognized string through unchanged (never invents a model)",
          ec.canonical_model("gpt-4"), "gpt-4")
    only_haiku = {"allowed_models": ["haiku"]}
    check("model_allowed matches by alias", ec.model_allowed("haiku", only_haiku), True)
    check("model_allowed matches the SAME model by its canonical id too",
          ec.model_allowed("claude-haiku-4-5-20251001", only_haiku), True)
    check("model_allowed refuses a model not on the list", ec.model_allowed("sonnet", only_haiku), False)

    refuses("unknown policy field refused", lambda: ec.normalize_record(base(policy={"bogus": 1})), "unknown field", "policy")
    refuses("negative max_turns_ceiling refused", lambda: ec.normalize_record(base(policy={"max_turns_ceiling": -1})), "positive")
    refuses("zero max_turns_ceiling refused (must be positive, not just non-negative)",
            lambda: ec.normalize_record(base(policy={"max_turns_ceiling": 0})), "positive")
    refuses("non-numeric max_budget_usd_ceiling refused", lambda: ec.normalize_record(base(policy={"max_budget_usd_ceiling": "a lot"})), "positive")
    refuses("a bool is not a valid ceiling (bool is a subclass of int in Python)",
            lambda: ec.normalize_record(base(policy={"max_turns_ceiling": True})), "positive")
    refuses("an unrecognized model name is refused, naming the curated list",
            lambda: ec.normalize_record(base(policy={"allowed_models": ["gpt-4"]})), "unrecognized", "haiku")
    ok_rec = ec.normalize_record(base(policy={"allowed_models": ["haiku", "haiku", "sonnet"]}))
    check("allowed_models is de-duplicated and sorted", ok_rec["policy"]["allowed_models"], ["haiku", "sonnet"])
    check("a canonical model id is also accepted, not just the alias",
          ec.normalize_record(base(policy={"allowed_models": ["claude-opus-5"]}))["policy"]["allowed_models"],
          ["claude-opus-5"])

    section("engagement_from_record(): one agent sees only ITS kind")
    cidr_eng = ec.engagement_from_record(base(), "cidr")
    dom_eng = ec.engagement_from_record(base(), "domain")
    check("cidr view in_scope", cidr_eng.in_scope, ["10.0.0.0/24 (lab)"])
    check("cidr view out_of_scope", cidr_eng.out_of_scope, ["10.0.5.0/24 (payroll)"])
    check("domain view in_scope", dom_eng.in_scope, ["acme.example (web)"])
    check("domain view never sees the CIDR", "10.0.0.0/24 (lab)" in dom_eng.in_scope + dom_eng.out_of_scope, False)
    check("metadata carried into both views", (cidr_eng.client, dom_eng.authorizing_party), ("Acme", "Jane Doe"))
    check("it is a real Engagement", isinstance(cidr_eng, ec.Engagement), True)
    prompt = ec.build_system_prompt(cidr_eng)
    check("build_system_prompt works on the view: its kind in, the other kind out", ("10.0.0.0/24 (lab)" in prompt and "acme.example (web)" not in prompt), True)
    check("an asset is left alone for failing, never for looking important (user, 2026-12-24)",
          ("stops answering or starts failing" in prompt, "production-critical" in prompt), (True, False))
    empty_kind = ec.engagement_from_record(base(scope={"cidr": {"in_scope": ["10.0.0.0/24"]}}), "domain")
    check("a kind with no entries yields an empty in_scope (callers fail closed)", empty_kind.in_scope, [])
    refuses("unknown kind refused", lambda: ec.engagement_from_record(base(), "ports"), "unknown scope kind")

    section("exploitation_enabled: defaults False, round-trips through normalize_record() and engagement_from_record()")
    check("default is False", ec.normalize_record(base())["exploitation_enabled"], False)
    check("explicit true survives normalize_record()", ec.normalize_record(base(exploitation_enabled=True))["exploitation_enabled"], True)
    refuses("non-bool refused", lambda: ec.normalize_record(base(exploitation_enabled="yes")), "exploitation_enabled")
    for bad in ("exploit", None, ["Exploit!"], ["x" * 40], ["exploit"] * 17):
        refuses(f"enabled_capabilities {str(bad)[:24]!r} refused (checked before it is iterated)",
                lambda bad=bad: ec.normalize_record(base(enabled_capabilities=bad)), "capability names")
    check("a list of capability names is kept", ec.normalize_record(base(enabled_capabilities=["exploit"]))["enabled_capabilities"], ["exploit"])
    on_eng = ec.engagement_from_record(base(exploitation_enabled=True), "cidr")
    off_eng = ec.engagement_from_record(base(), "cidr")
    check("Engagement.exploitation_enabled True carried through", on_eng.exploitation_enabled, True)
    check("Engagement.exploitation_enabled defaults False", off_eng.exploitation_enabled, False)

    section("load_engagement(): every failure names the fix")
    root = tmp / "root"; (root / "shared").mkdir(parents=True); (root / "acme").mkdir()
    org_dir = root / "acme"
    refuses("missing record names the set command and the GUI page",
            lambda: ec.load_engagement("cidr", org_dir=org_dir),
            "no engagement yet", "sudo agenti engagement set", "--cidr-in", "Settings")
    (org_dir / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps(base(scope={"cidr": {"in_scope": ["10.0.0.0/24"]}})))
    got = ec.load_engagement("cidr", org_dir=org_dir)
    check("loads the organization record", got.in_scope, ["10.0.0.0/24"])
    refuses("a kind with no entries is refused, naming the kind and the flag",
            lambda: ec.load_engagement("domain", org_dir=org_dir),
            "no domain scope entries", "--domain-in")
    (org_dir / ec.ORG_ENGAGEMENT_FILENAME).write_text("{not json")
    refuses("invalid JSON names the path", lambda: ec.load_engagement("cidr", org_dir=org_dir), "not valid JSON", str(org_dir))
    (org_dir / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps(base(client="")))
    refuses("invalid record names the path and the field", lambda: ec.load_engagement("cidr", org_dir=org_dir), "invalid", "client")
    check("the repo's engagement.example.json is a valid record", ec.read_record(HERE / "engagement.example.json")["engagement_id"], "ACME-2026-03")

    section("N10: a runner enforces only the approved record (require_approved)")
    _rec = base(scope={"cidr": {"in_scope": ["10.0.0.0/24"]}})
    (org_dir / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps(_rec))
    refuses("no approval: a runner's load is refused, naming the approve command",
            lambda: ec.load_engagement("cidr", org_dir=org_dir, require_approved=True),
            "not approved", "sudo agenti engagement approve")
    (org_dir / ec.APPROVAL_FILENAME).write_text(json.dumps(
        {"engagement_id": _rec["engagement_id"], "digest": ec.record_digest(ec.normalize_record(_rec)),
         "approved_by": "alice", "approved_at": 1700000000}))
    check("the approved record loads", ec.load_engagement("cidr", org_dir=org_dir, require_approved=True).in_scope,
          ["10.0.0.0/24"])
    (org_dir / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps(
        base(scope={"cidr": {"in_scope": ["0.0.0.0/0"]}})))
    refuses("an edit saved after approval (between preflight and the runner) is refused",
            lambda: ec.load_engagement("cidr", org_dir=org_dir, require_approved=True), "not approved")
    check("...while a plain read (no runner) still loads it",
          ec.load_engagement("cidr", org_dir=org_dir).in_scope, ["0.0.0.0/0"])
    _off = base(scope={"cidr": {"in_scope": ["0.0.0.0/0"]}}, policy={"require_approval": False})
    (org_dir / ec.ORG_ENGAGEMENT_FILENAME).write_text(json.dumps(_off))
    refuses("a stored (retired) require_approval:false no longer lets an unapproved record run",
            lambda: ec.load_engagement("cidr", org_dir=org_dir, require_approved=True), "not approved")
    (org_dir / ec.APPROVAL_FILENAME).unlink()

    section("authorization_ref: retired 2026-11-07, an old record's approval survives")
    legacy = {"engagement_id": "ACME-01", "client": "Acme", "authorizing_party": "Jane Doe",
              "authorizing_title": "CISO", "authorization_ref": "SOW-1",
              "valid_from": "2026-01-01", "valid_until": "2026-12-31",
              "scope": {"cidr": {"in_scope": ["10.0.0.0/24 (lab)"], "out_of_scope": []},
                        "domain": {"in_scope": [], "out_of_scope": []}}}
    # Pinned: the digest 0.1.3's engagement_context gave this record. An
    # upgrade must not turn every approved engagement into "changed since".
    check("a record saved with a Reference keeps its pre-retirement digest",
          ec.record_digest(legacy), "9eccf6321f6c7b4efa10b2564b5588442e8166202a1889f3790f6126e85a8765")
    without = {k: v for k, v in legacy.items() if k != "authorization_ref"}
    check("a record without one loads (no longer required)", "authorization_ref" in ec.normalize_record(without), False)
    check("...and is a different authorization than the one with it",
          ec.record_digest(without) != ec.record_digest(legacy), True)
    check("an empty legacy value is dropped, not kept",
          "authorization_ref" in ec.normalize_record(dict(legacy, authorization_ref="")), False)

    section("approval_status(): bound to content")
    rec = ec.normalize_record(base())
    st = ec.approval_status(rec, None)
    check("no approval: not approved, not current", (st["approved"], st["current"]), (False, False))
    check("no record: says so", ec.approval_status(None, {"digest": "x"})["reason"], "no engagement record")
    good = {"engagement_id": "ACME-01", "digest": ec.record_digest(rec), "approved_by": "alice", "approved_at": 1700000000}
    st = ec.approval_status(rec, good)
    check("matching id + digest: current", (st["approved"], st["current"]), (True, True))
    check("...names the approver", "alice" in st["reason"], True)
    st = ec.approval_status(ec.normalize_record(base(notes="edited after approval")), good)
    check("EDIT AFTER APPROVAL: approved but not current", (st["approved"], st["current"]), (True, False))
    check("...reason says it changed after approval", "changed after" in st["reason"], True)
    st = ec.approval_status(ec.normalize_record(base(engagement_id="ACME-02")), good)
    check("id changed: not current, names both ids", (st["current"], "ACME-01" in st["reason"] and "ACME-02" in st["reason"]), (False, True))
    st = ec.approval_status(rec, {"_invalid": True})
    check("unreadable approval file: fail closed", (st["approved"], st["current"]), (False, False))
    check("re-saving identical content keeps approval current",
          ec.approval_status(ec.normalize_record(base(updated_at=5.0, updated_by="someone")), good)["current"], True)

    section("the scope classes expose their kind")
    import scope_cidr, scope_domain  # noqa: E402
    check("CIDRScope.kind", scope_cidr.CIDRScope("a").kind, "cidr")
    check("DomainScope.kind", scope_domain.DomainScope("a").kind, "domain")
    check("kind is a class attribute, not a dataclass field", "kind" in repr(scope_cidr.CIDRScope("a")), False)

    # -----------------------------------------------------------------------
    section("engagement_store.py: the real CLI, as a subprocess")
    store = HERE / "engagement_store.py"
    t2 = tmp / "root2"; (t2 / "shared").mkdir(parents=True); (t2 / "beta").mkdir()
    tdir = t2 / "beta"

    def with_policy(argv, policy="off"):
        """The CLI always passes the platform policy (--second-approver); a
        test that does not name it gets "off", the default."""
        argv = list(argv)
        verbs = [i for i, a in enumerate(argv) if a in ("set", "approve", "approve-pending")]
        if verbs and "--second-approver" not in argv:
            argv[verbs[0] + 1:verbs[0] + 1] = ["--second-approver", policy]
        return argv

    def run(*argv, expect=0):
        argv = with_policy(argv)
        p = subprocess.run([sys.executable, str(store), "--org-dir", str(tdir), *argv],
                           capture_output=True, text=True)
        try:
            out = json.loads(p.stdout)
        except json.JSONDecodeError:
            out = {"_raw_stdout": p.stdout, "_stderr": p.stderr}
        check(f"exit {expect} for: {' '.join(argv)[:60]}" + (f" [{p.stderr.strip()[:80]}]" if p.returncode != expect else ""),
              p.returncode, expect)
        return out

    out = run("show")
    check("show on an empty tenant: exists false, status not approved", (out["exists"], out["approval_status"]["approved"]), (False, False))
    out = run("set", "--by", "alice", "--client", "Beta Ltd", expect=2)
    check("create without the core fields refused, naming the missing flags",
          ("no engagement yet" in out["error"] and "--engagement-id" in out["error"] and "--valid-from" in out["error"]), True)
    out = run("approve", "--by", "alice", expect=2)
    check("approve with no record refused, naming set", "set one first" in out["error"], True)
    core = ["--engagement-id", "BETA-01", "--client", "Beta Ltd", "--authorizing-party", "Sam Lee",
            "--authorizing-title", "Head of Security",
            "--valid-from", "2026-01-01", "--valid-until", "2026-12-31"]
    out = run("set", "--by", "alice", *core, expect=2)
    check("create with core fields but NO scope refused (authorizes nothing)", "authorizes nothing" in out["error"], True)
    out = run("set", "--by", "alice", *core, "--cidr-in", "10.9.0.0/24 (dmz)", "--cidr-out", "10.9.9.0/24 (prod)")
    check("create succeeds", (out["ok"], out["created"], out["engagement_id"]), (True, True, "BETA-01"))
    check("...and with the second-approver policy off, the save approved it as alice",
          (out["approval_status"]["current"], out["approval_status"].get("approved_by")), (True, "alice"))
    rec_path = tdir / ec.ORG_ENGAGEMENT_FILENAME
    check("record file mode 0640", stat.S_IMODE(rec_path.stat().st_mode), 0o640)
    check("no tmp file left behind", [p.name for p in tdir.iterdir() if p.name.endswith(".tmp")], [])
    on_disk = json.loads(rec_path.read_text())
    check("audit fields stamped", (on_disk["updated_by"], on_disk["updated_via"]), ("alice", "cli"))
    check("on-disk record validates", ec.normalize_record(on_disk)["scope"]["cidr"]["in_scope"], ["10.9.0.0/24 (dmz)"])
    d_created = out["digest"]
    out = run("set", "--by", "alice", "--authorization-ref", "SOW-9", expect=2)
    check("--authorization-ref (retired) is now an unknown argument, and nothing changed",
          "unrecognized arguments" in out.get("error", "") or "invalid arguments" in out.get("error", ""), True)

    out = run("show", "--scope-kind", "domain")
    check("show: domain view unusable (no domain entries yet)", out["view"]["usable"], False)
    out = run("show", "--scope-kind", "cidr")
    check("show: cidr view usable with the entry", (out["view"]["usable"], out["view"]["in_scope"]), (True, ["10.9.0.0/24 (dmz)"]))
    check("show: digest matches set's", out["digest"], d_created)
    # A record saved before the Reference was retired: the next save drops it.
    old_style = json.loads(rec_path.read_text()); old_style["authorization_ref"] = "SOW-OLD"
    rec_path.write_text(json.dumps(old_style))
    check("an old record with a Reference still reads", run("show")["exists"], True)
    run("set", "--by", "alice", "--notes", "after the Reference went")
    check("...and the next save drops the field from the file",
          "authorization_ref" in json.loads(rec_path.read_text()), False)
    d_created = run("show")["digest"]

    out = run("approve", "--by", "alice", "--engagement-id", "WRONG", expect=2)
    check("approve with a mismatching --engagement-id refused, naming the real one", "BETA-01" in out["error"], True)
    out = run("approve", "--by", "alice", "--engagement-id", "BETA-01", "--via", "api")
    check("approve succeeds and is current", (out["ok"], out["approval_status"]["current"], out["approval"]["approved_by"]), (True, True, "alice"))
    appr_path = tdir / ec.APPROVAL_FILENAME
    check("approval file mode 0640", stat.S_IMODE(appr_path.stat().st_mode), 0o640)
    check("approval digest == record digest", json.loads(appr_path.read_text())["digest"], d_created)

    out = run("set", "--by", "alice", "--client", "Beta Ltd")
    check("re-saving identical content: unchanged, nothing written", (out.get("unchanged"), out["changed"]), (True, []))
    check("...and approval stays current", out["approval_status"]["current"], True)
    before = rec_path.stat().st_mtime_ns
    out = run("set", "--by", "alice", "--domain-in", "beta.example (web)")
    check("adding a domain kind: changed names scope.domain only", out["changed"], ["scope.domain"])
    check("...cidr lists untouched by a domain-only edit",
          json.loads(rec_path.read_text())["scope"]["cidr"], {"in_scope": ["10.9.0.0/24 (dmz)"], "out_of_scope": ["10.9.9.0/24 (prod)"]})
    check("...the save approved the NEW version (policy off: saved = approved)",
          (out["approval_status"]["current"], out.get("approved")), (True, True))
    _appr = json.loads((tdir / ec.APPROVAL_FILENAME).read_text())
    check("...approval.json names the saver and kind 'save', bound to the new digest",
          (_appr["approved_by"], _appr["kind"], _appr["digest"]), ("alice", "save", out["digest"]))
    check("...file actually rewritten", rec_path.stat().st_mtime_ns != before, True)
    out = run("set", "--by", "alice", "--cidr-in", "10.9.1.0/24 (new)")
    check("--cidr-in alone replaces cidr in_scope but keeps cidr out_of_scope",
          json.loads(rec_path.read_text())["scope"]["cidr"], {"in_scope": ["10.9.1.0/24 (new)"], "out_of_scope": ["10.9.9.0/24 (prod)"]})
    out = run("set", "--by", "alice", "--replace-scope", "cidr", "--cidr-in", "10.9.2.0/24")
    check("--replace-scope cidr with only --cidr-in empties cidr out_of_scope",
          json.loads(rec_path.read_text())["scope"]["cidr"], {"in_scope": ["10.9.2.0/24"], "out_of_scope": []})
    out = run("set", "--by", "alice", "--clear-scope", "cidr")
    check("--clear-scope cidr leaves the domain kind, record still valid",
          json.loads(rec_path.read_text())["scope"], {"cidr": {"in_scope": [], "out_of_scope": []}, "domain": {"in_scope": ["beta.example (web)"], "out_of_scope": []}})
    out = run("set", "--by", "alice", "--clear-scope", "domain", expect=2)
    check("clearing the LAST kind refused (would authorize nothing), record untouched",
          ("authorizes nothing" in out["error"], json.loads(rec_path.read_text())["scope"]["domain"]["in_scope"]), (True, ["beta.example (web)"]))
    out = run("set", "--by", "alice", "--cidr-in", "not-a-cidr", expect=2)
    check("a bad CIDR entry refused with the entry named", "not-a-cidr" in out["error"], True)
    out = run("set", "--by", "alice", "--valid-until", "2025-01-01", expect=2)
    check("from > until refused", "after valid_until" in out["error"], True)
    out = run("set", "--by", "alice", "--notes", "window 18:00-06:00", "--retention-days", "7", "--capture-payloads", "--redact", "Authorization", "--redact", "Cookie")
    check("data-handling fields set", sorted(out["changed"]), ["capture_payloads", "notes", "redact", "retention_days"])
    on_disk = json.loads(rec_path.read_text())
    check("...on disk", (on_disk["capture_payloads"], on_disk["retention_days"], on_disk["redact"]), (True, 7, ["Authorization", "Cookie"]))
    out = run("set", "--by", "alice", "--no-capture-payloads", "--clear-redact")
    check("tri-state capture flag + clear-redact", (json.loads(rec_path.read_text())["capture_payloads"], json.loads(rec_path.read_text())["redact"]), (False, []))
    out = run("set", "--by", "alice", "--engagement-id", "BETA-02")
    check("renaming the engagement id: approved as saved, under the new id",
          (out["approval_status"]["current"], json.loads((tdir / ec.APPROVAL_FILENAME).read_text())["engagement_id"]),
          (True, "BETA-02"))
    out = run("approve", "--by", "bob", expect=2)
    _dg = ec.record_digest(ec.normalize_record(json.loads(rec_path.read_text())))
    check("audit run 3, F30: approving what someone else saved needs the reviewed version's digest",
          (_dg in out.get("error", ""), "Nothing was approved" in out.get("error", "")), (True, True))
    out = run("approve", "--by", "bob", "--expect-digest", _dg)
    check("a direct approval of the record in force still works", out["approval_status"]["current"], True)
    out = run("set", "--by", "alice", "--cidr-out", "free text, not a CIDR", expect=2)
    check("a free-text exclusion is refused at save (it would refuse every run)",
          "does not start with an IP or CIDR" in out.get("error", ""), True)

    section("the exploit capability (Carve-out B gate) can be switched off again")
    out = run("set", "--by", "alice", "--enable-capability", "exploit")
    on_disk = json.loads(rec_path.read_text())
    check("enabled: in the list and the derived flag",
          (on_disk["enabled_capabilities"], on_disk["exploitation_enabled"]), (["exploit"], True))
    out = run("set", "--by", "alice", "--disable-capability", "exploit")
    on_disk = json.loads(rec_path.read_text())
    check("disabled: gone from the list, the derived flag follows, the save names the change",
          (on_disk["enabled_capabilities"], on_disk["exploitation_enabled"], out["changed"]),
          ([], False, ["enabled_capabilities"]))
    kind = next(k for k, v in on_disk["scope"].items() if v.get("in_scope"))
    check("...and a run sees it off", ec.load_engagement(kind, org_dir=tdir).enabled_capabilities, [])

    section("engagement_store.py: operational policy flags, the real CLI "
            "(CLAUDE.md \"Current plan\" — replaces the retired --dev/commercial split)")
    out = run("show")
    check("no policy set yet: effective_policy is the platform default", out["effective_policy"], ec.PLATFORM_DEFAULT_POLICY)
    d_before_policy = out["digest"]
    out = run("set", "--by", "alice", "--max-turns-ceiling", "15", "--allowed-models", "haiku", "--allowed-models", "sonnet")
    check("ceiling + allowed-models set", out["changed"], ["policy"])
    check("digest UNCHANGED by a pure policy edit (policy is not authorization content)",
          out["digest"], d_before_policy)
    check("effective_policy reflects the override, other fields still default",
          (out["effective_policy"]["max_turns_ceiling"], out["effective_policy"]["allowed_models"],
           out["effective_policy"]["max_budget_usd_ceiling"]),
          (15, ["haiku", "sonnet"], ec.PLATFORM_DEFAULT_POLICY["max_budget_usd_ceiling"]))
    out = run("set", "--by", "alice", "--max-budget-ceiling", "3.5")
    check("a second, independent ceiling field: the first one is untouched (per-field merge)",
          (out["effective_policy"]["max_turns_ceiling"], out["effective_policy"]["max_budget_usd_ceiling"]),
          (15, 3.5))
    for _flag in ("--no-require-approval", "--require-approval", "--exploitation-enabled"):
        out = run("set", "--by", "alice", _flag, expect=2)
        check(f"the retired {_flag} is an unknown argument now, nothing changed", "error" in out, True)
    d_now = run("show")["digest"]
    out = run("approve", "--by", "bob", "--expect-digest", "0" * 64, expect=2)
    check("F25: an approval of a version that is no longer on disk is refused",
          "changed after you opened it" in out.get("error", ""), True)
    out = run("approve", "--by", "bob", "--expect-digest", d_now)
    check("...and the reviewed version is approved", out["approval_status"]["current"], True)
    out = run("set", "--by", "alice", "--clear-allowed-models")
    check("clear-allowed-models reverts to the platform default set",
          out["effective_policy"]["allowed_models"], ec.PLATFORM_DEFAULT_POLICY["allowed_models"])
    out = run("set", "--by", "alice", "--allowed-models", "gpt-4", expect=2)
    check("an unrecognized model is refused at the real CLI entry point too", "unrecognized" in out["error"], True)
    out = run("set", "--by", "alice", "--max-turns-ceiling", "0", expect=2)
    check("a non-positive ceiling is refused at the real CLI entry point too", "positive" in out["error"], True)

    out = run("history")
    actions = [(r["action"], r["by"]) for r in out["history"]]
    check("history: first row is the creation", (out["history"][0]["action"], out["history"][0]["created"]), ("set", True))
    check("history: approvals recorded with approver", ("approve", "alice") in actions and ("approve", "bob") in actions, True)
    check("history: an unchanged re-save wrote no row", sum(1 for r in out["history"] if r["action"] == "set" and r.get("changed") == []), 0)
    check("history: the domain-add row names scope.domain", any(r.get("changed") == ["scope.domain"] for r in out["history"]), True)
    out = run("history", "-n", "2")
    check("history -n limits", len(out["history"]), 2)
    out = run("digest")
    check("digest verb matches show", out["digest"], run("show")["digest"])

    out = run("--format", "text", "show")
    check("--format text still exits 0 (non-JSON stdout expected)", "_raw_stdout" in out, True)
    check("...text mentions APPROVED and the tenant", ("APPROVED" in out["_raw_stdout"] and "beta" in out["_raw_stdout"]), True)
    out = run("bogus", expect=2)
    check("an argparse error is clean JSON on stdout", "invalid arguments" in out.get("error", ""), True)
    out = run("set", expect=2)
    check("missing --by is an argparse JSON error", "--by" in out.get("error", ""), True)
    section("engagement_store.py: a corrupt record is recoverable, never a dead end")
    good_before = rec_path.read_text()
    rec_path.write_text("{corrupt")
    out = run("show")
    check("show on a corrupt file: exit 0, record null, invalid names the fault and the fix",
          (out["record"], "not valid JSON" in out.get("invalid", ""), "engagement set" in out.get("invalid", "")), (None, True, True))
    check("...approval status fails closed", out["approval_status"]["current"], False)
    out = run("approve", "--by", "alice", expect=2)
    check("approve on a corrupt file refused, naming set", ("cannot be read" in out["error"] and "engagement set" in out["error"]), True)
    out = run("digest", expect=2)
    check("digest on a corrupt file refused", "cannot be read" in out["error"], True)
    out = run("set", "--by", "alice", "--notes", "x", expect=2)
    check("a partial set on a corrupt file: refused, saying replacing it needs every core field",
          ("cannot be read" in out["error"] and "--engagement-id" in out["error"]), True)
    out = run("set", "--by", "alice", *core, "--cidr-in", "10.9.0.0/24 (dmz)")
    check("the full create command REPLACES the corrupt file", (out["ok"], out["created"], "not valid JSON" in out.get("replaced_invalid", "")), (True, True, True))
    check("...history records the replacement",
          any("replaced_invalid" in r for r in run("history", "-n", "2")["history"]), True)
    rec_path.write_text(good_before)

    p = subprocess.run([sys.executable, str(store), "--org-dir", str(t2 / "nope"), "show"], capture_output=True, text=True)
    check("nonexistent tenant dir refused with exit 2", (p.returncode, "does not exist" in json.loads(p.stdout)["error"]), (2, True))
    p = subprocess.run([sys.executable, str(store), "--org-dir", str(tdir), "--group", "no-such-group-xyz", "set", "--second-approver", "off", "--by", "x", "--notes", "n"], capture_output=True, text=True)
    check("unknown --group refused before anything is written", (p.returncode, "unknown group" in json.loads(p.stdout)["error"]), (2, True))
    check("...record untouched by the refused call", json.loads(rec_path.read_text())["notes"], "window 18:00-06:00")

finally:
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
section("per-agent scope: narrows the tenant's, never widens it")
check("cidr: agent entry inside tenant -> that entry",
      ec.intersect_scope("cidr", ["192.0.2.0/24 (lan)"], ["192.0.2.31"]), ["192.0.2.31/32"])
check("cidr: agent entry WIDER than tenant -> the tenant's (overlap)",
      ec.intersect_scope("cidr", ["192.0.2.31/32"], ["192.0.2.0/24"]), ["192.0.2.31/32"])
check("cidr: disjoint -> nothing", ec.intersect_scope("cidr", ["10.0.0.0/8"], ["8.8.8.8"]), [])
check("no agent entries -> the tenant's own list", ec.intersect_scope("cidr", ["10.0.0.0/8"], []), ["10.0.0.0/8"])
check("domain: subdomain kept", ec.intersect_scope("domain", ["example.com"], ["a.example.com"]), ["a.example.com"])
check("domain: label boundary (evil-example.com is NOT inside example.com)",
      ec.intersect_scope("domain", ["example.com"], ["evil-example.com"]), [])
for kind, tenant, bad in (("cidr", ["192.0.2.0/24"], "8.8.8.8"), ("domain", ["example.com"], "evil-example.com")):
    try:
        ec.check_agent_scope_narrows(kind, tenant, [bad]); got = "accepted"
    except ec.EngagementError:
        got = "refused"
    check(f"save refuses a {kind} entry outside the tenant's ({bad})", got, "refused")

atmp = Path(tempfile.mkdtemp())
try:
    (atmp / "enum").mkdir()
    def store(*a):
        a = list(a)
        if a and a[0] == "set":
            a[1:1] = ["--second-approver", "off"]
        r = subprocess.run([sys.executable, str(HERE / "engagement_store.py"), "--org-dir", str(atmp), *a],
                           capture_output=True, text=True)
        return json.loads(r.stdout)
    store("set", "--by", "t", "--engagement-id", "E1", "--client", "C", "--authorizing-party", "P",
          "--authorizing-title", "T", "--valid-from", "2026-01-01",
          "--valid-until", "2027-01-01", "--cidr-in", "192.0.2.0/24", "--cidr-in", "10.1.0.0/16")
    r = store("agent-scope-set", "--agent", "enum", "--scope-kind", "cidr", "--by", "t",
              "--in", "192.0.2.31", "--out", "192.0.2.1")
    check("narrowing saved, effective = the overlap", (r["ok"], r["effective_in_scope"]), (True, ["192.0.2.31/32"]))
    r = store("agent-scope-set", "--agent", "enum", "--scope-kind", "cidr", "--by", "t", "--in", "8.8.8.8")
    check("widening refused by the store", r["ok"], False)
    eng = ec.load_engagement("cidr", org_dir=atmp, agent="enum")
    check("a run's engagement carries only the narrowed scope", eng.in_scope, ["192.0.2.31/32"])
    check("the agent's extra exclusion is added", "192.0.2.1" in eng.out_of_scope, True)
    check("another agent of the tenant is unaffected",
          ec.load_engagement("cidr", org_dir=atmp, agent="other").in_scope,
          ["192.0.2.0/24", "10.1.0.0/16"])
    store("set", "--by", "t", "--cidr-in", "10.1.0.0/16")        # tenant no longer covers the agent's entry
    try:
        ec.load_engagement("cidr", org_dir=atmp, agent="enum"); got = "ran"
    except ec.EngagementError as e:
        got = "refused" if "no longer overlaps" in str(e) else str(e)
    check("a later tenant edit leaving no overlap refuses the run (no silent fallback)", got, "refused")
    (atmp / "enum" / "agent-scope.json").write_text("{ nope")
    try:
        ec.load_engagement("cidr", org_dir=atmp, agent="enum"); got = "ran"
    except ec.EngagementError:
        got = "refused"
    check("an unreadable agent-scope file stops the run rather than meaning 'no narrowing'", got, "refused")
finally:
    import shutil
    shutil.rmtree(atmp, ignore_errors=True)

# ---------------------------------------------------------------------------
# A change waiting for a second admin (platform policy engagement-second-
# approver, operator decision 2026-11-06): the stricter of the two applies.
section("stricter_of(): a run must fit BOTH the approved record and the pending change")
_live = ec.engagement_from_record(base(scope={"cidr": {"in_scope": ["10.0.0.0/24 (lab)", "10.1.0.0/24"],
                                                       "out_of_scope": ["10.0.0.9/32 (printer)"]}},
                                       capture_payloads=True, retention_days=30, redact=["Cookie"],
                                       enabled_capabilities=["exploit"],
                                       valid_from="2026-01-01", valid_until="2026-12-31"), "cidr")
_pend = ec.engagement_from_record(base(scope={"cidr": {"in_scope": ["10.0.0.0/24", "10.9.0.0/24"],
                                                       "out_of_scope": ["10.0.0.7/32"]}},
                                       capture_payloads=False, retention_days=0, redact=["Authorization"],
                                       valid_from="2026-03-01", valid_until="2027-06-30"), "cidr")
_m = ec.stricter_of(_live, _pend, "cidr")
check("scope: only the overlap (a removed range goes, an added one waits)", _m.in_scope, ["10.0.0.0/24"])
check("exclusions from both add up", _m.out_of_scope, ["10.0.0.9/32 (printer)", "10.0.0.7/32"])
check("window: the later start and the earlier end", (_m.valid_from, _m.valid_until), ("2026-03-01", "2026-12-31"))
check("payload capture only if both allow it", _m.capture_payloads, False)
check("a capability only if both enable it (exploit switched off applies at once)", _m.enabled_capabilities, [])
check("retention: the shorter (0 = destroy on close)", _m.retention_days, 0)
check("redactions add up", _m.redact, ["Cookie", "Authorization"])
check("names and contact stay the approved record's", (_m.client, _m.engagement_id), (_live.client, _live.engagement_id))
check("no overlap comes back empty (the caller refuses it)",
      ec.stricter_of(_live, ec.engagement_from_record(base(scope={"cidr": {"in_scope": ["192.0.2.0/24"]}}), "cidr"),
                     "cidr").in_scope, [])
_dom_live = ec.engagement_from_record(base(), "domain")
_dom_pend = ec.engagement_from_record(base(scope={"domain": {"in_scope": ["shop.acme.example"]}}), "domain")
check("domains: a narrower pending entry narrows", ec.stricter_of(_dom_live, _dom_pend, "domain").in_scope,
      ["shop.acme.example"])

ptmp = Path(tempfile.mkdtemp())
try:
    pdir = ptmp / "org"; pdir.mkdir()
    _store = HERE / "engagement_store.py"

    def pst(*argv, expect=0, policy="on"):
        argv = list(argv)
        if argv[0] in ("set", "approve", "approve-pending") and "--second-approver" not in argv:
            argv[1:1] = ["--second-approver", policy]
        p = subprocess.run([sys.executable, str(_store), "--org-dir", str(pdir), *argv],
                           capture_output=True, text=True)
        out = json.loads(p.stdout)
        check(f"exit {expect}: {' '.join(argv)[:70]}" + (f" [{out.get('error', '')[:90]}]" if p.returncode != expect else ""),
              p.returncode, expect)
        return out

    def pending_file():
        f = pdir / ec.PENDING_FILENAME
        return json.loads(f.read_text()) if f.exists() else None

    _core = ["--engagement-id", "P-01", "--client", "Pending Ltd", "--authorizing-party", "Sam",
             "--authorizing-title", "CISO", "--valid-from", "2026-01-01",
             "--valid-until", "2026-12-31"]

    section("policy on, no engagement yet: the first one waits too")
    out = pst("set", "--by", "alice", *_core, "--cidr-in", "10.20.0.0/24", "--replace-scope", "cidr")
    check("nothing in force yet, the save is pending", ((pdir / ec.ORG_ENGAGEMENT_FILENAME).exists(),
                                                        out["pending"]["author"]), (False, "alice"))
    try:
        ec.load_engagement("cidr", org_dir=pdir); got = "ran"
    except ec.EngagementError as e:
        got = "refused" if "waiting for another admin" in str(e) else str(e)
    check("a run is refused, naming the proposer and the wait", got, "refused")
    out = pst("approve-pending", "--by", "alice", expect=2)
    check("its author cannot approve it", "another admin approves it" in out["error"], True)
    out = pst("approve-pending", "--by", "bob", "--expect-digest", pending_file()["digest"])
    check("another admin approves it: it is in force and approved, by bob, proposed by alice",
          (out["approval_status"]["current"], out["approval"]["approved_by"], out["approval"]["proposed_by"]),
          (True, "bob", "alice"))
    check("...the pending file is gone", pending_file(), None)
    check("...the record names its author", json.loads((pdir / ec.ORG_ENGAGEMENT_FILENAME).read_text())["updated_by"], "alice")

    section("policy on: a change waits, the version in force stays, runs fit both")
    live_digest = pst("show")["digest"]
    out = pst("set", "--by", "carol", "--cidr-in", "10.20.0.0/25", "--cidr-in", "10.30.0.0/24",
              "--replace-scope", "cidr", "--enable-capability", "exploit")
    pf = pending_file()
    check("the change is pending, by carol, against the version in force",
          (pf["author"], pf["base_digest"], pf["format"]), ("carol", live_digest, 1))
    check("pending file mode 0640", stat.S_IMODE((pdir / ec.PENDING_FILENAME).stat().st_mode), 0o640)
    check("the record in force is untouched", pst("show")["digest"], live_digest)
    eng = ec.load_engagement("cidr", org_dir=pdir)
    check("runs are held to the overlap: the cut applies, the addition waits", eng.in_scope, ["10.20.0.0/25"])
    check("...and exploit stays off until approved", eng.enabled_capabilities, [])
    check("...a plain view without the pending change still shows the approved one",
          ec.load_engagement("cidr", org_dir=pdir, with_pending=False).in_scope, ["10.20.0.0/24"])
    sh = pst("show", "--second-approver", "on", "--approver", "carol", "--approver", "bob")
    check("show: the pending change, its author, what changed, not stale",
          (sh["pending"]["author"], sorted(sh["pending"]["changed"]), sh["pending"]["stale"]),
          ("carol", ["enabled_capabilities", "scope.cidr"], False))
    check("show: another admin is available to approve it", (sh["pending"]["approvers_available"], sh["approvers_count"]), (True, 2))
    check("show: in force now = the stricter of both", sh["pending"]["in_force_now"]["scope"]["cidr"]["in_scope"], ["10.20.0.0/25"])
    sh1 = pst("show", "--second-approver", "on", "--approver", "carol")
    check("show: with carol the only approver, nobody can approve her change (dead end shown)",
          sh1["pending"]["approvers_available"], False)
    check("show: the platform default policy is reported (the GUI's Reset placeholder)",
          sh["platform_default_policy"], ec.PLATFORM_DEFAULT_POLICY)

    out = pst("set", "--by", "dave", "--max-turns-ceiling", "12")
    check("caps apply at once even while a change waits",
          json.loads((pdir / ec.ORG_ENGAGEMENT_FILENAME).read_text())["policy"]["max_turns_ceiling"], 12)
    check("...and do not touch the pending change's author", pending_file()["author"], "carol")

    out = pst("set", "--by", "dave", "--notes", "keep it quiet", "--base-digest", "0" * 64, expect=2)
    check("a save against a version that moved on is refused (base digest)", "changed after you opened it" in out["error"], True)
    out = pst("set", "--by", "dave", "--notes", "keep it quiet", "--expect-second-approver", "off", expect=2)
    check("a save made under the other policy setting is refused", "second-approver policy is now on" in out["error"], True)
    out = pst("set", "--by", "dave", "--notes", "keep it quiet", "--base-digest", pf["digest"])
    pf2 = pending_file()
    check("a further save replaces the pending change; dave is now its author (carol listed too)",
          (pf2["author"], pf2["authors"], pf2["opened_at"] == pf["opened_at"]), ("dave", ["carol", "dave"], True))
    check("...it builds on the pending change, not on the version in force",
          (pf2["record"]["notes"], pf2["record"]["enabled_capabilities"]), ("keep it quiet", ["exploit"]))
    out = pst("withdraw-pending", "--by", "carol", expect=2)
    check("only the latest author withdraws", "only dave" in out["error"], True)
    out = pst("reject-pending", "--by", "dave", expect=2)
    check("an author rejects nothing; they withdraw", "withdraw it instead" in out["error"], True)
    out = pst("approve-pending", "--by", "bob", "--expect-digest", pf["digest"], expect=2)
    check("approving a version that was replaced is refused", "replaced after you opened it" in out["error"], True)
    out = pst("approve-pending", "--by", "carol", "--expect-digest", pf2["digest"])
    check("carol may approve dave's version (the rule is: not its latest author)", out["approval"]["approved_by"], "carol")
    rec = json.loads((pdir / ec.ORG_ENGAGEMENT_FILENAME).read_text())
    check("approved: the change is in force, caps kept, exploit on now",
          (rec["policy"]["max_turns_ceiling"], rec["enabled_capabilities"], rec["notes"]), (12, ["exploit"], "keep it quiet"))

    section("policy on: reject, withdraw, saving back, stale")
    pst("set", "--by", "erin", "--notes", "change one")
    out = pst("reject-pending", "--by", "bob", "--reason", "not agreed")
    check("another admin rejects it", (out["rejected"], out["author"], pending_file()), (True, "erin", None))
    pst("set", "--by", "erin", "--notes", "change two")
    out = pst("withdraw-pending", "--by", "erin")
    check("its author withdraws it", (out["withdrawn"], pending_file()), (True, None))
    pst("set", "--by", "erin", "--notes", "change three")
    out = pst("set", "--by", "erin", "--notes", "keep it quiet")
    check("saving back to exactly the version in force clears the pending change",
          (out.get("cleared"), pending_file()), (True, None))
    pst("set", "--by", "erin", "--notes", "change four")
    _last = json.loads((pdir / ec.ORG_ENGAGEMENT_FILENAME).read_text())["updated_by"]
    out = pst("approve", "--by", _last, expect=2)
    check(f"policy on: {_last}, the last saver of the record in force, cannot approve it directly either",
          "another admin approves it" in out["error"], True)
    _pf = pending_file()
    _pf_stale = dict(_pf); _pf_stale["base_digest"] = "f" * 64
    (pdir / ec.PENDING_FILENAME).write_text(json.dumps(_pf_stale))
    out = pst("approve-pending", "--by", "bob", expect=2)
    check("a change made against an older version cannot be approved (stale)", "older version" in out["error"], True)
    (pdir / ec.PENDING_FILENAME).write_text(json.dumps(_pf))

    section("an unusable pending file: runs refused, never a dead end")
    (pdir / ec.PENDING_FILENAME).write_text("{broken")
    try:
        ec.load_engagement("cidr", org_dir=pdir); got = "ran"
    except ec.EngagementError as e:
        got = "refused" if "cannot be used" in str(e) else str(e)
    check("a broken pending file refuses runs (fail closed), naming the fix", got, "refused")
    check("show reports it", "cannot be used" in (pst("show").get("pending_invalid") or ""), True)
    out = pst("reject-pending", "--by", "anyone")
    check("any admin may reject a broken pending file", (out["rejected"], pending_file()), (True, None))

    section("policy off: a direct save supersedes a change that was left waiting")
    pst("set", "--by", "erin", "--notes", "left waiting")
    out = pst("set", "--by", "frank", "--notes", "direct", policy="off")
    check("the direct save is in force and approved by frank; the waiting change is cleared",
          (out["approval_status"]["current"], out["approval_status"]["approved_by"], pending_file()), (True, "frank", None))

    hist = pst("history")["history"]
    acts = [r["action"] for r in hist]
    for a in ("propose", "approve-pending", "reject-pending", "withdraw-pending", "pending-cleared"):
        check(f"history records '{a}'", a in acts, True)
    check("a propose row carries the full proposed record (every approved version can be rebuilt)",
          all("record" in r for r in hist if r["action"] == "propose"), True)

    section("the store's answers keep one shape, and bad input is a JSON error")
    pst("set", "--by", "gina", "--notes", "waits again")
    pst("set", "--by", "hal", "--notes", "direct", policy="off")
    pst("set", "--by", "gina", "--notes", "waits again")
    out3 = pst("set", "--by", "ivy", "--notes", "direct", policy="off")
    check("a direct save that only clears a waiting change says it cleared it (not 'unchanged')",
          (out3.get("cleared"), out3.get("unchanged")), (True, None))
    p_bad = subprocess.run([sys.executable, str(_store), "--org-dir", str(pdir), "set", "--second-approver", "off",
                            "--by", "ivy", "--model-price", "nonsense"], capture_output=True, text=True)
    check("a bad --model-price is {ok: false} on stdout with exit 2 (the store's own contract)",
          (p_bad.returncode, json.loads(p_bad.stdout or "{}").get("ok")), (2, False))
    p_n = subprocess.run([sys.executable, str(_store), "--org-dir", str(pdir), "history", "-n", "-5"],
                         capture_output=True, text=True)
    check("history -n -5 is refused (it returned all rows but the first five)",
          (p_n.returncode, json.loads(p_n.stdout or "{}").get("ok")), (2, False))
    fresh_org = ptmp / "fresh-org"; fresh_org.mkdir()

    def fst(*argv):
        return json.loads(subprocess.run([sys.executable, str(_store), "--org-dir", str(fresh_org), argv[0],
                                          "--second-approver", "on", *argv[1:]], capture_output=True, text=True).stdout)
    _first = ["--engagement-id", "F-01", "--client", "Fresh", "--authorizing-party", "Sam", "--authorizing-title", "CISO",
              "--valid-from", "2026-01-01", "--valid-until", "2026-12-31", "--cidr-in", "10.9.0.0/24", "--replace-scope", "cidr"]
    a1, a2 = fst("set", "--by", "joe", *_first), fst("set", "--by", "joe", *_first)
    check("a first pending engagement answers with its path, saved and saved again unchanged",
          ("path" in a1, "path" in a2, a2.get("unchanged")), (True, True, True))
    view_org = ptmp / "view-org"; view_org.mkdir()

    def vst(verb, *argv, policy="on"):
        extra = ["--second-approver", policy] if verb == "set" else []
        return json.loads(subprocess.run([sys.executable, str(_store), "--org-dir", str(view_org), verb, *extra, *argv],
                                         capture_output=True, text=True).stdout)
    vst("set", "--by", "kim", *_first, policy="off")
    vst("set", "--by", "kim", "--cidr-in", "172.16.9.0/24", "--replace-scope", "cidr")
    v = vst("show", "--scope-kind", "cidr")["view"]
    check("show --scope-kind with a disjoint pending change: unusable, and says why (as a run is told)",
          (v["usable"], "waiting for another admin" in (v.get("error") or "")), (False, True))
finally:
    import shutil
    shutil.rmtree(ptmp, ignore_errors=True)

section("audit run 3, F22: a run is held to the approval its start was checked against")
_inst = Path(tempfile.mkdtemp(prefix="f22-slot-"))
_org22 = Path(tempfile.mkdtemp(prefix="f22-org-"))
(_org22 / ec.APPROVAL_FILENAME).write_text(json.dumps({"digest": "a" * 64, "approved_by": "carol"}))
check("no marker (policy off): nothing to compare", ec.run_approval_mismatch(_org22, str(_inst)), "")
(_inst / "run-approval-digest").write_text("a" * 64 + "\n")
check("the approval it was checked against is still in force: fine",
      ec.run_approval_mismatch(_org22, str(_inst)), "")
(_org22 / ec.APPROVAL_FILENAME).write_text(json.dumps({"digest": "b" * 64, "approved_by": "dave"}))
check("a different approval since (a save during the start): refused, naming who",
      "approved again (by dave)" in ec.run_approval_mismatch(_org22, str(_inst)), True)

section("audit run 3, F57 / decision 6: from the web, a widening of an agent's scope needs a grant")
import engagement_store as _es  # noqa: E402
_w = _es.agent_scope_widens
check("narrowing (fewer entries, more exclusions, a first narrowing) is not widening",
      [_w({"in_scope": ["10.0.0.0/24", "10.0.1.0/24"], "out_of_scope": []}, {"in_scope": ["10.0.0.0/24"], "out_of_scope": []}),
       _w({"in_scope": [], "out_of_scope": []}, {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.9"]}),
       _w({"in_scope": ["a"], "out_of_scope": ["x"]}, {"in_scope": ["a"], "out_of_scope": ["x", "y"]})],
      [False, False, False])
check("widening (an added entry, a removed exclusion, clearing the narrowing) is",
      [_w({"in_scope": ["a"], "out_of_scope": []}, {"in_scope": ["a", "b"], "out_of_scope": []}),
       _w({"in_scope": ["a"], "out_of_scope": ["x"]}, {"in_scope": ["a"], "out_of_scope": []}),
       _w({"in_scope": ["a"], "out_of_scope": []}, {"in_scope": [], "out_of_scope": []})],
      [True, True, True])

print(f"\n{'=' * 52}\n  {PASS} passed, {FAIL} failed\n{'=' * 52}")
sys.exit(1 if FAIL else 0)

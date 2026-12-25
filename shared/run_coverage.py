#!/usr/bin/env python3
"""run_coverage.py — does the engagement, as it stands now, still cover a live
run? Root runs this after every engagement or agent-scope change and stops the
runs that lost cover (audit run 1, F04; operator decision 2026-10-23: stop only
what lost cover, let a run the new record still covers finish).

A run has lost cover when:
  - its target is no longer inside the agent's ceiling (scope cut, an
    exclusion added, the agent's own scope narrowed), or
  - (domain runs) an exclusion now lies at or UNDER its target that was not
    in force when it started: the run's cached ceiling would never apply it
    (audit run 2). The start-time list is root's run-excluded marker; a
    missing one counts as "nothing was excluded", so the run is stopped, or
  - (domain runs) a new exclusion lies outside every client host the run
    loaded at start, or a new network is excluded: its fetch_external would
    still read it (audit run 3, F48/F51; root's run-engagement marker), or
  - today is outside the engagement's window, or
  - it is an agent gated on an engagement capability (exploit) and that
    capability was switched off, or
  - it started with payload capture permitted and that was switched off
    (root's run-payloads marker records the start-time setting), or
  - a redaction term was added that it did not start with (run-terms).
While a change waits for a second admin, all of this is judged against the
STRICTER of the approved record and the change (engagement_context), so
what a change takes away applies at once, and the reason names the change.
An edit that still covers the run (notes, a wider scope awaiting approval)
does not stop it. A file-analysis run has no target scope: only a new
redaction term stops one.

    run_coverage.py check --org-dir DIR --agent NAME --kind cidr|domain \\
                          --target-file FILE [--excluded-file FILE] [--payloads-file FILE]
                          [--engagement-file FILE] [--terms-file FILE] [--started-unchecked]
Exit 0 and print "covered", or exit 3 and print why not.

    run_coverage.py payloads --org-dir DIR --agent NAME --kind cidr|domain
Prints "on" or "off": may a run starting now capture payloads (root writes it
to run-payloads at every start and resume).

    run_coverage.py exclusions --org-dir DIR --agent NAME
Prints a domain agent's effective exclusions now, one per line (root writes
them to run-excluded at every start and resume).

    run_coverage.py terms --org-dir DIR --agent NAME
Prints a digest of each redaction term in force (root writes them to run-terms
at every start and resume).

    run_coverage.py engagement --org-dir DIR --agent NAME
Prints what a domain run loads about the whole engagement: "host <name>" and
"net <cidr>" lines (root writes them to run-engagement at every start and resume).

    run_coverage.py precheck --org-dir DIR --agent NAME --kind cidr|domain|files
                             [--target TEXT] [--model NAME]
Before a start (and for --dry-run): would preflight and the harness accept
this target and model? Exit 0 and print "ok", or exit 3 and print each reason
on its own line. Saying no here only saves making a run slot that would be
refused a moment later; preflight and the harness still decide.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import engagement_context as ec  # noqa: E402
import fsutil  # noqa: E402

# Agents that may run only while the engagement enables a capability.
CAPABILITY_GATED = {"exploit": "exploit"}


def required_capability(agent: str, org_dir: Path | None = None, *, started_unchecked: bool = False) -> str:
    """The capability `agent` needs: its entry above, or, for an agent built in
    Settings -> Agents with programs whose options are not checked, "Intrusive
    testing allowed" (user's decision, 2026-12-17). Read
    from the built agent's root-owned manifest; unreadable = not gated here
    (the run's own start refuses it). `started_unchecked`: a live run started
    with such programs, whatever the manifest says since (audit run 4)."""
    if agent in CAPABILITY_GATED:
        return CAPABILITY_GATED[agent]
    return ec.INTRUSIVE_CAPABILITY if started_unchecked or unchecked_programs(agent, org_dir) else ""


def manifest_unchecked(manifest: Path) -> list[str]:
    """The programs a manifest lists as run without option checks; [] when it
    cannot be read. Whether the agent MAY have any is the caller's question."""
    import json
    try:
        man = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    names = man.get("unchecked") if isinstance(man, dict) else None
    return [n for n in names if isinstance(n, str)] if isinstance(names, list) else []


def unchecked_programs(agent: str, org_dir: Path | None = None) -> list[str]:
    """A BUILT agent's programs whose options are not checked, from its
    root-owned manifest; [] for a shipped agent (it keeps its checks:
    recon_runner refuses otherwise) or an unreadable manifest."""
    import paths
    root = Path(org_dir).parent if org_dir is not None else paths.data_root()
    if (paths.shipped_agents() / agent).exists():
        return []
    return manifest_unchecked(paths.built_agents(root) / agent / "manifest.json")


def why_uncovered(org_dir: Path, agent: str, kind: str, target_text: str,
                  started_excluded: frozenset[str] = frozenset(), *, starting: bool = False,
                  started_payloads: str = "", started_engagement: str | None = None,
                  started_unchecked: bool = False) -> str:
    """'' while the run is covered, else a one-line reason. While a change
    waits for a second admin, a run must fit BOTH versions; when only the
    change refuses it, the reason says so (who made it, that it awaits
    approval) rather than leaving the reader to guess."""
    why = _why_uncovered(org_dir, agent, kind, target_text, started_excluded,
                         starting=starting, started_payloads=started_payloads, with_pending=True,
                         started_unchecked=started_unchecked)
    if not why and kind == "domain" and not starting and started_engagement is not None:
        why = _outside_what_it_loaded(org_dir, agent, started_excluded, started_engagement)
    if why and "waiting for another admin" not in why and (org_dir / ec.PENDING_FILENAME).exists():
        try:
            pending = ec.read_pending(org_dir / ec.PENDING_FILENAME)
        except ec.EngagementError:
            return why
        if pending is not None and not _why_uncovered(
                org_dir, agent, kind, target_text, started_excluded, starting=starting,
                started_payloads=started_payloads, with_pending=False, started_unchecked=started_unchecked):
            return (f"the engagement change by {pending.get('author') or 'an admin'}, waiting for "
                    f"another admin's approval, does not cover it ({why}); until it is approved, "
                    f"a run must fit both versions")
    return why


def engagement_marker(org_dir: Path) -> str:
    """What a domain run loads at start about the WHOLE engagement (approved
    record and a pending change): every client host ("host <name>") and every
    excluded network ("net <cidr>"). Root writes it to run-engagement at every
    start and resume."""
    import scope_domain
    hosts = sorted({h for h in (scope_domain.canonical_host(e) for e in
                                ec.engagement_entries("domain", org_dir=org_dir)) if h})
    nets = [str(n) for n in ec.excluded_networks(org_dir=org_dir)]
    return "".join(f"host {h}\n" for h in hosts) + "".join(f"net {n}\n" for n in nets)


def data_terms(org_dir: Path) -> str:
    """What the engagement in force says about keeping a run's data, for the
    slot (retention.run_terms): the daily sweep holds the run to it also when
    another engagement has been saved since (audit run 4)."""
    import json
    rec = ec.read_record(org_dir / ec.ORG_ENGAGEMENT_FILENAME)
    return json.dumps({k: rec.get(k) for k in ("engagement_id", "client", "valid_until", "retention_days")})


def new_terms(org_dir: Path, started: str) -> str:
    """'' when a live run knows every redaction term in force. It reads them
    once, at start, so one added later would still be stored and sent to its
    AI model (audit run 4). Every kind of agent applies them, file analysis too."""
    import redaction
    try:
        added = redaction.digests(org_dir) - set(started.split())
    except redaction.RedactionError as e:
        return str(e)
    return (f"{len(added)} redaction term{'s were' if len(added) > 1 else ' was'} added, and this run, started before, "
            f"would still store and send {'them' if len(added) > 1 else 'it'}") if added else ""


def _outside_what_it_loaded(org_dir: Path, agent: str, started_excluded: frozenset[str],
                            marker: str) -> str:
    """A live domain run refuses, as "the client's", only the hosts and
    networks it loaded at start. A NEW exclusion outside all of them, or a new
    excluded network, would still be read, so the run stops (audit run 3,
    F48/F51). A missing marker loaded nothing: every new exclusion stops it."""
    from scope_domain import DomainScope, domain_in
    hosts = {ln[5:].strip() for ln in marker.splitlines() if ln.startswith("host ")}
    nets = {ln[4:].strip() for ln in marker.splitlines() if ln.startswith("net ")}
    try:
        now_nets = [str(n) for n in ec.excluded_networks(org_dir=org_dir)]
        eng = ec.load_engagement("domain", org_dir=org_dir, agent=agent)
        ceiling = DomainScope(agent).ceiling_from_engagement(eng)
    except (ec.EngagementError, SystemExit) as e:
        return f"the engagement cannot be read: {str(getattr(e, 'code', e)).splitlines()[0]}"
    for n in now_nets:
        if n not in nets:
            return f"the network {n} is now excluded, and this run, started before, would still reach it"
    for ex in getattr(ceiling, "excluded", ()):
        if ex not in started_excluded and not any(domain_in(ex, h) for h in hosts):
            return f"{ex} is now excluded, and this run, started before, would still read it as an outside site"
    return ""


def _why_uncovered(org_dir: Path, agent: str, kind: str, target_text: str,
                   started_excluded: frozenset[str], *, starting: bool, started_payloads: str,
                   with_pending: bool, started_unchecked: bool = False) -> str:
    """`starting`: a run about to start, so the reasons say "not" rather than
    "no longer", and an exclusion under the target is simply applied (it goes
    in run-excluded)."""
    longer = "not" if starting else "no longer"
    if kind == "cidr":
        from scope_cidr import CIDRScope as Scope
    elif kind == "domain":
        from scope_domain import DomainScope as Scope
    else:
        return ""
    scope = Scope(agent)
    try:
        eng = ec.load_engagement(kind, org_dir=org_dir, agent=agent, with_pending=with_pending)
    except ec.EngagementError as e:
        # A start shows the whole message: its last line is the command that fixes it.
        text = " ".join(ln.strip() for ln in str(e).splitlines() if ln.strip()) if starting else str(e).splitlines()[0]
        return f"the engagement {'does not authorize' if starting else 'no longer authorizes'} it: {text}"
    why = ec.outside_window(eng)
    if why:
        return why
    cap = required_capability(agent, org_dir, started_unchecked=started_unchecked)
    if cap and cap not in eng.enabled_capabilities:
        if agent not in CAPABILITY_GATED:
            return (f"it runs programs without option checks, and the engagement "
                    f"{'does not allow' if starting else 'no longer allows'} intrusive testing "
                    f"(Settings → Engagement → Intrusive testing allowed)")
        return f"the engagement {'does not enable' if starting else 'no longer enables'} '{cap}'"
    if started_payloads == "on" and not eng.capture_payloads:
        # Taking a permission away applies at once (operator decision
        # 2026-11-06): a capture that started with payloads permitted stops.
        return "the engagement no longer permits capturing payload contents"
    try:
        ceiling = scope.ceiling_from_engagement(eng)
        scope.narrow(ceiling, target_text, required=False)
        if kind == "domain" and not starting:
            from scope_domain import domain_in
            for ex in getattr(ceiling, "excluded", ()):
                if ex in started_excluded:
                    continue
                for t in scope.parse_targets(target_text) or list(ceiling):
                    if domain_in(ex, t):
                        return f"{ex} is now excluded, and it is part of its target {t}"
    except SystemExit as e:
        first = str(e.code).splitlines()[0].replace("REFUSING: ", "")
        return f"its target is {longer} in scope: {first}"
    except Exception as e:
        return f"its target is {longer} in scope: {e}"
    return ""


def key_models(provider, values: dict) -> list[str]:
    """The models this key can use, live from the provider through the relay
    (the `models` verb's own call). Raises RuntimeError when it cannot tell."""
    import model_registry as mr
    import paths
    return mr.key_models(provider, values, relay="http://" + paths.relay_addr())


def unknown_model(model: str, values: dict, model_prices: dict | None) -> list[str]:
    """A model the provider does not offer this key, refused before a run
    exists: "gpt-6.2-sool" started, then failed at its first model call
    (live test, 2026-12-17). Only a model with no known price is looked up (a
    priced one is a real model, and a start stays quick); when the list
    cannot be had, nothing is refused here and the run's own error stands."""
    import difflib
    import model_registry as mr
    try:
        provider = mr.provider_of(model)
        if provider.free or mr.price_for(model, model_prices) is not None:
            return []
        want = mr.canonical(model)
        offered = key_models(provider, values)
    except Exception:  # noqa: BLE001 - unknown is not a refusal
        return []
    if not offered or want in offered:
        return []
    near = difflib.get_close_matches(want, offered, n=1, cutoff=0.8)
    return [f"model '{model}' is not one this {provider.label} key can use"
            + (f" (did you mean {near[0]}?)" if near else "")
            + f". See the models it can use: sudo agenti models --provider {provider.name}"]


def model_refusals(org_dir: Path, agent: str, model: str, owner: str | None, effort: str, policy: dict) -> list[str]:
    """Why a run of `agent` could not use `model`: not allowed here, its
    provider not set up, a name the provider does not know, an effort it does
    not take."""
    reasons: list[str] = []
    if not ec.model_allowed(ec.canonical_model(model), policy):
        reasons.append(f"model '{model}' is not allowed here. Allowed: "
                       f"{', '.join(policy['allowed_models']) or '(none configured)'} "
                       f"(an admin changes this in Settings → Engagement)")
    else:
        import model_registry as mr
        provider = mr.provider_of(model)
        # A model with no known price runs too (user's decision, 2026-12-17):
        # its turn and time caps bound it and its cost reads "not tracked".
        if effort and (why := mr.effort_problem(model, effort)):
            reasons.append(why)
        if owner is not None:
            if owner in (".", "..") or not owner or Path(owner).name != owner:
                reasons.append("invalid run owner; use an existing Agenti username with --owner")
            else:
                from run_secrets import read_secrets
                import keystore
                locked = keystore.locked_reason()
                if locked:
                    reasons.append(locked[0].upper() + locked[1:])
                else:
                    try:
                        # systemd loads the files, not the launching shell's environment.
                        values = read_secrets(keystore.tier_paths(org_dir.parent, owner, agent, org_dir=org_dir))
                        setup = mr.setup_problems(provider, values)
                        reasons += setup
                        if not setup:
                            reasons += unknown_model(model, values, policy.get("model_prices"))
                    except (OSError, SystemExit) as e:
                        reasons.append(f"could not load this run's provider settings: {e}")
    return reasons


def why_refused(org_dir: Path, agent: str, kind: str, target_text: str, model: str,
                owner: str | None = None, effort: str = "", subagent_model: str = "") -> list[str]:
    """Every reason a start of `agent` against `target_text` with `model`
    would be refused by preflight or the harness, in plain words."""
    reasons: list[str] = []
    try:
        record = ec.read_record(org_dir / ec.ORG_ENGAGEMENT_FILENAME)
    except Exception:
        record = None
    policy = ec.resolve_policy(record)
    if model:
        reasons += model_refusals(org_dir, agent, model, owner, effort, policy)
    if kind not in ("cidr", "domain"):
        return reasons
    if kind == "cidr" and os.geteuid() == 0 and unchecked_programs(agent, org_dir):
        # Its unchecked programs run on a private network (private_net.py):
        # can this machine make one? Root only (reading the firewall needs it);
        # the start's own setup checks again and refuses with the same words.
        import private_net
        reasons += private_net.host_problems()
    why = why_uncovered(org_dir, agent, kind, target_text, starting=True)
    if why:
        reasons.append(why.replace("its target is", "the target is", 1))
    if record is not None:
        status = ec.approval_status(record, ec.read_approval(org_dir / ec.APPROVAL_FILENAME))
        if not status["current"]:
            reasons.append(f"the engagement is not approved as it stands ({status['reason']}). "
                           f"An admin approves it in Settings → Engagement (Save and close), or: "
                           f"sudo agenti engagement approve")
    if subagent_model and not reasons:
        # Its effort falls back to the model's default, so it is not asked about.
        reasons += [f"the subagents' model: {r}" for r in
                    model_refusals(org_dir, agent, subagent_model, owner, "", policy)]
    return reasons


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(allow_abbrev=False, prog="run_coverage.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def verb(name: str, help: str, *, kind: bool = True) -> argparse.ArgumentParser:
        p = sub.add_parser(name, allow_abbrev=False, help=help)
        p.add_argument("--org-dir", required=True)
        p.add_argument("--agent", required=True)
        if kind:
            p.add_argument("--kind", required=True)
        return p

    c = verb("check", "does the engagement still cover this run?")
    c.add_argument("--target-file", default="")
    c.add_argument("--excluded-file", default="",
                   help="root's run-excluded marker: the exclusions in force when the run started")
    c.add_argument("--payloads-file", default="",
                   help="root's run-payloads marker: whether payload capture was permitted at start")
    c.add_argument("--engagement-file", default="",
                   help="root's run-engagement marker: the client hosts and excluded networks a "
                        "domain run loaded at start")
    c.add_argument("--terms-file", default="", help="root's run-terms marker: the redaction terms it started with")
    c.add_argument("--started-unchecked", action="store_true", help="it started with programs whose options are not checked")
    verb("data-terms", "what the engagement says about keeping a run's data", kind=False)
    verb("terms", "a digest of each redaction term in force now, one per line", kind=False)
    verb("exclusions", "a domain agent's effective exclusions now, one per line", kind=False)
    verb("unchecked", "a built agent's programs whose options are not checked, one per line", kind=False)
    verb("engagement", "the client hosts and excluded networks a domain run loads now", kind=False)
    verb("payloads", "may a run starting now capture payloads? on/off")
    pc = verb("precheck", "would a start with this target and model be accepted?")
    pc.add_argument("--target", default="")
    pc.add_argument("--model", default="")
    pc.add_argument("--effort", default="")
    pc.add_argument("--subagent-model", default="")
    pc.add_argument("--owner", required=True, help="run owner whose provider keys take priority")
    a = ap.parse_args(argv)
    if a.cmd == "precheck":
        reasons = why_refused(Path(a.org_dir), a.agent, a.kind, a.target, a.model, a.owner, effort=a.effort,
                              subagent_model=a.subagent_model)
        print("\n".join(reasons) if reasons else "ok")
        return 3 if reasons else 0
    if a.cmd == "unchecked":
        print("\n".join(unchecked_programs(a.agent, Path(a.org_dir))))
        return 0
    if a.cmd == "payloads":
        try:
            eng = ec.load_engagement(a.kind, org_dir=Path(a.org_dir), agent=a.agent)
        except ec.EngagementError:
            print("off")      # the start itself is refused, and says why
            return 0
        print("on" if eng.capture_payloads else "off")
        return 0
    if a.cmd == "engagement":
        try:
            print(engagement_marker(Path(a.org_dir)), end="")
        except ec.EngagementError as e:
            print(f"the engagement cannot be read: {e}")
            return 1
        return 0
    if a.cmd == "data-terms":
        try:
            print(data_terms(Path(a.org_dir)))
        except ec.EngagementError as e:
            print(e)
            return 1
        return 0
    if a.cmd == "terms":
        import redaction
        try:
            print("\n".join(sorted(redaction.digests(Path(a.org_dir)))))
        except redaction.RedactionError as e:
            print(e)
            return 1
        return 0
    if a.cmd == "exclusions":
        from scope_domain import DomainScope
        try:
            eng = ec.load_engagement("domain", org_dir=Path(a.org_dir), agent=a.agent)
        except ec.EngagementError as e:
            print(f"the engagement cannot be read: {e}")
            return 1
        try:
            ceiling = DomainScope(a.agent).ceiling_from_engagement(eng)
        except SystemExit as e:
            print(e.code)
            return 1
        for ex in getattr(ceiling, "excluded", ()):
            print(ex)
        return 0
    text = _read(a.target_file)
    started = frozenset(line.strip() for line in _read(a.excluded_file).splitlines() if line.strip())
    reason = why_uncovered(Path(a.org_dir), a.agent, a.kind, text, started,
                           started_payloads=_read(a.payloads_file).strip(),
                           started_engagement=_read(a.engagement_file) if a.engagement_file else None,
                           started_unchecked=a.started_unchecked)
    if not reason and a.terms_file:
        reason = new_terms(Path(a.org_dir), _read(a.terms_file))
    print(reason or "covered")
    return 3 if reason else 0


def _read(path: str) -> str:
    return fsutil.read_regular_text(path) if path else ""


if __name__ == "__main__":
    sys.exit(main())

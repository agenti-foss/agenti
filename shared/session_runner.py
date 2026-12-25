"""
session_runner.py — the ONE run loop for every manifest-driven agent (recon
agents and file-analysis agents).

Everything an agent kind has to say for itself — its tools, its scope, its
instructions, how it writes its report — is handed in as a Session. What is
here is the part that must be IDENTICAL for every agent and that has been
bitten by real bugs: starting or resuming the durable state, building the SDK
options, the outer pump loop that delivers operator and team messages between
turns, the interrupt, the wall-clock backstop, classifying how the run ended,
and — on every outcome, including a crash — writing the report.

It used to live inside recon_runner.py (and, near-verbatim, in
research-agent.py); the file-analysis kind needed the same loop, and a second
copy of this is exactly where a fix lands in one place and not the other.
"""
from __future__ import annotations

import asyncio
import logging
import signal
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import agent_runtime
import model_registry
import model_session
import run_meter
import run_report
import state
from agent_runtime import Profile


@dataclass
class Session:
    """What one run needs from its agent kind."""
    profile: Profile
    contract: Any                  # AgentContract (its tools, tool names, MCP server name)
    mcp_server: Any                # the Claude engine's tool server, or None to build it there
    allowlist_hook: Callable       # the PreToolUse hard-deny hook
    system_prompt: str
    agent_dir: Path                # this run's slot
    org_dir: Path
    log: logging.Logger
    state_holder: "agent_runtime.StateHolder"
    engagement_id: str             # recorded in history; "" for a kind with no engagement
    target_label: str              # what the run is scoped to, as one line
    # (profile, result, started, status, note=, resumed_from=) -> Path | None
    write_report: Callable
    # Optional. An agent that must collect something BEFORE the model starts
    # (trafficmon's packet capture, so the model cannot influence what was
    # captured) hands it here. Called once, after the durable state has begun
    # and before the SDK client exists; it may block. Return None to carry on,
    # or a note to end the run there as "no data" (a report is still written).
    prepare: Callable | None = None
    # Optional: the run's subagents (subagents.Pool).
    subagents: Any = None
    # Optional: what to ask, once, of an agent that wants to finish ("" = nothing).
    last_look: Callable[[], str] | None = None
    # The first message of a fresh run. A resume always sends RESUME_TASK.
    kickoff: str | None = None


# Sent instead of the kickoff when continuing a stopped run. Deliberately
# terse: the conversation history the SDK reloads already contains the task,
# the scope and everything found so far.
RESUME_TASK = (
    "This run was interrupted and has been resumed. Review what you have "
    "already done in this conversation, then continue from where you stopped. "
    "Do not repeat work that is already complete. Note that a tool call which "
    "was in flight when the run stopped may be missing its result — if "
    "something looks unfinished, re-run just that step."
)


def summarize_tool_content(content) -> str:
    """ToolResultBlock.content is a list of {'type': 'text', 'text': ...}
    dicts in every real run observed so far, but this is read for a status
    display, not parsed for correctness — anything unexpected degrades to a
    short repr rather than raising, since a findings-summary bug must never
    be able to take down the actual run."""
    try:
        if isinstance(content, list):
            parts = [b.get("text", "") for b in content if isinstance(b, dict)]
            text = " ".join(p for p in parts if p)
        else:
            text = str(content)
    except Exception:
        text = "<unreadable tool result>"
    text = " ".join(text.split())  # collapse newlines/whitespace
    return text[:200] + ("…" if len(text) > 200 else "")


# ---------------------------------------------------------------------------
# Report sections shared by every kind. Each returns lines to append, starting
# with its own divider, so a runner's write_report() is just the header, these
# in order, and whatever is particular to its kind.
# ---------------------------------------------------------------------------
def findings_block(findings: str | None) -> list[str]:
    """What the run found, from its records (run_report.sections). For a report
    writer that lays out its own page; the core's use run_report.compose."""
    main, pages = run_report.sections(findings)
    return main + pages + (["", run_report.RECORD_PAGE] if pages else [])


def _table_cell(text: str, limit: int = 600) -> str:
    """One line of inline code that cannot break a Markdown table. Real output is
    multi-line (a denial reason, a module's console): left raw, the first newline
    ended the row and everything after it spilled out as stray text, so the
    reason a command was refused (the audit-valuable part) went missing."""
    text = " ⏎ ".join(" ".join(ln.split()) for ln in str(text).splitlines() if ln.strip())
    if len(text) > limit:
        text = text[:limit // 3] + " […] " + text[-(limit - limit // 3):]
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def action_rows(actions: list[dict]) -> list[str]:
    """Each action and its verdict as a list line; both quote model text."""
    def line(text):
        return agent_runtime.shorten_urls(agent_runtime.one_line(str(text)))
    return [f"- `{line(a['action']).replace('`', chr(39))}` — {line(a['verdict'])}"
            + (f" ({a['output']})" if a.get("output") else "") for a in actions]


def actions_block(actions: list[dict], *, denied_note: str = "") -> list[str]:
    """What the agent did, allowed or denied, in order: for an agent whose tools
    are not commands (commands_block)."""
    L = ["", "---", "", "## Actions taken", ""]
    if not actions:
        return L + ["_No actions were taken._"]
    L += action_rows(actions)
    denied = sum(str(a["verdict"]).startswith("DENIED") for a in actions)
    return L + (["", f"_{denied} action(s) denied — {denied_note}_"] if denied and denied_note else [])


def commands_block(actions: list[dict], *, denied_note: str) -> list[str]:
    """The commands the agent proposed, allowed or denied, in order. The
    denials are the audit-valuable part: they show the boundary holding."""
    L = ["", "---", "", "## Commands executed", ""]
    if not actions:
        return L + ["_No commands were executed._"]
    by = any(c.get("agent") for c in actions)          # subagents ran some of them
    L += ["| # |" + (" Agent |" if by else "") + " Verdict | Command | Raw output |",
          "|---|" + ("---|" if by else "") + "---------|---------|------------|"]
    for i, c in enumerate(actions, 1):
        cmd = _table_cell(agent_runtime.shorten_urls(agent_runtime.one_line(c["command"])), limit=2000)
        out = _table_cell(c["output"]) if c["output"] else "—"
        # The verdict quotes model text too (a denied program's name, a URL):
        # one line, pipes escaped, or it can add forged rows (audit run 2).
        verdict = agent_runtime.shorten_urls(agent_runtime.one_line(str(c["verdict"])))[:600].replace("|", "\\|")
        L.append(f"| {i} |" + (f" {c.get('agent') or 'main'} |" if by else "") + f" {verdict} | {cmd} | {out} |")
    denied = [c for c in actions if c["verdict"].startswith("DENIED")]
    if denied:
        L += ["", f"_{len(denied)} command(s) denied — {denied_note}_"]
    return L


def outputs_block(title: str, folder: str, base: Path | None, actions: list[dict]) -> list[str]:
    """The saved raw outputs the commands produced, with sizes."""
    L = ["", "---", "", f"## {title}", ""]
    files = [c["output"] for c in actions if c.get("output")]
    if not (files and base):
        return L + ["_None saved._"]
    for f in files:
        fp = base / f
        size = fp.stat().st_size if fp.exists() else 0
        L.append(f"- `{folder}/{f}` ({size:,} bytes)")
    return L


def _j(value, limit: int = 80) -> str:
    """Model- or provider-chosen text bound for the journal: one line, short
    (audit run 3, F15: a tool name or stop reason with a newline forged
    journal lines)."""
    text = agent_runtime.one_line(value)
    return text if len(text) <= limit else text[:limit] + "…"


def journal_line(message) -> str:
    """What the system journal gets for one SDK message: its kind, the tools it
    calls and its size, never its text. A whole message carries scan output,
    cracked passwords and session output, and the journal lives outside the
    vault, retention and purge (audit run 2; operator decision 8). The full
    record is the run's own ledger (state/findings.jsonl) and report."""
    kind = type(message).__name__
    if kind == "ResultMessage":
        cost = getattr(message, "total_cost_usd", None)
        return (f"[result] {_j(getattr(message, 'subtype', '?'))} error={getattr(message, 'is_error', '?')} "
                f"turns={getattr(message, 'num_turns', '?')}"
                + (f" cost=~${cost:.4f}" if isinstance(cost, (int, float)) else ""))
    if kind == "SystemMessage":
        return f"[system] {_j(getattr(message, 'subtype', '?'))}"
    parts = []
    for block in getattr(message, "content", None) or []:
        b = type(block).__name__
        if b == "ToolUseBlock":
            parts.append(f"tool call: {_j(getattr(block, 'name', '?'))}")
        elif b == "ToolResultBlock":
            parts.append("tool result" + (" (error)" if getattr(block, "is_error", False) else ""))
        elif b == "TextBlock":
            parts.append(f"text, {len(getattr(block, 'text', '') or '')} chars")
        elif b == "ThinkingBlock":
            parts.append("thinking")
        else:
            parts.append(b)
    if isinstance(getattr(message, "content", None), str):
        parts.append(f"text, {len(message.content)} chars")
    who = {"AssistantMessage": "agent", "UserMessage": "tools"}.get(kind, kind)
    return f"[{who}] " + ("; ".join(parts) or "(empty)")


def provider_refusal(message, model: str) -> str:
    """The plain sentence for a Claude reply that carries the SDK's error kind
    (billing_error, authentication_failed, rate_limit, ...); "" otherwise."""
    if type(message).__name__ != "AssistantMessage":
        return ""
    kind = getattr(message, "error", None)
    if not kind:
        return ""
    try:
        provider, bare = model_registry.split(model)
    except model_registry.ModelNameError:
        provider, bare = "", model
    return model_registry.provider_problem(provider, code=str(kind), model=bare)


def _still_open(question: str | None) -> str:
    """The question a resumed run had asked when it ended; "" for none."""
    if not question:
        return ""
    return (f"\n\nYour question to the operator had no answer yet: \"{agent_runtime.one_line(question)[:600]}\". Go on "
            "without it where you can; ask it again only if you cannot.")


def _no_more_signals() -> None:
    """The run is ending: a stop, or the interrupt's fallback timer, changes
    nothing any more. One that landed while the subagents were ended or the
    report was written used to leave neither report nor history row (audit run
    4). Both steps are bounded, and systemd still kills the unit after 120 s."""
    agent_runtime.clear_interrupt_fallback()
    try:
        for sig in (signal.SIGTERM, signal.SIGUSR1, signal.SIGALRM):
            signal.signal(sig, signal.SIG_IGN)
    except ValueError:
        pass                    # not the main thread (a test)


MAX_CLOSING_ASKS = 4


def _closing_ask(s, asked: list[str]) -> str | None:
    """What an agent about to finish has left undone, one matter at a time: the looking
    first, then the attack paths (they are worked out from it). Never the same words twice, so an agent
    that has its reasons is asked once, and one that gets on is asked for the rest."""
    if len(asked) >= MAX_CLOSING_ASKS:
        return None
    for ask in (s.last_look() if s.last_look else "", run_report.missing_paths()):
        if ask and ask not in asked:
            asked.append(ask)
            return ask
    return None


class _FollowupGuard:
    """Holds a follow-up query to what the run has LEFT of its caps (audit
    run 3, F12; owner decision 2026-11-16: one cap per run). The engine's own
    limits apply per query, so a follow-up once got a full fresh allowance and
    a run could spend nearly twice the organization's per-run ceiling. The
    first query keeps the engine's exact limits; during a follow-up, turns are
    counted and spend estimated from each reply's token usage at the model's
    price (cache tokens at the input price: never an underestimate), and the
    follow-up is stopped once the run's total reaches a cap."""

    def __init__(self, profile, used: dict, price):
        self.profile, self.used, self.price = profile, used, price
        self.active, self.turns, self.cost, self.seen = False, 0, 0.0, set()

    def start(self) -> None:
        self.active, self.turns, self.cost, self.seen = True, 0, 0.0, set()

    def over(self, message) -> str | None:
        if not self.active or type(message).__name__ != "AssistantMessage":
            return None
        mid = getattr(message, "message_id", None)
        if mid and mid in self.seen:            # one reply split over several messages
            return None
        if mid:
            self.seen.add(mid)
        self.turns += 1
        usage = getattr(message, "usage", None) or {}
        if self.price and isinstance(usage, dict):
            tokens_in, tokens_out, _ = run_meter.usage_tokens(usage)
            self.cost += model_registry.cost_usd(self.price, tokens_in, tokens_out)
        p = self.profile
        if p.max_turns and self.used["turns"] + self.turns >= p.max_turns:
            return f"the run's turn cap ({p.max_turns})"
        if p.max_budget_usd and self.used["cost"] + self.cost >= p.max_budget_usd:
            return f"the run's budget cap (${p.max_budget_usd})"
        return None


def _fallback_report(s: "Session", status: str, reason: str | None, error: Exception) -> Path | None:
    """A minimal report when the agent's own writer failed, so the run still
    leaves one (invariant 6) and its history row still names it."""
    print(f"[warn] the report could not be written in full: {type(error).__name__}: {error}")
    try:
        reports = s.profile.data_root / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        path = reports / f"{s.engagement_id or 'run'}-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.md"
        agent_runtime.write_report_text(path, "\n".join((
            f"# {s.profile.name} report", "",
            f"**Status:** {status}" + (f" ({reason})" if reason else ""), "",
            "The full report could not be written "
            f"({agent_runtime.one_line(type(error).__name__)}). The run's audit log and its "
            "saved files hold what it did.", "")))
        return path
    except Exception as e2:  # noqa: BLE001
        print(f"[warn] could not write a fallback report either: {e2}")
        return None


def _finish(s: "Session", store, profile, result, started: float, status: str,
            reason: str | None, *, note: str | None, resumed_from) -> Path | None:
    """How every run ends (safety invariant 6: a report on EVERY outcome; an
    interrupted run still touched a client network). The report first, then
    the terminal snapshot that names it, so a history row opens ITS OWN
    report; then a teammate is told this run is done (a no-op solo)."""
    _no_more_signals()
    try:
        report = s.write_report(profile, result, started, status, note=note, resumed_from=resumed_from)
    except Exception as e:  # noqa: BLE001 - the run must still end, recorded (run 3, F55)
        report = _fallback_report(s, status, reason, e)
    if reason in ("stopped", "interrupted") and report:
        agent_runtime.mark_stop_report_written()
    try:
        store.finished(status=status, reason=reason, report=report.name if report else None)
    except Exception as e:
        print(f"[warn] state tracking: {e}")
    agent_runtime.announce_team_member_ended(s.agent_dir, status=status, reason=reason)
    return report


async def run_session(s: Session) -> int:
    profile, log, agent_dir = s.profile, s.log, s.agent_dir
    # Epoch-based (not monotonic): report_header() reconstructs the wall-clock
    # "Started" timestamp from this directly. NTP sync is one of preflight's
    # checks, so a mid-run clock jump is the risk being traded for a shared
    # report function — an accepted, documented trade. Taken before prepare()
    # so the run's duration and its wall-clock budget include that work.
    started = time.time()
    print(f"[{profile.model}{' · effort ' + profile.effort if getattr(profile, 'effort', None) else ''}] "
          f"{s.engagement_id or 'run'} | "
          f"scope {s.target_label} | "
          f"<= {profile.max_turns} turns, "
          f"<= ${profile.max_budget_usd}, <= {profile.timeout_s}s\n")

    # Durable live status + findings. Every
    # STATE.* call below is wrapped defensively (never lets a state-tracking
    # bug abort the actual run) — this is an observability layer, not a
    # safety boundary, and must degrade gracefully if the SDK's message
    # shape ever drifts from what's been directly observed.
    STATE = state.StateStore(profile.data_root / "state")
    s.state_holder.state = STATE   # ask_operator's tool closure reads this
    _used = {"turns": 0, "cost": 0.0}   # pump_channels' own cap accounting for this run
    _guard = _FollowupGuard(profile, _used, model_registry.price_for(
        profile.model, agent_runtime.run_model_prices(s.org_dir)) if profile.model else None)
    meter = s.subagents.meter if s.subagents else run_meter.Meter(profile.max_budget_usd)
    agent_runtime.bind_run_meter(meter)
    launched_by = agent_runtime.read_launched_by(agent_dir)
    launched_via = agent_runtime.read_launched_via(agent_dir)
    # A resume continues the PREVIOUS conversation: the CLI
    # wrote the persisted SDK session id, and STATE.resume() appends to the
    # existing findings ledger instead of truncating it, so a resumed run keeps
    # everything it already found. If there is no prior state to continue,
    # resume() returns False and this falls back to a normal start rather than
    # proceeding with an empty snapshot.
    resume_session = agent_runtime.read_resume_session(agent_dir)
    open_question = STATE.read_awaiting_operator() if resume_session else None
    try:
        resumed = False
        if resume_session:
            resumed = STATE.resume(session_id=resume_session,
                                   launched_by=launched_by, launched_via=launched_via)
            if not resumed:
                print(f"[warn] asked to resume {resume_session[:8]}… but no prior "
                      f"state was found — starting a fresh run instead")
                resume_session = None
        # The inbox's fresh-start cutoff follows what really happened, not the
        # resume marker (which stays when a resume falls back to a fresh start).
        agent_runtime.mark_run_resumed(resumed)
        if not resumed:
            STATE.start(engagement_id=s.engagement_id, target=s.target_label,
                        profile_name=profile.name,
                        launched_by=launched_by, launched_via=launched_via)
        run_report.RECORDS.open(STATE.state_dir, resumed=resumed)
        if s.subagents:
            s.subagents.open(STATE, resumed=resumed)
        agent_runtime.log_run_attribution(log, agent_name=s.contract.name,
                                          launched_by=launched_by,
                                          launched_via=launched_via)
    except Exception as e:
        print(f"[warn] state tracking unavailable: {e}")

    if s.prepare is not None:
        try:
            early = s.prepare()
        except KeyboardInterrupt:
            # A stop during the prepare step (trafficmon's capture window) is a
            # stop like any other: a partial report, a 'stopped' history row,
            # and a teammate told (audit run 2: it used to leave nothing).
            why = "interrupted" if agent_runtime.interrupt_requested() else "stopped"
            _finish(s, STATE, profile, None, started, "incomplete", why,
                    note=f"Run was {why} before the model started (during its "
                         "preparation step). Nothing was analyzed.",
                    resumed_from=resume_session)
            print(f"\n[{why.upper()}] during preparation; partial report written.")
            raise                  # run_agent ends a stop whose report is written as a stop (exit 0)
        if early:
            # Nothing to hand the model. Still a finished run with a report
            # and a history row, and a teammate is told it is over.
            _finish(s, STATE, profile, None, started, "no data", None, note=early,
                    resumed_from=resume_session)
            return 0

    # The message-stream tracker lives in the harness now:
    # narration, tool calls and their results into the one ledger, in order.
    tracker = agent_runtime.StateTracker(STATE, summarize_tool_content)

    # The model's provider is the seam's business (docs/model-providers.md):
    # the same tools, the same allow-list guard, the same operator/team
    # delivery after each tool call, the same caps, whichever engine runs it.
    spec = model_session.SessionSpec(
        model=profile.model,
        system_prompt=s.system_prompt,
        contract=s.contract,
        mcp_server=s.mcp_server,
        pre_tool_hook=s.allowlist_hook,
        post_tool_hook=agent_runtime.with_reminder(
            agent_runtime.make_inbox_hook(agent_dir, STATE, lambda: tracker.turn, log),
            agent_runtime.LimitReminder(profile.max_turns, profile.timeout_s, lambda: tracker.turn)),
        max_turns=profile.max_turns,            # stop after N agentic turns
        max_budget_usd=profile.max_budget_usd,  # hard stop on spend
        # Attach to the previous conversation when resuming. Per-run caps are
        # deliberately NOT carried over: they are re-read from run-config.json
        # every time, so a resume can never inherit a looser budget than the
        # operator set for it.
        resume=resume_session,
        state_dir=profile.data_root / "state",
        env=agent_runtime.cli_env(),
        model_prices=agent_runtime.run_model_prices(s.org_dir),
        effort=getattr(profile, "effort", None),
        logger=log,
    )

    result, priced_for = None, profile.model
    asked: list[str] = []                  # what an agent about to finish was asked to do first
    status = "failed"
    note = None
    reason = None            # why it ended, for history.jsonl — see state.finished()
    _unexpected_error = False
    # Outer try wraps the WHOLE `async with client` statement, not just its
    # body. Verified live (not just reasoned about): a KeyboardInterrupt
    # raised mid-tool-call (`stop` landing during a tool's subprocess.run)
    # propagates once through the inner receive_response() loop AND AGAIN
    # separately when `async with client:` tears itself down afterward
    # (__aexit__ reaping the still-unwinding tool-call task re-raises it). A
    # try scoped only around the inner loop caught the first copy, printed
    # "[STOPPED]...", then let the second copy escape uncaught from
    # __aexit__ — write_report() below never ran despite the first copy
    # having been "handled". Wrapping the whole async-with closes that gap.
    try:
        async with model_session.open_session(spec) as client:
            # `agenti ... interrupt` (SIGUSR1) — a faster stop that aborts the
            # in-flight tool call instead of waiting for it. Installed here,
            # once `client` is live, because client.interrupt() needs the
            # connection. See agent_runtime.install_interrupt_handler.
            agent_runtime.install_interrupt_handler(asyncio.get_running_loop(), client, log)
            # On a resume the model already has the task and its findings so
            # far in context; re-sending the original task would restart the
            # assessment from the top and pay for it twice.
            first = RESUME_TASK + _still_open(open_question) if resume_session else (s.kickoff or agent_runtime.KICKOFF)
            if not resume_session:
                try:
                    said = agent_runtime.launch_instructions(agent_dir, STATE, log)
                except Exception as e:  # never block a start: the hook still delivers it
                    said = None
                    print(f"[warn] could not read the launch instructions: {e}")
                if said:
                    first = f"{first}\n\n{said}"
            await client.query(first)
            try:
                # Wall-clock backstop. NOTE: this fires at the next await point
                # after the deadline, so it cannot interrupt a tool that is
                # mid-flight — an individual tool call is bounded separately by
                # its own timeout. Between them, total runtime is bounded.
                # Nested (not merged into the outer except*) because
                # client.interrupt() below needs `client` still open, which it
                # no longer is once the outer async-with has unwound.
                async with asyncio.timeout(
                        max(profile.timeout_s - (time.time() - started), 1)) as deadline:
                    # A wait for the operator's answer pauses this clock
                    # (agent_runtime.pump_channels), so a question asked early
                    # cannot use the working hour up before anyone has read it.
                    agent_runtime.bind_run_deadline(deadline)
                    # OUTER LOOP: one pass per turn cycle.
                    # Operator messages also arrive after each tool call, via
                    # the PostToolUse hook; whatever is still waiting is
                    # delivered here, at the turn boundary. A tool is never
                    # interrupted to deliver one — that would abandon its
                    # output, the failure mode behind the partial-report bug.
                    while True:
                        async for message in client.receive_response():
                            print(journal_line(message))
                            problem = provider_refusal(message, profile.model)
                            if problem:
                                # Said once, in words: the operator sees this line
                                # when a run ends in its first seconds (_start_failed).
                                print(f"[ERROR] {problem}")
                                note = note or problem
                            if type(message).__name__ == "ResultMessage":
                                result = message
                                agent_runtime.note_result(message)
                            elif (type(message).__name__ == "SystemMessage"
                                    and getattr(message, "subtype", None) == "init"):
                                try:
                                    sid = (getattr(message, "data", None) or {}).get(
                                        "session_id", "")
                                    if sid:
                                        STATE.session_started(sid)
                                except Exception as e:
                                    print(f"[warn] state tracking: {e}")
                            tracker.track(message)
                            # The engine holds its own conversation to the cap; this
                            # adds what subagents and web searches spent.
                            if (now_on := getattr(client, "canonical", None)) and now_on != priced_for:
                                priced_for = now_on         # a live switch: counted at the new model's price
                                _guard.price = model_registry.price_for(now_on, spec.model_prices)
                            if meter.note("main", message, client, _guard.price) and meter.others() > 0 \
                                    and type(message).__name__ == "AssistantMessage":
                                reason = "max_budget"
                                note = ("Run ended: the budget cap for this run, which its subagents and web searches "
                                        "share, was reached before the task finished. The report has what was "
                                        "recorded until then.")
                                print("\n[CAPS] the run as a whole reached its budget cap; stopping.")
                                await client.interrupt()
                            capped = _guard.over(message)
                            if capped:
                                _guard.active = False
                                print(f"\n[CAPS] this follow-up reached {capped}; stopping it.")
                                await client.interrupt()

                        # Operator interrupt landed during that turn (or during
                        # the linger below, on the previous pass): the tool
                        # call was already aborted by the signal handler; end
                        # the run here, at the turn boundary, before spending
                        # another turn. Cancels the handler's fallback timer —
                        # the SDK-level interrupt did its job.
                        if agent_runtime.interrupt_requested():
                            agent_runtime.clear_interrupt_fallback()
                            reason = "interrupted"
                            note = ("Run was interrupted by the operator: the step in "
                                    "flight was aborted and the run ended. Findings "
                                    "are incomplete.")
                            print("\n[INTERRUPTED] ending the run at the turn boundary.")
                            break

                        if reason == "max_budget":
                            break
                        followup = await agent_runtime.pump_channels(
                            agent_dir=agent_dir, state=STATE, profile=profile,
                            result=result, turn=tracker.turn, used=_used,
                            client=client, org_dir=s.org_dir, logger=log, helpers=s.subagents)
                        working = s.subagents is not None and s.subagents.outstanding()
                        said = followup                        # the operator's or a teammate's words
                        if followup is None and s.subagents:
                            followup = await s.subagents.follow_up(out_of_steps=bool(
                                agent_runtime.resource_cap_reason(result) or _used["turns"] >= profile.max_turns))
                        if followup is None and not agent_runtime.interrupt_requested() \
                                and not agent_runtime.operator_wait_expired() and meter.left() > 0 \
                                and not agent_runtime.resource_cap_reason(result) and _used["turns"] < profile.max_turns:
                            followup = _closing_ask(s, asked)
                        if followup and followup != said:
                            agent_runtime.FINDINGS.superseded()
                        if followup is None or agent_runtime.interrupt_requested():
                            if agent_runtime.interrupt_requested() and working:
                                # While subagents were still at work: they are
                                # cut off now, so the run is not complete.
                                agent_runtime.clear_interrupt_fallback()
                                reason = "interrupted"
                                note = ("Run was interrupted by the operator while subagents were still at work. "
                                        "Findings are incomplete.")
                                print("\n[INTERRUPTED] ending the run; its subagents are ended with it.")
                            elif followup is None and agent_runtime.operator_wait_expired():
                                reason = "timeout"
                                note = agent_runtime.operator_wait_note(STATE)
                                print(f"\n[BACKSTOP] {note}")
                            break
                        _guard.start()
                        await client.query(followup)
            except* asyncio.TimeoutError:
                reason = "timeout"
                note = (f"Run hit the {profile.timeout_s}s wall-clock backstop and was "
                        f"interrupted. Findings below may be incomplete.")
                print(f"\n[BACKSTOP] wall-clock deadline of {profile.timeout_s}s "
                      f"reached; interrupting the agent.")
                try:
                    await client.interrupt()
                except Exception:
                    pass
    # except* (not except): see the comment above the try — this must catch
    # both a bare KeyboardInterrupt (interrupt during receive_response with no
    # tool call in flight) and one wrapped in a BaseExceptionGroup (interrupt
    # during a tool call, or during the client's own teardown). A plain
    # `except` does not match a group and lets it propagate uncaught.
    # except* matches a lone exception exactly like a plain except would, so
    # this is a strict widening.
    except* (KeyboardInterrupt, asyncio.CancelledError):
        # "interrupted" here means the SIGUSR1 handler's FALLBACK fired (the
        # SDK did not wind the turn down in time) — still the operator's
        # interrupt, and history.jsonl should say so, not "stopped".
        reason = "interrupted" if agent_runtime.interrupt_requested() else "stopped"
        note = "Run was stopped before completion. Findings may be incomplete."
        print("\n[STOPPED] interrupted; writing a partial report.")
    # A genuinely UNEXPECTED exception — a bug, an SDK/API error (auth, rate
    # limit, a network failure to Anthropic's API), anything not handled
    # above — must not propagate past write_report() below: that crashed the
    # process with NO REPORT, contradicting "a report is written on EVERY
    # outcome".
    except* Exception as eg:
        inner = eg.exceptions[0] if eg.exceptions else eg
        reason = "error"
        # An engine error already says what happened and what fixes it.
        note = (str(inner) if isinstance(inner, model_session.EngineError)
                else f"Run failed unexpectedly: {type(inner).__name__}: {inner}")
        print(f"\n[ERROR] {_j(note, 300)}")
        log.exception("run failed unexpectedly")
        _unexpected_error = True

    _no_more_signals()
    if s.subagents:
        try:
            await s.subagents.close()
        except Exception as e:  # noqa: BLE001 - the report comes first
            print(f"[warn] ending the subagents: {e}")

    # ---- run summary: why it stopped and what it cost -----------------------
    print("\n--- run summary ---")
    if result is not None:
        # The SDK's num_turns counts ONE query. A run that was talked to, or sat on
        # ask_operator, is several, and the report said "Turns: 1" for a 6-turn
        # session while its cost was the whole session's (live 2026-10-19). The
        # pump has been adding every query's turns up; the larger of the two is
        # the session's.
        try:
            result.num_turns = max(int(result.num_turns or 0), int(_used["turns"]))
        except (AttributeError, TypeError, ValueError):
            pass
        # Likewise the cost: the whole session's, plus what subagents and web
        # searches spent.
        result.total_cost_usd = model_session.session_cost(result)
        if result.total_cost_usd is not None:
            result.total_cost_usd += meter.others()
        cost = ("~$%.4f" % result.total_cost_usd
                if result.total_cost_usd is not None else "unknown")
        print(f"  stop reason : subtype={_j(result.subtype)} "
              f"stop_reason={_j(result.stop_reason)} is_error={result.is_error}")
        print(f"  turns       : {result.num_turns} (cap {profile.max_turns})")
        print(f"  cost        : {cost} (budget ${profile.max_budget_usd})")
        # On failure, surface the actual message (e.g. auth errors) instead of
        # burying it in the raw stream. (num_turns is a finer count than the
        # max_turns unit, so we deliberately don't compare them here.)
        # A cap ending carries the model's last narration, not an error: never
        # the journal's (it lives outside the vault, F15).
        if result.is_error and result.result and result.subtype not in (
                "error_max_turns", "error_max_budget_usd", "error_during_execution"):
            print(f"  error       : {_j(result.result, 300)}")
        clean = (result.subtype == "success" and not result.is_error)
        # A resource cap (turns or budget) ending the run with no operator
        # interrupt or exception is the organization's own configured ceiling
        # doing exactly its job, not a crash.
        if reason is None:
            reason = agent_runtime.resource_cap_reason(result)
            if reason:
                note = note or (
                    f"Run ended: the {'turn' if reason == 'max_turns' else 'budget'} "
                    f"cap for this run was reached before the task finished. "
                    f"Findings below reflect only what was gathered up to that point.")
        # _unexpected_error overrides: an exception AFTER a ResultMessage
        # already arrived (e.g. inside pump_channels' own client.query, or
        # anywhere between turns) must not be masked by a "clean"-looking
        # last result — the run still ended in a genuine failure.
        if _unexpected_error:
            status = "failed"
        elif reason in ("interrupted", "max_turns", "max_budget"):
            # The SDK reports an interrupted turn OR a resource-cap cutoff as
            # an error result; neither is a bug in the run — one is the
            # operator's doing, the other is the organization's own cap.
            status = "incomplete"
        else:
            status = "completed" if (clean and not note) else \
                     ("incomplete" if clean else "failed")
    else:
        print("  no ResultMessage seen (interrupted or errored before completion).")
        # Distinguishes "operator stopped it" (incomplete — nothing actually
        # went wrong) from "it genuinely broke" (failed) — both leave
        # result as None, so _unexpected_error is the only reliable signal
        # between them.
        status = "failed" if _unexpected_error else "incomplete"
        note = note or ("The run ended before the agent produced a summary "
                        "(interrupted, or failed at startup).")
    # Only a genuine failure is a failed unit: a run that ended on its turn,
    # budget or time cap, or by the operator, did what it was configured to do
    # and wrote its report; systemd used to show those as "failed" too.
    rc = 1 if status == "failed" else 0

    report = _finish(s, STATE, profile, result, started, status, reason, note=note,
                     resumed_from=resume_session)
    if report:
        print(f"  report      : {report}")
    return rc

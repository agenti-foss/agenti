"""routes_runs.py — web routes for one agent's runs: status, reports, findings, start/stop/pause/resume, messages, files, history and the live stream.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

import asyncio
import time
from typing import Annotated, AsyncIterator, Literal, Optional
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response as RawResponse, StreamingResponse
from pydantic import BaseModel, Field

from routes_common import (
    AgentName,
    ArgValue,
    AttachedName,
    CopyLabel,
    Count,
    InboxRequest,
    InboxText,
    PrincipalName,
    ReportFile,
    RunName,
    STREAM_IDLE_POLL_S,
    STREAM_MAX_S,
    STREAM_POLL_S,
    STREAM_REAUTH_S,
    SubagentId,
    UploadName,
    _attach,
    _call,
    _call_text,
    _docx,
    _opt,
    _owner,
    _slot,
    _sse,
    _stream_give,
    _stream_still_allowed,
    _stream_take,
)
from cli_bridge import AgentiError, run_agenti
from rbac import Caller, require

router = APIRouter()


# ---------------------------------------------------------------------------
# Read endpoints
# ---------------------------------------------------------------------------
@router.get("/agents/{agent}/status")
def status(agent: AgentName, copy: Optional[CopyLabel] = None,
           user: Optional[PrincipalName] = None,
           caller: Caller = Depends(require("agent:read"))) -> dict:
    return _call(agent, "status", *_slot(_owner(caller, user), copy))


# ---------------------------------------------------------------------------
# Engagement: a property of the organization, shared by every agent. The
# primary routes (GET/POST /engagement, POST /engagement/approve) are below;
# this per-agent GET is that agent's own VIEW, filtered to its scope kind.
# ---------------------------------------------------------------------------
@router.get("/agents/{agent}/engagement")
def engagement(agent: AgentName,
               caller: Caller = Depends(require("agent:read"))) -> dict:
    """This agent's own VIEW of the engagement — its own scope kind's entries
    only (a CIDR agent never sees a domain agent's scope, or vice versa).
    Read-only; GET /engagement returns the full record with both kinds, for
    the admin editor."""
    return _call(agent, "engagement")


@router.get("/agents/{agent}/tools")
def tools(agent: AgentName,
          caller: Caller = Depends(require("agent:read"))) -> dict:
    """The agent's tool/permission descriptor: the MCP
    tools it exposes, the command-line programs it may run (enum's enforced
    allow-list, or the fixed external tools for the others), its scope kind,
    and the refused patterns. Read from the same declarations that enforce
    the boundary, so it cannot overstate what the agent may do. agent:read —
    a viewer should be able to see what an agent is capable of."""
    return _call(agent, "tools")


@router.get("/agents/{agent}/reports")
def reports(agent: AgentName, copy: Optional[CopyLabel] = None,
            user: Optional[PrincipalName] = None,
            caller: Caller = Depends(require("agent:read"))) -> dict:
    out = _call(agent, "reports", *_slot(_owner(caller, user), copy))
    return {"agent": agent, "reports": out.get("reports", [])}


def _report_md(agent: str, caller: Caller, user: Optional[str], copy: Optional[str],
               file: Optional[str], last: bool) -> str:
    """cmd_report prints the raw report Markdown: a document, so read as text."""
    pick = [file] if file else ["--last"] if last else []
    return _call_text(agent, "report", *_slot(_owner(caller, user), copy), *pick)


@router.get("/agents/{agent}/report")
def report(agent: AgentName,
           last: bool = True, file: Optional[ReportFile] = None,
           copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
           caller: Caller = Depends(require("agent:read"))) -> dict:
    return {"agent": agent, "report_markdown": _report_md(agent, caller, user, copy, file, last)}


@router.get("/agents/{agent}/report.docx")
def report_docx_route(agent: AgentName,
                      last: bool = True, file: Optional[ReportFile] = None,
                      copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
                      caller: Caller = Depends(require("agent:read"))) -> RawResponse:
    """The same report as a Word document (shared/api/docx.py — stdlib
    only). Same permission, same CLI call, same file selection as /report;
    only the rendering differs. PDF is deliberately NOT a server route: the
    browser's own print-to-PDF of report.html gives a better document than
    any PDF this process could write without a dependency, and works on a
    phone. The filename is derived from the report's own name, never from
    anything the caller typed."""
    md = _report_md(agent, caller, user, copy, file, last)
    stem = (file or "report").rsplit(".", 1)[0]
    return _docx(md, f"{agent} — {stem}", f"{agent}-{stem}.docx")


@router.get("/agents/{agent}/findings")
def findings(agent: AgentName, n: Count = 20,
             copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
             subagent: Optional[SubagentId] = None,
             caller: Caller = Depends(require("agent:read"))) -> list:
    return _call(agent, "findings", "-n", str(n), *_opt(("--subagent", subagent)),
                 *_slot(_owner(caller, user), copy))


# ---------------------------------------------------------------------------
# Control endpoints
# ---------------------------------------------------------------------------
# target and model become argv elements too. A list-based subprocess call
# means neither can ever split into extra arguments, so the only real hazard
# is a leading '-' being consumed as a flag by the CLI's own parser (`-t
# --budget` would silently set the target to the literal string "--budget").
# Rejecting it up front turns that into a clear 422 instead of a confusing
# scope-refusal three layers down.
# ArgValue itself moved near the top of the file (defined alongside
# AgentName/PrincipalName) once the self-service routes needed it
# earlier in the module than this section — the reasoning above still holds
# for target/model, it just isn't the only place that needed the guard.


class StartRequest(BaseModel):
    # A network agent always needs one: it never scans a whole engagement scope
    # by default, and the target may only NARROW what the engagement authorizes
    # (the CLI refuses a start without it, naming the fix). A file-analysis
    # agent has none: it works on the files attached to the run.
    target: Optional[ArgValue] = None
    # Mandatory: a 422 here if omitted; cmd_start and the harness re-check it
    # regardless (they are the enforcement point).
    model: ArgValue
    # The CLI's own shapes (cmd_start), so a bad value is a 422 here.
    budget: Optional[Annotated[float, Field(gt=0, lt=1_000_000)]] = None
    turns: Optional[Annotated[int, Field(gt=0, lt=1_000_000)]] = None
    timeout: Optional[Annotated[int, Field(gt=0, lt=10_000_000)]] = None
    window: Optional[Annotated[int, Field(gt=0, lt=10_000_000)]] = None
    linger: Optional[Annotated[int, Field(ge=0, lt=10_000_000)]] = None
    # How hard the model thinks; None = the model's own default. Whether the
    # chosen model takes it is the CLI's check (run_coverage precheck).
    effort: Optional[Literal["low", "medium", "high", "xhigh", "max"]] = None
    # "Scan every port": all 65,535 TCP ports of every host.
    all_ports: bool = False
    # Whether the agent may hand hosts to subagents (it decides), and their model.
    subagents: bool = True
    subagent_model: Optional[ArgValue] = None
    dry_run: bool = False
    # Every start is its own isolated run (its own target, state, reports and
    # unit). None = the CLI generates a label and returns it as "copy"; a form
    # that attached files before starting reserves one up front and sends it.
    copy: Optional[CopyLabel] = None
    # What people call the run. None = the CLI makes one up (two words).
    name: Optional[RunName] = None
    # The launch form's "Anything specific you want?": part of the run's first
    # prompt (a message sent after the start reached the model only after its
    # first step). To root on stdin, like say.
    instructions: Optional[InboxText] = None


@router.post("/agents/{agent}/start")
def start(agent: AgentName, body: StartRequest,
          caller: Caller = Depends(require("agent:start"))) -> dict:
    # Always the caller's own run (the CLI records its owner as who launched
    # it).
    args = [agent, "start", *_slot(caller.principal, body.copy)]
    if body.target:
        args += ["-t", body.target]
    args += ["--model", body.model]
    args += _opt(("--budget", body.budget), ("--turns", body.turns), ("--timeout", body.timeout),
                 ("--window", body.window), ("--linger", body.linger), ("--effort", body.effort))
    if body.name:
        args += ["--name", body.name]
    if body.all_ports:
        args.append("--all-ports")
    if not body.subagents:
        args.append("--no-subagents")
    args += _opt(("--subagent-model", body.subagent_model))
    if body.dry_run:
        args.append("--dry-run")
    if body.instructions:
        args += ["--say", "-"]
        return _call(*args, stdin_text=body.instructions)
    return _call(*args)


@router.post("/agents/{agent}/stop")
def stop(agent: AgentName, copy: Optional[CopyLabel] = None,
         user: Optional[PrincipalName] = None,
         caller: Caller = Depends(require("agent:stop"))) -> dict:
    return _call(agent, "stop", *_slot(_owner(caller, user), copy))


@router.post("/agents/{agent}/subagents/{subagent}/stop")
def stop_subagent(agent: AgentName, subagent: SubagentId, copy: Optional[CopyLabel] = None,
                  user: Optional[PrincipalName] = None,
                  caller: Caller = Depends(require("agent:stop"))) -> dict:
    """End one subagent of a live run; the run goes on without it."""
    return _call(agent, "stop-subagent", subagent, *_slot(_owner(caller, user), copy))


@router.post("/agents/{agent}/pause")
def pause(agent: AgentName,
          copy: Optional[CopyLabel] = None,
          caller: Caller = Depends(require("agent:pause"))) -> dict:
    # cmd_pause's success output is plain text, not JSON.
    _call_text(agent, "pause", *_slot(caller.principal, copy))
    return {"agent": agent, "copy": copy,
            "paused": True, "by": caller.principal}


@router.post("/agents/{agent}/resume")
def resume(agent: AgentName,
           copy: Optional[CopyLabel] = None,
           caller: Caller = Depends(require("agent:resume"))) -> dict:
    _call_text(agent, "resume", *_slot(caller.principal, copy))
    return {"agent": agent, "copy": copy,
            "resumed": True, "by": caller.principal}


@router.post("/agents/{agent}/say")
def say(agent: AgentName, body: InboxRequest,
        copy: Optional[CopyLabel] = None,
        caller: Caller = Depends(require("agent:chat"))) -> dict:
    return _call(agent, "say", "-",
                 "--author", caller.principal, "--via", "api",
                 *_slot(caller.principal, copy), stdin_text=body.body)


@router.post("/agents/{agent}/note")
def note(agent: AgentName, body: InboxRequest,
         copy: Optional[CopyLabel] = None,
         caller: Caller = Depends(require("agent:note"))) -> dict:
    return _call(agent, "note", "-",
                 "--author", caller.principal, "--via", "api",
                 *_slot(caller.principal, copy), stdin_text=body.body)


class RenameRequest(BaseModel):
    name: RunName


@router.post("/agents/{agent}/rename")
def rename(agent: AgentName, body: RenameRequest,
           copy: Optional[CopyLabel] = None,
           caller: Caller = Depends(require("agent:start"))) -> dict:
    # Your own runs only: a name is the owner's label for their work.
    return _call(agent, "rename", body.name, *_slot(caller.principal, copy))


class SetModelRequest(BaseModel):
    model: ArgValue


@router.post("/agents/{agent}/set-model")
def set_model(agent: AgentName, body: SetModelRequest,
              copy: Optional[CopyLabel] = None,
              caller: Caller = Depends(require("agent:chat"))) -> dict:
    """Switch the model of a LIVE run at the next turn boundary — same permission
    tier as `say` (agent:chat), arguably more consequential since it changes
    real spend rate, not just steering. Delivered through the SAME inbox
    `say`/`note` already use; the actual allowed-model check happens fresh,
    agent-side, at the moment the switch is applied — this route does not
    pre-validate against the allowed list, matching `start`'s own posture
    of leaving model/cap enforcement to the harness, not the API."""
    return _call(agent, "set-model", body.model,
                 "--author", caller.principal, "--via", "api",
                 *_slot(caller.principal, copy))


@router.post("/agents/{agent}/files")
async def attach_file(agent: AgentName, request: Request, name: UploadName,
                      copy: Optional[CopyLabel] = None,
                      caller: Caller = Depends(require("agent:start"))) -> dict:
    """Body: the file's bytes. A run going now gets it at once (and is told);
    otherwise it waits for the caller's next run of this agent."""
    return await _attach(request, agent, "attach", "-", f"--name={name}",
                         *_slot(caller.principal, copy))


@router.get("/agents/{agent}/files")
def list_files(agent: AgentName, copy: Optional[CopyLabel] = None,
               user: Optional[PrincipalName] = None,
               caller: Caller = Depends(require("agent:read"))) -> dict:
    return _call(agent, "files", *_slot(_owner(caller, user), copy))


# ---- hand this run's output to another agent -------------
# Owner only: it reads the caller's OWN run, so an admin looking at someone's
# dashboard cannot send their output anywhere. The receiver is the caller's own
# main run of the other agent, and sending needs the same permission as
# starting that agent (the files wait for the caller's next run of it).
SendItem = Annotated[str, Field(pattern=r"^(report|output|file):[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")]


class SendBody(BaseModel):
    to: AgentName
    items: list[SendItem] = Field(min_length=1, max_length=50)
    copy: Optional[CopyLabel] = None      # which of the sender's runs the items come from
    to_copy: Optional[CopyLabel] = None   # the receiver's NEXT run (a launch form reserves its label)


@router.get("/agents/{agent}/send-list")
def send_list(agent: AgentName, copy: Optional[CopyLabel] = None,
              caller: Caller = Depends(require("agent:start"))) -> dict:
    """What this run could hand to another agent, plus the model and limits it
    ran with (the quick start defaults to the same)."""
    return _call(agent, "send-list", *_slot(caller.principal, copy))


@router.post("/agents/{agent}/send")
def send_output(agent: AgentName, body: SendBody,
                caller: Caller = Depends(require("agent:start"))) -> dict:
    extra = ["--to-copy", body.to_copy] if body.to_copy else []
    return _call(agent, "send", "--to", body.to, *[f"--item={i}" for i in body.items],
                 *extra, *_slot(caller.principal, body.copy))


@router.delete("/agents/{agent}/files/{fname}")
def remove_file(agent: AgentName, fname: AttachedName, copy: Optional[CopyLabel] = None,
                caller: Caller = Depends(require("agent:start"))) -> dict:
    """Takes back a file still waiting for the next run (a run's own files
    are its record and stay until the 30-day sweep)."""
    return _call(agent, "files", "remove", fname, *_slot(caller.principal, copy))


# ---------------------------------------------------------------------------
# Interrupt, run history + acknowledge, and the live stream. Same discipline as every route above — each is one
# `agenti ... --json` call, no new execution path.
# ---------------------------------------------------------------------------
@router.post("/agents/{agent}/interrupt")
def interrupt(agent: AgentName,
              copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
              caller: Caller = Depends(require("agent:stop"))) -> dict:
    """A faster stop: abort the tool call in flight, then end the run with a
    partial report. Same permission as stop — it is a stronger stop, not a
    new capability. NOT a pause-and-redirect; see cmd_interrupt."""
    return _call(agent, "interrupt", *_slot(_owner(caller, user), copy))


class AcknowledgeRequest(BaseModel):
    run_id: ArgValue


@router.post("/agents/{agent}/acknowledge")
def acknowledge(agent: AgentName, body: AcknowledgeRequest,
                copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
                caller: Caller = Depends(require("agent:note"))) -> dict:
    """Mark a finished run reviewed — the GUI's "mark complete". Recorded
    server-side (acks.jsonl, root-owned), naming who reviewed it — the owner,
    or an admin acting from their dashboard (`user`)."""
    return _call(agent, "acknowledge", body.run_id,
                 "--author", caller.principal, "--via", "api",
                 *_slot(_owner(caller, user), copy))


@router.get("/agents/{agent}/history")
def history(agent: AgentName, n: Count = 50, show_all: bool = False,
            copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
            caller: Caller = Depends(require("agent:read"))) -> list:
    """Every finished run, newest first, with status, why it ended, and who
    reviewed it. `show_all=true` also returns rows hidden (agenti <agent>
    history hide, at the console), annotated with who hid them and when; the
    default view drops them entirely."""
    args = [agent, "history", "-n", str(n), *_slot(_owner(caller, user), copy)]
    if show_all:
        args.append("--all")
    return _call(*args)


STREAM_FINDINGS_N = 5000     # the whole ledger; a run's ledger is tens to hundreds of lines


@router.get("/agents/{agent}/stream")
async def stream(agent: AgentName, request: Request,
                 copy: Optional[CopyLabel] = None, user: Optional[PrincipalName] = None,
                 subagent: Optional[SubagentId] = None,
                 caller: Caller = Depends(require("agent:read"))) -> StreamingResponse:
    # Resolved once, before streaming: every poll below follows this one run.
    # In a worker thread, like every other authd call in an async route.
    poll_args = [*_opt(("--subagent", subagent)), *_slot(await asyncio.to_thread(_owner, caller, user), copy)]

    async def gen() -> AsyncIterator[str]:
        busy = _stream_take(caller.principal)
        if busy:
            yield _sse("ended", {"reason": busy})
            return
        try:
            async for chunk in _agent_feed():
                yield chunk
        finally:
            _stream_give(caller.principal)

    async def _agent_feed() -> AsyncIterator[str]:
        last_snap: dict | None = None
        last_ts = 0.0
        run_id: str | None = None
        t0 = last_auth = time.monotonic()
        yield ": connected\n\n"
        while time.monotonic() - t0 < STREAM_MAX_S:
            if await request.is_disconnected():
                return
            if time.monotonic() - last_auth >= STREAM_REAUTH_S:
                why = await _stream_still_allowed(request, caller, user)
                if why:
                    yield _sse("ended", {"reason": f"this live feed ended: {why}"})
                    return
                last_auth = time.monotonic()
            try:
                # One CLI call a tick: the status object and the findings
                # newer than the last one sent (the whole ledger the first time).
                since = [f"--since={last_ts!r}"] if last_ts else []
                snap_cli = await asyncio.to_thread(run_agenti, agent, "snapshot",
                                                   "-n", str(STREAM_FINDINGS_N), *since, *poll_args)
                if since and isinstance(snap_cli, dict) and isinstance(snap_cli.get("status"), dict) \
                        and (snap_cli["status"].get("live") or {}).get("run_id") != run_id:
                    # A new run truncated the ledger: its entries are all new,
                    # whatever their time says. Ask again for all of them.
                    snap_cli = await asyncio.to_thread(run_agenti, agent, "snapshot",
                                                       "-n", str(STREAM_FINDINGS_N), *poll_args)
            except AgentiError as e:
                yield _sse("error", {"error": e.message})
                return
            snap_cli = snap_cli if isinstance(snap_cli, dict) else {}
            st = snap_cli.get("status") if isinstance(snap_cli.get("status"), dict) else {}
            fx = snap_cli.get("findings") if isinstance(snap_cli.get("findings"), list) else []
            live = st.get("live") or {} if isinstance(st, dict) else {}
            # A new run_id means a fresh run truncated the ledger: tell the
            # client to clear its feed, and re-emit everything from the top.
            if live.get("run_id") != run_id:
                run_id = live.get("run_id")
                last_ts = 0.0
                yield _sse("reset", {"run_id": run_id})
            snap = {k: st.get(k) for k in ("state", "freezer", "target", "last_report")}
            snap["live"] = live
            if snap != last_snap:
                last_snap = snap
                yield _sse("status", snap)
            if isinstance(fx, list):
                for e in fx:
                    ts = float(e.get("ts") or 0)
                    if ts > last_ts:
                        yield _sse("finding", e)
                        last_ts = ts
            yield ": ping\n\n"
            active = isinstance(st, dict) and st.get("state") == "active"
            await asyncio.sleep(STREAM_POLL_S if active else STREAM_IDLE_POLL_S)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})

"""routes_teams.py — web routes for teams: create, start, fan-out controls, the channel, files, consensus, report and the live stream.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

import asyncio
import json
import time
from typing import Annotated, AsyncIterator, Optional
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response as RawResponse, StreamingResponse
from pydantic import BaseModel, Field

from routes_common import (
    AgentName,
    ArgValue,
    AttachedName,
    Count,
    InboxRequest,
    PrincipalName,
    STREAM_IDLE_POLL_S,
    STREAM_MAX_S,
    STREAM_POLL_S,
    STREAM_REAUTH_S,
    TeamName,
    UploadName,
    _attach,
    _call,
    _docx,
    _each,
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
# Multi-agent teams.
#
# Same discipline as every route above: shells to `agenti team ...`, no new
# execution path. Reuses the existing agent:* permissions for operations that
# are the same category of action as their per-agent counterpart — GET routes
# need agent:read, start/stop/pause/resume need the matching agent:<verb>,
# say/note need agent:chat/agent:note. team:manage gates membership changes
# (create/add-agent/remove-agent/delete): structural actions, the same
# distinction a role split draws from agent:start. Teams are private to their
# owner like runs.
# ---------------------------------------------------------------------------
@router.get("/teams")
def list_teams_route(user: Optional[PrincipalName] = None,
                     caller: Caller = Depends(require("agent:read"))) -> dict:
    """The teams one user owns — teams are private like runs."""
    return _call("team", "list", *_slot(_owner(caller, user)))


class CreateTeamRequest(BaseModel):
    name: TeamName
    agents: list[AgentName]
    fixed: bool = False


@router.post("/teams")
def create_team(body: CreateTeamRequest,
                caller: Caller = Depends(require("team:manage"))) -> dict:
    # The caller owns the team they create (the CLI records them as owner).
    args = ["team", "create", body.name, "--agents", ",".join(body.agents),
            *_slot(caller.principal)]
    if body.fixed:
        args.append("--fixed")
    return _call(*args)


@router.get("/teams/{team}")
def show_team(team: TeamName, user: Optional[PrincipalName] = None,
             caller: Caller = Depends(require("agent:read"))) -> dict:
    return _call("team", team, "show", *_slot(_owner(caller, user)))


class TeamStartRequest(BaseModel):
    target: Optional[ArgValue] = None
    # Per-member overrides, keyed by agent name — fills --target <agent>=<value>
    # for that one member regardless of its scope_mode; `target` above is the
    # default applied only to "shared" members with no override of their own.
    overrides: dict[AgentName, ArgValue] = {}
    # Per-member role assignment (the teams-in-the-GUI plan): fills
    # --role <agent>=<text> for that member, which cmd_team_start uses to
    # write each agent's own run-role marker and post the one-time kickoff
    # entry to the shared channel. A member with no role here keeps
    # whatever it already had (cmd_team_start's own fallback) — restarting
    # a team to adjust one agent's role does not erase the others'.
    roles: dict[AgentName, ArgValue] = {}
    # A common default or a model per member (mixed providers are allowed).
    model: Optional[ArgValue] = None
    models: dict[AgentName, ArgValue] = {}
    budget: Optional[Annotated[float, Field(gt=0, lt=1_000_000)]] = None
    turns: Optional[Annotated[int, Field(gt=0, lt=1_000_000)]] = None
    timeout: Optional[Annotated[int, Field(gt=0, lt=10_000_000)]] = None
    window: Optional[Annotated[int, Field(gt=0, lt=10_000_000)]] = None
    dry_run: bool = False


@router.post("/teams/{team}/start")
def start_team(team: TeamName, body: TeamStartRequest,
               caller: Caller = Depends(require("agent:start"))) -> dict:
    # Every member runs in the caller's own slot for this team.
    args = ["team", team, "start", *_slot(caller.principal)]
    args += _opt(("--target", body.target or None))   # an empty one is no target, as for a solo start
    args += _each("--target", (f"{a}={v}" for a, v in body.overrides.items()))
    args += _each("--role", (f"{a}={v}" for a, v in body.roles.items()))
    if body.model:
        args += ["--model", body.model]
    args += _each("--member-model", (f"{a}={m}" for a, m in body.models.items()))
    args += _opt(("--budget", body.budget), ("--turns", body.turns), ("--timeout", body.timeout),
                 ("--window", body.window))
    if body.dry_run:
        args.append("--dry-run")
    return _call(*args)


@router.post("/teams/{team}/stop")
def stop_team(team: TeamName, user: Optional[PrincipalName] = None,
             caller: Caller = Depends(require("agent:stop"))) -> dict:
    return _call("team", team, "stop", *_slot(_owner(caller, user)))


@router.post("/teams/{team}/pause")
def pause_team(team: TeamName,
               caller: Caller = Depends(require("agent:pause"))) -> dict:
    return _call("team", team, "pause", *_slot(caller.principal))


@router.post("/teams/{team}/resume")
def resume_team(team: TeamName,
                caller: Caller = Depends(require("agent:resume"))) -> dict:
    return _call("team", team, "resume", *_slot(caller.principal))


@router.get("/teams/{team}/status")
def status_team(team: TeamName, user: Optional[PrincipalName] = None,
                caller: Caller = Depends(require("agent:read"))) -> dict:
    return _call("team", team, "status", *_slot(_owner(caller, user)))


@router.post("/teams/{team}/say")
def say_team(team: TeamName, body: InboxRequest,
            caller: Caller = Depends(require("agent:chat"))) -> dict:
    return _call("team", team, "say", "-",
                "--author", caller.principal, "--via", "api", *_slot(caller.principal), stdin_text=body.body)


@router.post("/teams/{team}/files")
async def attach_team_file(team: TeamName, request: Request, name: UploadName,
                           caller: Caller = Depends(require("agent:start"))) -> dict:
    """Body: the file's bytes, given to every member of the caller's team."""
    return await _attach(request, "team", team, "attach", "-", f"--name={name}",
                         *_slot(caller.principal))


@router.get("/teams/{team}/files")
def list_team_files(team: TeamName, user: Optional[PrincipalName] = None,
                    caller: Caller = Depends(require("agent:read"))) -> dict:
    return _call("team", team, "files", *_slot(_owner(caller, user)))


@router.delete("/teams/{team}/files/{fname}")
def remove_team_file(team: TeamName, fname: AttachedName,
                     caller: Caller = Depends(require("agent:start"))) -> dict:
    return _call("team", team, "files", "remove", fname, *_slot(caller.principal))


@router.post("/teams/{team}/note")
def note_team(team: TeamName, body: InboxRequest,
             caller: Caller = Depends(require("agent:note"))) -> dict:
    return _call("team", team, "note", "-",
                "--author", caller.principal, "--via", "api", *_slot(caller.principal), stdin_text=body.body)


@router.get("/teams/{team}/inbox")
def inbox_team(team: TeamName, n: Count = 50,
              user: Optional[PrincipalName] = None,
              caller: Caller = Depends(require("agent:read"))) -> list:
    """The one shared transcript — reads channel.jsonl directly, no
    per-member fan-out-then-merge needed, the same reason the CLI verb
    this shells to doesn't need one either."""
    return _call("team", team, "inbox", "-n", str(n), *_slot(_owner(caller, user)))


@router.post("/teams/{team}/acknowledge")
def acknowledge_team(team: TeamName, user: Optional[PrincipalName] = None,
                     caller: Caller = Depends(require("agent:stop"))) -> dict:
    """Close a team project out: stop whatever member is still active (a
    project is not 'done' while something is still running) and record who
    marked it complete — the team-level sibling of the per-agent
    /acknowledge route, at agent:stop's bar rather than agent:note's,
    since unlike a plain note this can actually end a live run."""
    return _call("team", team, "acknowledge",
                 "--author", caller.principal, *_slot(_owner(caller, user)))


@router.get("/teams/{team}/consensus")
def team_consensus_route(team: TeamName,
                         user: Optional[PrincipalName] = None,
                         caller: Caller = Depends(require("agent:read"))) -> dict:
    """Who has voted the project complete, computed by
    agent_runtime.team_consensus() (cmd_team_consensus in shared/agenti) —
    the exact same function an agent's own standby loop uses to decide
    whether to end its run. One implementation, not a second one re-derived
    in the GUI."""
    return _call("team", team, "consensus", *_slot(_owner(caller, user)))


@router.get("/teams/{team}/stream")
async def team_stream(team: TeamName, request: Request,
                      user: Optional[PrincipalName] = None,
                      caller: Caller = Depends(require("agent:read"))) -> StreamingResponse:
    """The team page's live feed — the team-level sibling of /{agent}/stream.

    Same design and same reasons (SSE is a plain GET, so the session cookie and
    require() cover it; the API cannot read org files, so it polls the CLI
    itself, once per open tab, instead of every browser doing it). One event,
    "team", carries the four reads the page paints from — show, status,
    consensus, inbox, all from one `team <t> snapshot` CLI call a tick — and
    is sent only when the combined snapshot CHANGED.
    A member's live counters sit inside status, so a member working away
    changes the snapshot even when nothing is said on the channel."""
    poll_args = _slot(await asyncio.to_thread(_owner, caller, user))

    async def gen() -> AsyncIterator[str]:
        busy = _stream_take(caller.principal)
        if busy:
            yield _sse("ended", {"reason": busy})
            return
        try:
            async for chunk in _team_feed():
                yield chunk
        finally:
            _stream_give(caller.principal)

    async def _team_feed() -> AsyncIterator[str]:
        last: str | None = None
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
                # One CLI call a tick (team snapshot): the record, every
                # member's status, the consensus and the channel.
                snap = await asyncio.to_thread(run_agenti, "team", team, "snapshot", "-n", "200", *poll_args)
            except AgentiError as e:
                yield _sse("error", {"error": e.message})
                return
            status = snap.get("status") if isinstance(snap, dict) else None
            key = json.dumps(snap, sort_keys=True, default=str)
            if key != last:
                last = key
                yield _sse("team", snap)
            yield ": ping\n\n"
            results = status.get("results") if isinstance(status, dict) else None
            active = any(isinstance(r, dict) and r.get("state") == "active" for r in results or [])
            await asyncio.sleep(STREAM_POLL_S if active else STREAM_IDLE_POLL_S)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


def _team_report_md(team: str, caller: Caller, user: Optional[str]) -> str:
    # `team report --json` already answers {team, report_markdown}.
    r = _call("team", team, "report", *_slot(_owner(caller, user)))
    return str(r.get("report_markdown") or "")


@router.get("/teams/{team}/report")
def team_report(team: TeamName, user: Optional[PrincipalName] = None,
                caller: Caller = Depends(require("agent:read"))) -> dict:
    """The team document — the roster, the full channel transcript, and
    each member's own report, assembled deterministically (cmd_team_report
    in shared/agenti — no extra AI call). Same 'report_markdown' shape as
    the per-agent /report route, so the GUI renders both with the same
    AgentiMarkdown.render() call."""
    return {"team": team, "report_markdown": _team_report_md(team, caller, user)}


@router.get("/teams/{team}/report.docx")
def team_report_docx(team: TeamName, user: Optional[PrincipalName] = None,
                     caller: Caller = Depends(require("agent:read"))) -> RawResponse:
    """Same team document as a Word document — mirrors the per-agent
    /report.docx route exactly, same docx.py grammar, same rendering."""
    return _docx(_team_report_md(team, caller, user), f"{team} — project report",
                 f"team-{team}-report.docx")

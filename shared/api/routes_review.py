"""routes_review.py — web routes for what an operator or owner reviews on an agent: its memory and suggestions, tool approvals and pending actions.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

import re
from typing import Annotated, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from routes_common import (
    AgentName,
    ArgValue,
    PrincipalName,
    ReauthRequest,
    _approve,
    _call,
    _context_view,
    _owner,
    _session_for_approval,
)
from rbac import Caller, require

router = APIRouter()


class MemoryRequest(BaseModel):
    text: Optional[str] = Field(default=None, max_length=30000)
    reset: bool = False


@router.get("/agents/{agent}/memory")
def get_memory(agent: AgentName, user: Optional[PrincipalName] = None,
               version: Optional[str] = None,
               caller: Caller = Depends(require("agent:read"))) -> dict:
    """A user's preferences for this agent. Your own, or — for an admin on the
    dashboard ladder — someone else's, read-only."""
    owner = _owner(caller, user)
    who = [f"--agent={agent}", f"--user={owner}"]
    if version is not None:
        return _context_view("memory", who, version)
    out = _context_view("memory", who)
    out["owner"] = owner
    out["editable"] = owner == caller.principal
    return out


@router.post("/agents/{agent}/memory")
def set_memory(agent: AgentName, body: MemoryRequest,
               caller: Caller = Depends(require("agent:start"))) -> dict:
    """Save (or clear) the caller's OWN preferences. There is no `user`:
    nobody edits anyone else's."""
    base = ["admin", "context-memory"]
    who = [f"--agent={agent}", f"--user={caller.principal}",
           f"--by={caller.principal}"]
    if body.reset:
        return _call(*base, "reset", "memory", *who)
    if body.text is None:
        raise HTTPException(status_code=422, detail="'text' or 'reset' is required")
    return _call(*base, "set", "memory", *who, stdin_text=body.text.replace("\r\n", "\n").replace("\r", "\n"))


class ProposalDecision(BaseModel):
    decision: Literal["approve", "dismiss"]


@router.get("/agents/{agent}/memory/proposals")
def list_memory_proposals(agent: AgentName,
                          caller: Caller = Depends(require("agent:start"))) -> dict:
    """Preferences this agent SUGGESTED during the caller's own runs, waiting
    for the caller's yes or no. Only the owner sees or decides them."""
    return _call("admin", "context-memory", "proposals", "memory",
                 f"--agent={agent}", f"--user={caller.principal}",
                 f"--by={caller.principal}")


@router.post("/agents/{agent}/memory/proposals/{proposal_id}")
def decide_memory_proposal(agent: AgentName, proposal_id: str,
                           body: ProposalDecision,
                           caller: Caller = Depends(require("agent:start"))) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", proposal_id):
        raise HTTPException(status_code=422, detail="not a suggestion id")
    return _call("admin", "context-memory", "decide", "memory",
                 f"--agent={agent}", f"--user={caller.principal}",
                 f"--by={caller.principal}", f"--id={proposal_id}", f"--decision={body.decision}")


class ToolApprovalDecision(ReauthRequest):
    slot: ArgValue
    decision: Literal["approve", "deny"]
    # Allowing a program widens what the run may do: the owner's fresh
    # re-proof (decision 6). Declining needs none.


@router.get("/agents/{agent}/tool-approvals")
def list_tool_approvals(agent: AgentName,
                        caller: Caller = Depends(require("agent:chat"))) -> dict:
    """Programs an agent asked to use during the CALLER's own runs and that
    nobody has answered yet. Only the owner sees or decides them: it is their
    run, their call."""
    return _call("admin", "tool-approvals", "pending", f"--agent={agent}", f"--user={caller.principal}")


@router.post("/agents/{agent}/tool-approvals/{approval_id}")
def decide_tool_approval(agent: AgentName, approval_id: str,
                         body: ToolApprovalDecision, request: Request,
                         caller: Caller = Depends(require("agent:chat"))) -> dict:
    """Allow ONE offered program for one run, or decline. The root verb checks
    the admin actually offered it and that it is still in the catalog."""
    if not re.fullmatch(r"[0-9a-f]{64}", approval_id):
        raise HTTPException(status_code=422, detail="not a request id")
    args = ["admin", "tool-approvals", "decide", f"--agent={agent}",
            f"--user={caller.principal}", f"--slot={body.slot}", f"--id={approval_id}",
            f"--decision={body.decision}", f"--by={caller.principal}"]
    if body.decision == "approve" and (body.password or body.totp or body.reauth):
        sid = _session_for_approval(request, caller, "Allowing a program for a run")
        # Only a request still waiting in a run going now: authd would mint a
        # single-use grant first and the root verb refuse it after (live check, run 3).
        rows = _call("admin", "tool-approvals", "pending", f"--agent={agent}",
                     f"--user={caller.principal}").get("requests", [])
        row = next((r for r in rows if isinstance(r, dict) and r.get("id") == approval_id
                    and r.get("slot") == body.slot), None)
        if row is None:
            raise HTTPException(status_code=404,
                                detail=f"No pending request {approval_id!r} in {body.slot} — it may have "
                                       f"been decided already, or its run has ended. Nothing was changed.")
        if not row.get("offered"):
            raise HTTPException(status_code=409,
                                detail=f"{row.get('program')} is not something operators may approve for "
                                       f"this agent right now (an admin has not offered it, or already "
                                       f"enabled it). Ask an admin. Nothing was changed.")
        action = {"op": "tool-approve", "agent": agent, "owner": caller.principal, "slot": body.slot,
                  "request_id": approval_id}
        args.append(f"--grant={_approve(sid, body, action, request)['grant']}")
    return _call(*args)


# ---- exploit agent: per-action approval (invariant 3, carve-out B) ---------- Unlike the tool-approvals offers above, approving one of
# these FIRES a real Metasploit module against a real target the moment it
# is approved — so, unlike agent:chat alone up there, deciding here also
# needs a fresh re-authentication bound to exactly this request (the same
# mechanism admin-sensitive actions use), even though the permission gate
# itself is the ordinary agent:chat every exploit approval already needs,
# not iam:manage. See iam.web_approve_exploit_action.
class ExploitApprovalDecision(ReauthRequest):
    decision: Literal["approve", "reject"]
    options_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]     # of the request the page showed
    reason: Optional[ArgValue] = None   # required to reject, ignored for approve


@router.get("/agents/{agent}/action-pending")
def list_action_pending(agent: AgentName,
                        caller: Caller = Depends(require("agent:chat"))) -> list:
    """Pending action proposals from the CALLER's own plugin-agent runs — each
    with a plain_summary of exactly what approving it would do.
    Only the owner sees or decides them: it is their run, their call."""
    return _call(agent, "action-pending", "--user", caller.principal)


@router.post("/agents/{agent}/action-pending/{request_id}")
def decide_action_pending(agent: AgentName, request_id: str, body: ExploitApprovalDecision,
                         request: Request,
                         caller: Caller = Depends(require("agent:chat"))) -> dict:
    """Approve or reject one pending proposal from the caller's OWN run.
    The grant is bound to this exact request_id AND options_hash: root computes it from
    the module and options, and it must be the one the page showed."""
    if not re.fullmatch(r"[0-9a-f]{8,32}", request_id):
        raise HTTPException(status_code=422, detail="not a request id")
    if body.decision == "reject" and not (body.reason or "").strip():
        raise HTTPException(status_code=422, detail="reason is required to reject a pending action")
    what = ("Approving a live action" if body.decision == "approve"
           else "Rejecting a pending action")
    sid = _session_for_approval(request, caller, what)
    rows = _call(agent, "action-pending", "--user", caller.principal)
    row = next((r for r in rows if isinstance(r, dict) and r.get("request_id") == request_id), None)
    if row is None:
        raise HTTPException(status_code=404,
                            detail=f"No pending request {request_id!r} — it may have already been "
                                   f"decided, timed out, or belongs to a run that is not yours.")
    if row.get("options_hash") != body.options_hash:
        raise HTTPException(status_code=409, detail="This request changed after it was shown to you. Look at it again: "
                                                    "nothing was recorded.")
    action = {"op": f"action-{body.decision}", "agent": agent, "request_id": request_id,
              "options_hash": body.options_hash, "owner": caller.principal}
    g = _approve(sid, body, action, request)
    args = [agent, f"action-{body.decision}", request_id, f"--owner={caller.principal}",
           f"--hash={body.options_hash}", f"--grant={g['grant']}"]
    if body.decision == "reject":
        args += ["--reason", body.reason]
    return _call(*args)

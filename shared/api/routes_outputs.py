"""routes_outputs.py — web routes for the permanent Outputs store: list, download, keep and delete.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response as RawResponse
from pydantic import BaseModel

from routes_common import (
    AgentName,
    CopyLabel,
    PrincipalName,
    ReportFile,
    _call,
    _call_bytes,
    _owner,
    _slot,
)
from rbac import Caller, require

router = APIRouter()


# ---------------------------------------------------------------------------
# The Outputs store. Same discipline as every
# route above — one permission check, one `agenti` call — plus a binary
# download (bytes OUT), documented where it happens below.
# ---------------------------------------------------------------------------


@router.get("/outputs")
def list_outputs(user: Optional[PrincipalName] = None,
                 caller: Caller = Depends(require("agent:read"))) -> dict:
    """One user's kept files plus the two-level quota (decision 8): the
    caller's own, or — down the dashboard ladder — the user named by `user`.
    Kept files are private like runs; there is no organization-wide
    listing."""
    owner = _owner(caller, user)
    view = _call("admin", "outputs-view", "--user", owner)
    return {"owner": owner, "outputs": view.get("outputs") or [],
            **{k: v for k, v in view.items() if k != "outputs"}}


@router.get("/outputs/{principal}/{name}")
def download_output(principal: PrincipalName, name: ReportFile,
                    caller: Caller = Depends(require("agent:read"))) -> RawResponse:
    """Binary-safe by construction: run_agenti_bytes() never decodes a
    success payload as text, unlike every other route here. Ownership
    (own output, or an admin's) is enforced inside iam.py's
    resolve_output_path(), not re-checked here — the same "the CLI enforces
    it, the route just calls it" shape."""
    _owner(caller, principal)   # yours, or allowed down the ladder
    body = _call_bytes("admin", "outputs-cat", "--user", principal,
                       "--by", caller.principal, name)
    return RawResponse(
        content=body, media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{name}"',
                 "Cache-Control": "no-store"})


class PromoteOutputBody(BaseModel):
    file: ReportFile
    copy: Optional[CopyLabel] = None


@router.post("/agents/{agent}/promote-output")
def promote_output_route(agent: AgentName, body: PromoteOutputBody,
                         caller: Caller = Depends(require("output:promote"))) -> dict:
    """Keep one of YOUR OWN run's reports in the permanent Outputs store.
    Never takes ?user=: promotion consumes the owner's quota, so an admin
    viewing someone's dashboard cannot do it for them. The CLI
    re-checks the quota and that the file belongs to this run's owner."""
    return _call(agent, "promote-output", body.file,
                 *_slot(caller.principal, body.copy), "--by", caller.principal)


@router.delete("/outputs/{principal}/{name}")
def delete_output_route(principal: PrincipalName, name: ReportFile,
                        caller: Caller = Depends(require("output:delete"))) -> dict:
    _owner(caller, principal)
    return _call("admin", "outputs-delete", name, 
                "--user", principal, "--by", caller.principal)


class DeleteOutputsBody(BaseModel):
    names: list[ReportFile]


@router.post("/outputs/{principal}/delete")
def delete_outputs_route(principal: PrincipalName, body: DeleteOutputsBody,
                         caller: Caller = Depends(require("output:delete"))) -> dict:
    """Bulk form of delete_output_route. POST-with-a-body rather than
    DELETE-with-a-body, which fetch() and most HTTP clients handle awkwardly.
    iam.py's own delete_outputs() already resolves and deletes each name
    independently, so one bad name in the batch never aborts the rest —
    this route just relays that per-item result list back."""
    if not body.names:
        raise HTTPException(400, "no output names given")
    _owner(caller, principal)
    rows = _call("admin", "outputs-delete", *body.names, 
                "--user", principal, "--by", caller.principal)
    return {"user": principal,
            "results": rows if isinstance(rows, list) else []}

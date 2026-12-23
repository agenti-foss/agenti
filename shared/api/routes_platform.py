"""routes_platform.py — web routes for the dashboard, the agent list, the platform policy, the help pages and the update check.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

from typing import Annotated, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import Field

from routes_common import PrincipalName, _call, _owner
import help_docs
from rbac import Caller, authenticated, require

router = APIRouter()


# What each kind of dashboard view may do. Your own: everything. Someone
# else's (an admin, down the ladder): look, stop a run, mark it complete, and
# manage their kept files — never launch, message, note, pause or switch
# models on their behalf.
DASHBOARD_ACTIONS = {
    "own": ["launch", "chat", "note", "stop", "pause", "resume", "acknowledge",
            "set_model", "outputs_delete"],
    "admin": ["stop", "acknowledge", "outputs_delete"],
}


@router.get("/dashboard")
def dashboard(user: Optional[PrincipalName] = None,
              caller: Caller = Depends(authenticated())) -> dict:
    """One user's whole dashboard in one call: every run they own (live
    status, recent activity, finished history) and their teams. Runs are
    private to the user who launched them: without `user` this is the
    caller's own; with it, the dashboard ladder decides (_owner). Works the
    same with a session or an API key, which is the shape a future MCP tool
    layer reads."""
    target = _owner(caller, user)
    mode = "own" if target == caller.principal else "admin"
    base = {"owner": target, "viewer": caller.principal, "mode": mode,
            "actions": DASHBOARD_ACTIONS[mode]}
    return {**_call("dashboard", "--owner", target), **base}


@router.get("/agents")
def list_agent_types(caller: Caller = Depends(authenticated())) -> dict:
    """The agent catalog: which agents are installed on this box, with their
    title, description, scope kind and programs. Not sensitive, so any
    authenticated caller may read it."""
    return _call("agents")


@router.get("/admin/policy")
def get_policy(caller: Caller = Depends(require("iam:read"))) -> dict:
    """Read-only. Changing a policy is an authorization decision and stays
    behind `set-policy`, which is refused to the API; the GUI shows the exact
    command."""
    return _call("admin", "policy")


# The help pages. Every signed-in user may read them. The one exception to
# "every route shells to the CLI": help_docs.py (stdlib only, world-readable
# Markdown, nothing secret) is called in-process, the same code `agenti docs`
# runs, so the GUI shows exactly what the CLI prints without a sudo and a
# process per request.
DocPage = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")]


def _help(fn, *args) -> dict:
    try:
        return fn(help_docs.load(help_docs.resolve_dir(None)), *args)
    except help_docs.DocsError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/docs")
def docs_list(caller: Caller = Depends(authenticated())) -> dict:
    return _help(help_docs.page_list)


@router.get("/docs/search")
def docs_search(q: Annotated[str, Query(min_length=1, max_length=200)],
                caller: Caller = Depends(authenticated())) -> dict:
    return _help(help_docs.search, q)


@router.get("/docs/{page}")
def docs_show(page: DocPage, caller: Caller = Depends(authenticated())) -> dict:
    return _help(lambda pages, p: help_docs.page_show(help_docs.find(pages, p)), page)


# Opt-in, report-only update check. The CLI verb does the work (and makes NO
# network request unless root switched the `update-check` policy on); this just
# relays it. Nothing is kept here: the policy is read fresh every time, and
# the CLI keeps GitHub's answer a minute itself (update_check.cached_fetch),
# so a double-click cannot hammer GitHub's unauthenticated rate limit. It
# never installs anything.
@router.get("/admin/update-check")
def get_update_check(caller: Caller = Depends(require("iam:read"))) -> dict:
    return _call("admin", "update-check")


# The model price list (price_list.py): its state, and "check now". A check
# downloads only when root switched the `price-update` policy on; the policy
# itself is never set from here.
@router.get("/admin/prices")
def get_prices(caller: Caller = Depends(require("iam:read"))) -> dict:
    return _call("admin", "prices")


@router.post("/admin/prices/update")
def post_prices_update(caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _call("admin", "prices", "--update", timeout=120)

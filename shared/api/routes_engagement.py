"""routes_engagement.py — web routes for the engagement record, its approval and the second-approver flow.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

import hashlib
import json
from typing import Annotated, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import AfterValidator, BaseModel, Field

from routes_common import (
    ArgValue,
    CapabilityName,
    ReauthToken,
    _approve,
    _call,
    _each,
    _no_leading_dash,
    _opt,
    _session_for_approval,
)
from rbac import Caller, require

router = APIRouter()


@router.get("/engagement")
def get_engagement(caller: Caller = Depends(require("agent:read"))) -> dict:
    """THE engagement: client, both scope kinds, validity window,
    data handling, approval status and recent history — the primary read
    for the admin editor. agent:read (not engagement:manage):
    anyone who can see an agent's page should be able to see what it is
    authorized to do, the same level the per-agent view already required."""
    return _call("engagement", "show")


class EngagementSetRequest(BaseModel):
    """A GUI form submits the FULL desired state of both scope kinds every
    time (what-you-see-is-what-you-get for an editor, not an incremental
    merge) — the route always passes --replace-scope for both kinds, so
    an empty list genuinely means "no entries of this kind", not "leave
    it as it was". The CLI itself still supports incremental edits
    (`agenti engagement set --cidr-in ...` alone); this route
    is deliberately the simpler, full-replace shape a form needs."""
    engagement_id: ArgValue
    client: ArgValue
    authorizing_party: ArgValue
    authorizing_title: ArgValue
    valid_from: ArgValue
    valid_until: ArgValue
    cidr_in: list[ArgValue] = []
    cidr_out: list[ArgValue] = []
    domain_in: list[ArgValue] = []
    domain_out: list[ArgValue] = []
    emergency_contact: ArgValue = ""
    notes: ArgValue = ""
    capture_payloads: bool = False
    # Capability names only (engagement_context.CAPABILITY_RE): checked here so
    # a bad value is a 422 before an approval code is spent on it.
    enabled_capabilities: list[CapabilityName] = Field(default_factory=list, max_length=16)
    retention_days: int = 0
    redact: list[ArgValue] = []
    # Operational policy: full-replace like the scope fields above — the
    # Settings dialog always sends its complete current state, and an empty
    # allowed_models clears back to the platform default set
    # (--clear-allowed-models), never "leave it as it was".
    max_turns_ceiling: Optional[int] = None
    max_budget_ceiling: Optional[float] = None
    timeout_ceiling: Optional[int] = None
    allowed_models: list[ArgValue] = []
    model_prices: Optional[dict[ArgValue, tuple[float, float]]] = None
    # A ceiling left blank means "don't touch it" (the number fields above
    # are already None by default) — these are the explicit "revert this
    # ONE ceiling to the platform default" signal, mirroring the CLI's own
    # --clear-max-turns-ceiling/--clear-max-budget-ceiling/--clear-timeout-
    # ceiling, since "blank" already has a different meaning.
    clear_max_turns_ceiling: bool = False
    clear_max_budget_ceiling: bool = False
    clear_timeout_ceiling: bool = False
    # What the admin was editing (the pending change's digest, else the
    # record's, or "none"): the save is refused if it changed meanwhile, so a
    # concurrent save is never silently overwritten. And the second-approver
    # policy they saw — whether this save also approves is part of what they
    # confirmed. Both go into the hashed arguments.
    base_digest: Optional[Annotated[str, Field(pattern=r"^([0-9a-f]{64}|none)$")]] = None
    expect_second_approver: Optional[Literal["on", "off"]] = None
    # The saving admin re-authenticates (audit run 1, F13): the engagement is
    # the legal boundary, so writing it is an admin action like any other.
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


# The capabilities the Settings engagement form has a box for: each is sent as
# enabled or disabled on every save, so unticking one really removes it.
ENGAGEMENT_FORM_CAPABILITIES = ("exploit",)


def _engagement_grant(request: Request, caller: Caller, body, action: dict, cli_hint: str) -> str:
    """A single-use grant for exactly `action`, from the caller re-proving
    themselves (password + 2FA, or a passkey token)."""
    sid = _session_for_approval(request, caller, "This", cli_hint)
    return _approve(sid, body, action, request)["grant"]


@router.post("/engagement")
def set_engagement(body: EngagementSetRequest, request: Request,
                          caller: Caller = Depends(require("engagement:manage"))) -> dict:
    """AUTHOR the engagement — client, authorized scope per kind,
    validity window. A SEPARATE, more powerful action than the approve
    route below: that answers "may a commercial run start against what is
    already on record"; this defines what the record IS.
    engagement:manage is admin-only by default (shared/iam.py's own
    comment on the permission explains why it is not in `operator`).

    Every field is validated by engagement_context.normalize_record
    before anything is written (CIDR/domain format per kind, real ISO
    dates, at least one kind non-empty) and made safe against injection
    via strict typing + length caps, not a character blacklist — this is
    JSON written by the store's own atomic writer, never interpolated
    into generated source the way the retired engagement_gen.py's output
    once was."""
    args = ["engagement", "set",
           "--engagement-id", body.engagement_id, "--client", body.client,
           "--authorizing-party", body.authorizing_party,
           "--authorizing-title", body.authorizing_title,
           "--valid-from", body.valid_from, "--valid-until", body.valid_until,
           "--replace-scope", "cidr", "--replace-scope", "domain"]
    args += (_each("--cidr-in", body.cidr_in) + _each("--cidr-out", body.cidr_out)
             + _each("--domain-in", body.domain_in) + _each("--domain-out", body.domain_out))
    # Every field is sent every time, including "off" and "empty": the store
    # merges, so a field left out keeps its old value. Until 2026-11-06 an
    # unticked exploit or payload box, or a cleared contact, notes or
    # redaction list, was silently kept (found reviewing the engagement flow).
    args += ["--emergency-contact", body.emergency_contact, "--notes", body.notes,
             "--capture-payloads" if body.capture_payloads else "--no-capture-payloads",
             "--retention-days", str(body.retention_days)]
    caps = list(body.enabled_capabilities)
    for c in ENGAGEMENT_FORM_CAPABILITIES:
        args += ["--enable-capability" if c in caps else "--disable-capability", c]
    for c in caps:
        if c not in ENGAGEMENT_FORM_CAPABILITIES:
            args += ["--enable-capability", c]
    args += _each("--redact", body.redact) if body.redact else ["--clear-redact"]
    if body.base_digest:
        args += ["--base-digest", body.base_digest]
    if body.expect_second_approver:
        args += ["--expect-second-approver", body.expect_second_approver]
    for name, clear, value in (("max-turns-ceiling", body.clear_max_turns_ceiling, body.max_turns_ceiling),
                               ("max-budget-ceiling", body.clear_max_budget_ceiling, body.max_budget_ceiling),
                               ("timeout-ceiling", body.clear_timeout_ceiling, body.timeout_ceiling)):
        args += [f"--clear-{name}"] if clear else _opt((f"--{name}", value))
    args += (_each("--allowed-models", body.allowed_models) if body.allowed_models
             else ["--clear-allowed-models"])
    if body.model_prices is not None:
        args.append("--clear-model-prices")
        for model, prices in body.model_prices.items():
            args += ["--model-price", f"{model}={prices[0]},{prices[1]}"]
    # The grant is bound to the SHA-256 of exactly the arguments the CLI will
    # receive after "engagement set" (it hashes them the same way), so an
    # approval for one change can never be spent on another.
    sha = hashlib.sha256(json.dumps(args[2:]).encode()).hexdigest()
    grant = _engagement_grant(request, caller, body, {"op": "engagement-set", "sha256": sha},
                              "sudo agenti engagement set --help")
    # The fields go to root on stdin (NUL-separated), never as arguments: any
    # local account can read a command line (audit run 3, F24).
    return _call("engagement", "set", "--args-stdin", f"--grant={grant}",
                 stdin_text="".join(a + "\0" for a in args[2:]))


class EngagementApproveRequest(BaseModel):
    engagement_id: ArgValue | None = None
    # The digest of the version the approver reviewed (GET /engagement shows
    # it). The approval is refused if the record changed since (F25).
    digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/engagement/approve")
def approve_engagement(body: EngagementApproveRequest, request: Request,
                              caller: Caller = Depends(require("engagement:approve"))) -> dict:
    """Approve the engagement AS IT STANDS — bound to its content
    digest, so editing it again needs a fresh approval. Optionally
    refuses unless the record's own engagement_id matches `engagement_id`
    (the same "you're approving something specific, not whatever happens
    to be there" guard the old per-agent admin-approve route had)."""
    grant = _engagement_grant(request, caller, body, {"op": "engagement-approve", "digest": body.digest},
                              "sudo agenti engagement approve")
    args = ["engagement", "approve", f"--expect-digest={body.digest}", f"--grant={grant}"]
    if body.engagement_id:
        args += ["--engagement-id", body.engagement_id]
    return _call(*args)


# ---------------------------------------------------------------------------
# A change waiting for a second admin (platform policy
# engagement-second-approver). Each decision is its own single-use grant bound
# to the pending change's digest; the store decides, but these routes look
# first, so a request the store would refuse costs nobody a 2FA code.
# ---------------------------------------------------------------------------
class PendingDecision(BaseModel):
    digest: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    engagement_id: ArgValue | None = None
    reason: Optional[Annotated[str, Field(max_length=500), AfterValidator(_no_leading_dash)]] = None
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


def _pending_precheck(caller: Caller, digest: str, decision: str) -> None:
    shown = _call("engagement", "show")
    pending = shown.get("pending") if isinstance(shown, dict) else None
    if not pending:
        raise HTTPException(409, "there is no engagement change waiting for approval any more — reload")
    if pending.get("digest") != digest:
        raise HTTPException(409, "the pending change was replaced after you opened it — reload and "
                                 "review the current version")
    author = pending.get("author")
    if decision == "approve":
        if pending.get("stale"):
            raise HTTPException(409, f"{author}'s change was made against an older version — it must be "
                                     f"saved again, or rejected")
        if shown.get("second_approver") == "on" and author == caller.principal:
            raise HTTPException(403, "you made this change, so another admin approves it "
                                     "(the engagement-second-approver policy is on)")
    if decision == "reject" and author == caller.principal:
        raise HTTPException(403, "you made this change: withdraw it instead")
    if decision == "withdraw" and author != caller.principal:
        raise HTTPException(403, f"only {author}, who made this change, can withdraw it — "
                                 f"another admin rejects it instead")


def _decide_pending(argv: list[str], body: PendingDecision, request: Request, caller: Caller) -> dict:
    """argv = ["engagement", "<decision>-pending", extra...] (literal at each
    route, so test_api_bridge sees the verb)."""
    verb = argv[1]
    _pending_precheck(caller, body.digest, verb.removesuffix("-pending"))
    grant = _engagement_grant(request, caller, body, {"op": f"engagement-{verb}",
                                                      "digest": body.digest},
                              f"sudo agenti engagement {verb}")
    return _call(*argv[:2], f"--expect-digest={body.digest}", f"--grant={grant}", *argv[2:])


@router.post("/engagement/pending/approve")
def approve_pending_engagement(body: PendingDecision, request: Request,
                               caller: Caller = Depends(require("engagement:approve"))) -> dict:
    """Approve the change waiting for a second admin: it becomes the
    engagement, approved, in one step."""
    return _decide_pending(["engagement", "approve-pending",
                            *(["--engagement-id", body.engagement_id] if body.engagement_id else [])],
                           body, request, caller)


@router.post("/engagement/pending/reject")
def reject_pending_engagement(body: PendingDecision, request: Request,
                              caller: Caller = Depends(require("engagement:approve"))) -> dict:
    """Reject another admin's pending change (its author withdraws instead)."""
    return _decide_pending(["engagement", "reject-pending",
                            *(["--reason", body.reason] if body.reason else [])], body, request, caller)


@router.post("/engagement/pending/withdraw")
def withdraw_pending_engagement(body: PendingDecision, request: Request,
                                caller: Caller = Depends(require("engagement:manage"))) -> dict:
    """Withdraw your own pending change."""
    return _decide_pending(["engagement", "withdraw-pending"], body, request, caller)

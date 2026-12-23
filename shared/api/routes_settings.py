"""routes_settings.py — web routes for Settings: per-agent scope, tools and controls, the instruction files, AI providers and keys, the vault, the agent builder and the program catalog.

One of the routes_*.py modules main.py includes; the helpers they share are in
routes_common.py."""
from __future__ import annotations

import json
from typing import Annotated, Literal, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from routes_common import (
    AgentName,
    ArgValue,
    ExistingPassphrase,
    Passphrase,
    ReauthRequest,
    ReauthToken,
    _VERSION_RE,
    _approve,
    _browser_session,
    _call,
    _context_view,
    _each,
    _session_for_approval,
    _slot,
)
import iam
from rbac import Caller, require

router = APIRouter()


# ---- per-agent scope: a NARROWING of the engagement ------------------------
# Admin only (iam:read / iam:manage). The CLI/store re-check that every entry
# lies inside the engagement's own scope.
class AgentScopeRequest(ReauthRequest):
    in_scope: list[ArgValue] = []      # empty = no narrowing (inherit the engagement's)
    out_of_scope: list[ArgValue] = []
    # The re-proof (password + 2FA, or a passkey token) comes only when the
    # first save was refused with grant-required: a widening (decision 6).


@router.get("/admin/agent-scope/{scope_agent}")
def get_agent_scope(scope_agent: AgentName,
                    caller: Caller = Depends(require("iam:read"))) -> dict:
    """The engagement's scope, this agent's own narrowing of it, and the overlap
    a run is actually held to."""
    return _call(scope_agent, "agent-scope", "show")


@router.post("/admin/agent-scope/{scope_agent}")
def set_agent_scope(scope_agent: AgentName, body: AgentScopeRequest, request: Request,
                    caller: Caller = Depends(require("iam:manage"))) -> dict:
    """A narrowing saves at once. A widening is refused by root with
    grant-required; the page then asks for a fresh re-proof and sends it here,
    and the grant is bound to these exact lists (decision 6, audit run 3 F57)."""
    args = [scope_agent, "agent-scope", "set"]
    args += _each("--in", body.in_scope) + _each("--out", body.out_of_scope)
    args += ["--by", caller.principal, "--via", "api"]
    if body.password or body.totp or body.reauth:
        sid = _session_for_approval(request, caller, "Widening an agent's scope")
        kind = _call(scope_agent, "agent-scope", "show").get("scope_kind", "")
        action = iam.ga.agent_scope(scope_agent, kind, iam.ga.agent_scope_digest(body.in_scope, body.out_of_scope),
                                    iam.ORG_RESOURCE)
        args.append(f"--grant={_approve(sid, body, action, request)['grant']}")
    return _call(*args)


# ---- the tool allow-list override -------
# Global admin only, same gate as agent-scope above: iam:read to see it,
# iam:manage to change it. No extra re-authentication, unlike the instruction
# files — what keeps this safe is not a password prompt but the CLOSED
# catalog an admin can only pick FROM (shared/tool-catalog.json, reviewed
# ahead of time), never type into. An "add" naming anything outside it is
# refused by shared/tool_catalog.py before a byte is written.
class ToolSettingsRequest(BaseModel):
    enable: list[ArgValue] = []
    disable: list[ArgValue] = []
    approvable: list[ArgValue] = []     # catalog programs an operator may approve for one run


@router.get("/admin/tool-settings/{scope_agent}")
def get_tool_settings(scope_agent: AgentName,
                      caller: Caller = Depends(require("iam:read"))) -> dict:
    """This agent's own baseline allow-list, the admin's override, the
    effective result, and the reviewed catalog of programs that may be
    added — everything Settings → Agents needs to draw the checklist."""
    return _call(scope_agent, "tool-settings", "show")


@router.post("/admin/tool-settings/{scope_agent}")
def set_tool_settings(scope_agent: AgentName, body: ToolSettingsRequest,
                      caller: Caller = Depends(require("iam:manage"))) -> dict:
    args = [scope_agent, "tool-settings", "set"]
    args += (_each("--enable", body.enable) + _each("--disable", body.disable)
             + _each("--approvable", body.approvable))
    args += ["--by", caller.principal, "--via", "api"]
    return _call(*args)


@router.get("/admin/agent-controls/{scope_agent}")
def get_agent_controls(scope_agent: AgentName,
                       caller: Caller = Depends(require("iam:read"))) -> dict:
    """Everything that controls or restricts one agent, plus the live-vs-declared
    drift check. Admin only."""
    return _call(scope_agent, "controls")


# ---- instruction files (shared/context_store.py) ----------------------------
# system-prompt / skills / platform-skills / the organization policy file:
# admin only. Every save, reset or revert needs a
# fresh re-authentication (an 'edit-context' approval grant bound to the file,
# the change and the SHA-256 of the exact text); the root verb re-checks the
# approver's authority. memory.md (one user's preferences) is the exception:
# the owner edits their own with just their session, an admin on the dashboard
# ladder may read it but never change it.
_CONTEXT_KINDS = ("system-prompt", "skills", "platform-skills")


class ContextEditRequest(BaseModel):
    change: Literal["set", "reset", "revert"] = "set"
    text: Optional[str] = Field(default=None, max_length=30000)
    version: Optional[str] = Field(default=None, pattern=_VERSION_RE)
    agent: Optional[AgentName] = None            # system-prompt and skills only
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


def _context_who(kind: str, agent: Optional[str]) -> list[str]:
    """The CLI's `--agent=` for an agent's own file; platform skills have none."""
    if kind == "platform-skills":
        return []
    if not agent:
        raise HTTPException(status_code=422, detail="'agent' is required for this file")
    return [f"--agent={agent}"]


def _context_edit(request: Request, caller: "Caller", body: ContextEditRequest, *,
                  kind: str, agent: Optional[str] = None) -> dict:
    sid = _browser_session(request, caller, "editing instructions needs a signed-in browser session: "
                           "the approving admin re-authenticates. Use the CLI (sudo agenti admin "
                           "context ...) with an API key.")
    who = [f"--agent={agent}"] if agent else []
    action = {"op": "edit-context", "kind": kind, "change": body.change}
    if agent:
        action["agent"] = agent
    text = None
    if body.change == "set":
        if body.text is None:
            raise HTTPException(status_code=422, detail="'text' is required to save")
        text = body.text.replace("\r\n", "\n").replace("\r", "\n")    # as context_store stores it
        action["sha256"] = iam.context_text_sha256(text)
    elif body.change == "revert":
        if not body.version:
            raise HTTPException(status_code=422, detail="'version' is required to revert")
        action["version"] = body.version
    g = _approve(sid, body, action, request)
    args = ["admin", "context-web", body.change, kind, *who, f"--grant={g['grant']}"]
    if body.change == "revert":
        args.append(f"--version={body.version}")
    return {**_call(*args, stdin_text=text), "approved_by": g["approved_by"]}


@router.get("/admin/context/{ctx_kind}")
def get_context(ctx_kind: Literal["system-prompt", "skills", "platform-skills"],
                agent: Optional[AgentName] = None, version: Optional[str] = None,
                caller: Caller = Depends(require("iam:read"))) -> dict:
    return _context_view(ctx_kind, _context_who(ctx_kind, agent), version)


@router.post("/admin/context/{ctx_kind}")
def edit_context(ctx_kind: Literal["system-prompt", "skills", "platform-skills"],
                 body: ContextEditRequest, request: Request,
                 caller: Caller = Depends(require("iam:manage"))) -> dict:
    who = _context_who(ctx_kind, body.agent)
    return _context_edit(request, caller, body, kind=ctx_kind, agent=body.agent if who else None)


@router.get("/context/org")
def get_org_context(version: Optional[str] = None,
                    caller: Caller = Depends(require("iam:read"))) -> dict:
    return _context_view("org", [], version)


@router.post("/context/org")
def edit_org_context(body: ContextEditRequest, request: Request,
                     caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _context_edit(request, caller, body, kind="org")


# ---- building an agent from the GUI (shared/agent_builder.py) ----------------
# Global admins only. A built agent is data: a fixed stub that runs
# shared/recon_runner.py, a manifest naming reviewed recon programs, and its
# system prompt. Creating and removing one needs a fresh
# re-authentication; the create approval is bound to the SHA-256 of the exact
# normalized spec, which the root CLI recomputes before it builds anything.
# The kind is checked by the builder against its own KINDS (the one list); this
# only keeps the value tidy on the way in. Left out, it means "recon", as it
# always did. Without the field here the model would silently DROP it, and a
# file-analysis spec would be built as a recon agent.
AgentKind = Annotated[str, Field(pattern=r"^[a-z]{3,20}$")]


class AgentSpec(BaseModel):
    kind: AgentKind = "recon"
    name: AgentName
    title: str = Field(max_length=200)
    description: str = Field(max_length=1000)
    programs: list[str] = Field(min_length=1, max_length=60)
    # Programs whose option checks are off (a recon agent's; the builder decides).
    unchecked: list[str] = Field(default_factory=list, max_length=60)
    system_prompt: str = Field(max_length=30000)


class AgentBuildRequest(BaseModel):
    spec: AgentSpec
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


def _spec_json(spec: BaseModel, **dump: bool) -> str:
    return json.dumps(spec.model_dump(**dump), ensure_ascii=False)


@router.get("/models")
def list_provider_models(provider: Literal["anthropic", "openai", "local"] = "anthropic",
                         agent: Optional[AgentName] = None, status: bool = False, all: bool = False,
                         caller: Caller = Depends(require("agent:read"))) -> dict:
    """The provider's models as a menu (readable names, main / "More
    models", effort levels, whether a price is known), within the allowed
    list; ?all=true lists every agent-capable model the key can use, for
    Settings → Engagement's checkboxes."""
    args = ["models", "--provider", provider, *_slot(caller.principal)]
    if agent:
        args += ["--agent", agent]
    if status:
        args.append("--status")
    if all:
        args.append("--all")
    return _call(*args)


class ApiKeyRequest(BaseModel):
    provider: Literal["anthropic", "openai", "local"] = "anthropic"
    key: Annotated[str, Field(max_length=512, pattern=r"^\S*$")] = ""
    base_url: Annotated[str, Field(max_length=512)] = ""
    # The first key on a box with no TPM and no vault: the key passphrase that
    # seals it (dashboard keys.needs_passphrase). Never stored here.
    passphrase: Optional[Passphrase] = None
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/api-key")
def set_api_key(body: ApiKeyRequest, request: Request,
                caller: Caller = Depends(require("iam:manage"))) -> dict:
    """Settings → AI providers: one provider's key (and, for a self-hosted
    model, its address) in the shared tier. Behind a fresh admin re-authentication bound to the key's
    SHA-256; the key goes to root as the request BODY on stdin, never an
    argument, and is never sent back."""
    sid = _session_for_approval(request, caller, "Saving the API key", "sudo agenti setup")
    import model_registry
    if body.provider != "local" and (not body.key or body.base_url):
        raise HTTPException(400, "A cloud provider needs a key and uses its fixed provider address.")
    if body.provider == "local":
        try:
            model_registry.validate_base_url(body.base_url)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
    sha = model_registry.secret_digest(body.provider, body.key, body.base_url)
    g = _approve(sid, body, {"op": "set-api-key", "sha256": sha}, request)
    extra = ["--with-passphrase"] if body.passphrase else []
    return _call("admin", "set-api-key", f"--provider={body.provider}", f"--base-url={body.base_url}",
                 f"--grant={g['grant']}", *extra,
                 stdin_text=body.key + "\n" + (body.passphrase + "\n" if body.passphrase else ""))


class KeysPassphraseRequest(BaseModel):
    passphrase: Passphrase
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


def _with_passphrase(argv: list[str], body, request: Request, caller: Caller, what: str, cli: str,
                     action: dict, timeout: float) -> dict:
    """Behind a fresh admin re-authentication; the passphrase goes to root as
    the request BODY on stdin, never an argument, so it is in no command line
    and no log, and nothing stores it."""
    sid = _session_for_approval(request, caller, what, cli)
    g = _approve(sid, body, action, request)
    return _call(*argv, f"--grant={g['grant']}", stdin_text=body.passphrase + "\n", timeout=timeout)


def _keys_action(verb: str, body: KeysPassphraseRequest, request: Request, caller: Caller, what: str) -> dict:
    """Settings → Platform → API key encryption."""
    return _with_passphrase(["keys", verb], body, request, caller, what, f"sudo agenti keys {verb}",
                            {"op": f"keys-{verb}"}, timeout=60)


@router.post("/admin/keys/unlock")
def keys_unlock(body: KeysPassphraseRequest, request: Request,
                caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _keys_action("unlock", body, request, caller, "Unlocking the API keys")


@router.post("/admin/keys/seal")
def keys_seal(body: KeysPassphraseRequest, request: Request,
              caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _keys_action("seal", body, request, caller, "Encrypting the API keys")


class VaultEnableRequest(BaseModel):
    size: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,3}G$")] = "8G"
    passphrase: Passphrase
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/vault/enable")
def vault_enable(body: VaultEnableRequest, request: Request,
                 caller: Caller = Depends(require("iam:manage"))) -> dict:
    """Settings → Platform → Vault → Turn on, the grant bound to the container
    size. Lock, disable and passphrase changes stay at the host's
    terminal. Allocating, formatting and copying the data in takes minutes."""
    return _with_passphrase(["vault", "enable", f"--size={body.size}"], body, request, caller,
                            "Turning the vault on", "sudo agenti vault enable",
                            {"op": "vault-enable", "size": body.size}, timeout=1800)


class VaultUnlockRequest(BaseModel):
    passphrase: ExistingPassphrase
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/vault/unlock")
def vault_unlock(body: VaultUnlockRequest, request: Request,
                 caller: Caller = Depends(require("iam:manage"))) -> dict:
    """The "vault is locked" banner's button and Settings → Platform → Vault,
    after a restart. A wrong passphrase answers with the code vault-passphrase."""
    return _with_passphrase(["vault", "unlock"], body, request, caller,
                            "Unlocking the vault", "sudo agenti vault unlock",
                            {"op": "vault-unlock"}, timeout=180)


def _agent_build(*args: str, stdin_text: Optional[str] = None, timeout: float = 30) -> dict:
    return _call("admin", "agent-build", *args, stdin_text=stdin_text, timeout=timeout)


def _agent_change(body, request: Request, caller: Caller, what: str, text: str,
                  check: str, op: str, apply: str, timeout: float) -> dict:
    """Check the spec, have the caller approve exactly what the builder
    normalized (its name and SHA-256, recomputed by root), then apply it."""
    sid = _session_for_approval(request, caller, what, "sudo agenti admin agent-build")
    checked = _agent_build(check, stdin_text=text)
    action = {"op": op, "name": checked["spec"]["name"], "sha256": checked["sha256"]}
    g = _approve(sid, body, action, request)
    return _agent_build(apply, f"--grant={g['grant']}", stdin_text=text, timeout=timeout)


@router.get("/admin/agent-builder/catalog")
def agent_builder_catalog(caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _agent_build("tools")


@router.post("/admin/agent-builder/check")
def agent_builder_check(spec: AgentSpec, caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _agent_build("check", stdin_text=_spec_json(spec))


@router.post("/admin/agent-builder/create")
def agent_builder_create(body: AgentBuildRequest, request: Request,
                         caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _agent_change(body, request, caller, "Building an agent", _spec_json(body.spec),
                         "check", "build-agent", "create", timeout=180)


class AgentEditSpec(BaseModel):
    # Optional: an agent's kind is fixed when it is built, so an edit that
    # omits it keeps the agent's own (the builder refuses a different one).
    kind: Optional[AgentKind] = None
    name: AgentName
    title: str = Field(max_length=200)
    description: str = Field(max_length=1000)
    programs: list[str] = Field(min_length=1, max_length=60)
    unchecked: list[str] = Field(default_factory=list, max_length=60)


class AgentEditRequest(BaseModel):
    spec: AgentEditSpec
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


@router.post("/admin/agent-builder/check-update")
def agent_builder_check_update(spec: AgentEditSpec, caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _agent_build("check-update", stdin_text=_spec_json(spec, exclude_none=True))


@router.post("/admin/agent-builder/update")
def agent_builder_update(body: AgentEditRequest, request: Request,
                         caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _agent_change(body, request, caller, "Editing an agent", _spec_json(body.spec, exclude_none=True),
                         "check-update", "update-agent", "update", timeout=120)


@router.get("/admin/agent-builder/{built_name}/remove-preview")
def agent_builder_remove_preview(built_name: AgentName,
                                 caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _agent_build("preview", built_name)


@router.post("/admin/agent-builder/{built_name}/remove")
def agent_builder_remove(built_name: AgentName, body: ReauthRequest, request: Request,
                         caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Removing an agent", "sudo agenti admin agent-build")
    preview = _agent_build("preview", built_name)
    if preview.get("blocked"):
        raise HTTPException(status_code=409, detail=f"Can't remove it yet: {preview['blocked']}.")
    action = {"op": "remove-agent", "name": built_name}
    g = _approve(sid, body, action, request)
    return _agent_build("remove", built_name, f"--grant={g['grant']}", timeout=180)


# ---- the command-line program catalog (shared/catalog_admin.py) -------------
# Which programs an admin can switch on for a shell-running agent. Global
# admins only; add/update/remove need a fresh re-authentication bound to the
# exact entry. Adding offers a program — it does not give any agent it.
class CatalogEntry(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    group: str = Field(default="other", max_length=24)
    purpose: str = Field(max_length=300)
    extra_denied: list[str] = Field(default_factory=list, max_length=20)


class CatalogEditRequest(BaseModel):
    entry: CatalogEntry
    password: Optional[ArgValue] = None
    totp: Optional[ArgValue] = None
    reauth: Optional[ReauthToken] = None


def _catalog_call(*args: str, stdin_text: Optional[str] = None) -> dict:
    return _call("admin", "catalog", *args, stdin_text=stdin_text, timeout=30)


@router.post("/admin/catalog/check")
def catalog_check(entry: CatalogEntry, caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _catalog_call("check", stdin_text=json.dumps(entry.model_dump(), ensure_ascii=False))


@router.post("/admin/catalog/check-update")
def catalog_check_update(entry: CatalogEntry, caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _catalog_call("check-update", stdin_text=json.dumps(entry.model_dump(), ensure_ascii=False))


def _catalog_change(change: str, body: CatalogEditRequest, request: Request, caller: "Caller") -> dict:
    sid = _session_for_approval(request, caller, "Changing the program catalog")
    text = _spec_json(body.entry)
    checked = _catalog_call("check" if change == "add" else "check-update", stdin_text=text)
    action = {"op": "edit-catalog", "name": checked["entry"]["name"], "change": change,
              "sha256": checked["sha256"]}
    g = _approve(sid, body, action, request)
    return _catalog_call(change, f"--grant={g['grant']}", stdin_text=text)


@router.post("/admin/catalog/add")
def catalog_add(body: CatalogEditRequest, request: Request,
                caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _catalog_change("add", body, request, caller)


@router.post("/admin/catalog/update")
def catalog_update(body: CatalogEditRequest, request: Request,
                   caller: Caller = Depends(require("iam:manage"))) -> dict:
    return _catalog_change("update", body, request, caller)


@router.post("/admin/catalog/{program}/remove")
def catalog_remove(program: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")],
                   body: ReauthRequest, request: Request,
                   caller: Caller = Depends(require("iam:manage"))) -> dict:
    sid = _session_for_approval(request, caller, "Changing the program catalog")
    action = {"op": "edit-catalog", "name": program, "change": "remove"}
    g = _approve(sid, body, action, request)
    return _catalog_call("remove", program, f"--grant={g['grant']}")

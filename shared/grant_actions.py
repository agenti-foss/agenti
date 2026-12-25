"""
grant_actions.py — the exact shape of every action an approval grant is bound to.

A web admin action runs in two halves. agenti-authd re-verifies the admin's
credentials and mints a single-use grant bound to the SHA-256 of an action dict
(iam.action_hash). The root CLI then rebuilds that dict from its own arguments
and spends the grant: if the API changed one field in between, the hashes differ
and the grant is refused (invariant 9). The two halves used to build the same
dict in two places, so a field added to one and not the other broke the hash
silently. Each shape is built here, once, and both halves call it.

Nothing is validated here: authd checks the fields before it builds, the CLI's
own parser checks them before it does. This only fixes WHICH keys make the
action, so the bytes that are hashed cannot drift. Stdlib only; `resource` is
always passed in (iam.ORG_RESOURCE), so this file imports nothing.
tests/test_grant_actions.py pins every shape against a literal dict.
"""
from __future__ import annotations


def bind(principal: str, role: str, resource: str) -> dict:
    return {"op": "bind", "principal": principal, "role": role, "resource": resource}


def create_user(principal: str, kind: str, role: str, resource: str) -> dict:
    return {"op": "create-user", "principal": principal, "kind": kind, "role": role, "resource": resource}


def reset_password(principal: str, resource: str, mode: str, new_password: str | None = None) -> dict:
    """mode 'link' carries no password at all; 'direct' is bound to the exact one."""
    action = {"op": "reset-password", "principal": principal, "resource": resource, "mode": mode}
    if mode == "direct":
        action["new_password"] = new_password
    return action


def reset_mfa(principal: str, resource: str) -> dict:
    return {"op": "reset-mfa", "principal": principal, "resource": resource}


def rename_principal(principal: str, new_name: str, resource: str) -> dict:
    return {"op": "rename-principal", "principal": principal, "new_name": new_name, "resource": resource}


def principal_op(op: str, principal: str, resource: str) -> dict:
    """delete-principal, disable-principal, enable-principal, enrolment-link."""
    return {"op": op, "principal": principal, "resource": resource}


def engagement(op: str, bound: str, resource: str) -> dict:
    """A set is bound to the SHA-256 of the change; an approval, rejection or
    withdrawal to the digest of the version the admin reviewed."""
    return {"op": op, ("sha256" if op == "engagement-set" else "digest"): bound, "resource": resource}


def edit_catalog(name: str, change: str, resource: str, sha256: str | None = None) -> dict:
    action = {"op": "edit-catalog", "name": name, "change": change, "resource": resource}
    if change != "remove":
        action["sha256"] = sha256
    return action


def agent_op(op: str, name: str, resource: str, sha256: str | None = None) -> dict:
    """build-agent, update-agent (bound to the spec's SHA-256) or remove-agent."""
    action = {"op": op, "name": name, "resource": resource}
    if op in ("build-agent", "update-agent"):
        action["sha256"] = sha256
    return action


def edit_context(kind: str, change: str, resource: str, agent: str | None = None,
                 sha256: str | None = None, version: str | None = None) -> dict:
    """`agent` names the file's agent for the per-agent kinds; `sha256` is the
    exact text of a save, `version` the saved version a revert returns to."""
    action = {"op": "edit-context", "kind": kind, "change": change, "resource": resource}
    if kind not in ("platform-skills", "org"):
        action["agent"] = agent or ""
    if change == "set":
        action["sha256"] = sha256
    elif change == "revert":
        action["version"] = version
    return action


def action_decision(op: str, agent: str, request_id: str, options_hash: str, owner: str, resource: str) -> dict:
    """action-approve or action-reject: bound to the pending request, the exact
    options it was proposed with, and the run's owner."""
    return {"op": op, "agent": agent, "request_id": request_id, "options_hash": options_hash,
            "owner": owner, "resource": resource}


def agent_scope_digest(in_scope, out_of_scope) -> str:
    """The SHA-256 a widening agent-scope grant is bound to: the exact lists,
    in the order given (audit run 3, F57)."""
    import hashlib
    import json
    return hashlib.sha256(json.dumps({"in": list(in_scope), "out": list(out_of_scope)},
                                     separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def agent_scope(agent: str, scope_kind: str, sha256: str, resource: str) -> dict:
    """A web save that widens an agent's own scope (decision 6)."""
    return {"op": "agent-scope-set", "agent": agent, "scope_kind": scope_kind, "sha256": sha256,
            "resource": resource}


def tool_approve(agent: str, owner: str, slot: str, request_id: str, resource: str) -> dict:
    """An operator allowing one offered program for one of their runs (decision 6)."""
    return {"op": "tool-approve", "agent": agent, "owner": owner, "slot": slot, "request_id": request_id,
            "resource": resource}


def vault_enable(size: str, resource: str) -> dict:
    return {"op": "vault-enable", "size": size, "resource": resource}


def vault_unlock(resource: str) -> dict:
    return {"op": "vault-unlock", "resource": resource}


def keys_op(op: str, resource: str) -> dict:
    """keys-unlock or keys-seal."""
    return {"op": op, "resource": resource}


def set_api_key(sha256: str, resource: str) -> dict:
    return {"op": "set-api-key", "sha256": sha256, "resource": resource}

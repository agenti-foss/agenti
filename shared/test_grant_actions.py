#!/usr/bin/env python3
"""test_grant_actions.py — shared/grant_actions.py and the two halves that use it.

Every approval grant is bound to the SHA-256 of an action dict (iam.action_hash).
authd builds the dict when it mints the grant; the root CLI rebuilds it to spend
it. The expected dicts below are LITERALS, written out as the two halves built
them before there was one builder, so a change to a shape (and therefore to the
bytes hashed) shows up here as a failure, not as a grant that is quietly refused
on a live box.

    python3 shared/test_grant_actions.py
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import authd  # noqa: E402
import grant_actions as ga  # noqa: E402
import iam  # noqa: E402

PASS = FAIL = 0


def check(label, got, want):
    global PASS, FAIL
    ok = got == want
    PASS += ok
    FAIL += not ok
    print(f"  [{'OK' if ok else 'FAIL'}] {label}" + ("" if ok else f"\n         got  {got!r}\n         want {want!r}"))


R = iam.ORG_RESOURCE
H64, H16 = "a" * 64, "0123456789abcdef"
# (label, what the builder returns, the literal dict the old code built)
SHAPES = [
    ("bind", ga.bind("bob", "admin", R), {"op": "bind", "principal": "bob", "role": "admin", "resource": R}),
    ("create-user", ga.create_user("bob", "user", "operator", R),
     {"op": "create-user", "principal": "bob", "kind": "user", "role": "operator", "resource": R}),
    ("reset-password direct", ga.reset_password("bob", R, "direct", "N3w-Passw0rd!"),
     {"op": "reset-password", "principal": "bob", "resource": R, "mode": "direct", "new_password": "N3w-Passw0rd!"}),
    ("reset-password link", ga.reset_password("bob", R, "link"),
     {"op": "reset-password", "principal": "bob", "resource": R, "mode": "link"}),
    ("reset-mfa", ga.reset_mfa("bob", R), {"op": "reset-mfa", "principal": "bob", "resource": R}),
    ("rename-principal", ga.rename_principal("bob", "carol", R),
     {"op": "rename-principal", "principal": "bob", "new_name": "carol", "resource": R}),
    ("delete-principal", ga.principal_op("delete-principal", "bob", R),
     {"op": "delete-principal", "principal": "bob", "resource": R}),
    ("disable-principal", ga.principal_op("disable-principal", "bob", R),
     {"op": "disable-principal", "principal": "bob", "resource": R}),
    ("enable-principal", ga.principal_op("enable-principal", "bob", R),
     {"op": "enable-principal", "principal": "bob", "resource": R}),
    ("engagement-set", ga.engagement("engagement-set", H64, R), {"op": "engagement-set", "sha256": H64, "resource": R}),
    ("engagement-approve", ga.engagement("engagement-approve", H64, R),
     {"op": "engagement-approve", "digest": H64, "resource": R}),
    ("engagement-reject-pending", ga.engagement("engagement-reject-pending", H64, R),
     {"op": "engagement-reject-pending", "digest": H64, "resource": R}),
    ("edit-catalog add", ga.edit_catalog("nmap", "add", R, H64),
     {"op": "edit-catalog", "name": "nmap", "change": "add", "resource": R, "sha256": H64}),
    ("edit-catalog remove", ga.edit_catalog("nmap", "remove", R),
     {"op": "edit-catalog", "name": "nmap", "change": "remove", "resource": R}),
    ("build-agent", ga.agent_op("build-agent", "webcheck", R, H64),
     {"op": "build-agent", "name": "webcheck", "resource": R, "sha256": H64}),
    ("update-agent", ga.agent_op("update-agent", "webcheck", R, H64),
     {"op": "update-agent", "name": "webcheck", "resource": R, "sha256": H64}),
    ("remove-agent", ga.agent_op("remove-agent", "webcheck", R), {"op": "remove-agent", "name": "webcheck", "resource": R}),
    ("edit-context set", ga.edit_context("system-prompt", "set", R, agent="enum", sha256=H64),
     {"op": "edit-context", "kind": "system-prompt", "change": "set", "resource": R, "agent": "enum", "sha256": H64}),
    ("edit-context reset", ga.edit_context("skills", "reset", R, agent="enum"),
     {"op": "edit-context", "kind": "skills", "change": "reset", "resource": R, "agent": "enum"}),
    ("edit-context revert (org)", ga.edit_context("org", "revert", R, version="1700000000-0123456789ab"),
     {"op": "edit-context", "kind": "org", "change": "revert", "resource": R, "version": "1700000000-0123456789ab"}),
    ("action-approve", ga.action_decision("action-approve", "exploit", H16, H64, "alice", R),
     {"op": "action-approve", "agent": "exploit", "request_id": H16, "options_hash": H64, "owner": "alice", "resource": R}),
    ("vault-enable", ga.vault_enable("8G", R), {"op": "vault-enable", "size": "8G", "resource": R}),
    ("vault-unlock", ga.vault_unlock(R), {"op": "vault-unlock", "resource": R}),
    ("keys-unlock", ga.keys_op("keys-unlock", R), {"op": "keys-unlock", "resource": R}),
    ("set-api-key", ga.set_api_key(H64, R), {"op": "set-api-key", "sha256": H64, "resource": R}),
    ("agent-scope-set (decision 6)", ga.agent_scope("enum", "cidr", H64, R),
     {"op": "agent-scope-set", "agent": "enum", "scope_kind": "cidr", "sha256": H64, "resource": R}),
    ("tool-approve (decision 6)", ga.tool_approve("enum", "alice", "alice.run-0123abcd", "0123456789abcdef" * 4, R),
     {"op": "tool-approve", "agent": "enum", "owner": "alice", "slot": "alice.run-0123abcd",
      "request_id": "0123456789abcdef" * 4, "resource": R}),
]
check("the agent-scope digest covers both lists and their order",
      len({ga.agent_scope_digest(["10.0.0.0/24"], []), ga.agent_scope_digest([], ["10.0.0.0/24"]),
           ga.agent_scope_digest(["a", "b"], []), ga.agent_scope_digest(["b", "a"], [])}), 4)

print("each shape is the dict the old code built (so the hash is the same)")
for label, got, want in SHAPES:
    check(f"{label}", got, want)
    check(f"{label}: same hash", iam.action_hash(got), iam.action_hash(want))

print("authd mints a grant for the same dict the CLI rebuilds")
for label, _got, want in SHAPES:
    try:
        clean = authd.Service._validate_action({"action": dict(want)})
    except Exception as e:                      # noqa: BLE001
        clean = f"{type(e).__name__}: {e}"
    check(f"{label}: authd validates it to the same dict", clean, want)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

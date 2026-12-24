"""
agent_contract.py — the declarative manifest each agent provides.

The platform has two halves: a reusable *harness* (agent_runtime.py — the
plumbing identical across agents) and a declarative *contract* (this file's
`AgentContract`) — the small set of things that actually vary between agents,
made explicit and required.

THE SAFETY PROPERTY THIS FILE EXISTS FOR: an `AgentContract` cannot be
constructed without at least one tool and a scope boundary. Not a lint rule,
not a code-review checklist item — `__post_init__` raises. A built agent or an
`agenti new <name>` scaffold that fills in this same object therefore cannot
produce an agent with no allow-list or no scope either. It also builds the
hard PreToolUse deny (make_tool_allowlist_hook) every agent runs under.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable


# ---------------------------------------------------------------------------
# The scope interface — see shared/scope_cidr.py for the CIDR implementation.
# Not enforced by inheritance (a future DomainScope or SourceScope need not
# import this module at all); enforced structurally, by AgentContract itself
# checking isinstance() against this @runtime_checkable Protocol. That check
# only confirms the methods exist, not that they behave correctly — it exists
# to catch "forgot to pass a scope object" or "passed the wrong kind of
# object", not to replace testing a new scope implementation.
# ---------------------------------------------------------------------------
@runtime_checkable
class ScopeBoundary(Protocol):
    def ceiling_from_engagement(self, engagement) -> Any: ...
    def narrow(self, ceiling: Any, run_target_text: str, *, required: bool) -> Any: ...
    def contains(self, target: str, scope: Any) -> tuple[bool, str]: ...
    def describe(self, scope: Any) -> str: ...


class ManifestError(Exception):
    """The manifest is unusable; the message says why and what to do."""


def read_manifest(path: Path) -> dict:
    """An agent's manifest.json, with what every kind needs checked. The rest
    (its scope kind, its programs) is its runner's to check."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ManifestError(f"cannot read {path}: {e}") from None
    if not isinstance(data, dict):
        raise ManifestError(f"{path} is not a JSON object")
    name = data.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name):
        raise ManifestError(f"{path}: 'name' is missing or not a valid agent name")
    # The folder is named after the agent. A manifest copied under another
    # agent's folder would run as that agent (its state, its grants).
    folder = path.resolve().parent.name
    if folder != name:
        raise ManifestError(f"{path}: the manifest names '{name}' but sits in the folder "
                            f"'{folder}' — they must match")
    return data


def _deny(reason: str) -> dict:
    """The PreToolUse hook's answer that refuses a tool call, with why."""
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


@dataclass(frozen=True)
class AgentContract:
    """The manifest: what an agent may use and where it may act.

      tools / allow-list      -> tool_names, tools, mcp_server_name
      scope / authorization   -> scope

    The model's instructions come from the agent's context files
    (agent_runtime.compose_instructions), and its model and caps from the
    launch and the organization's policy (agent_runtime.load_run_config),
    never from this object. (Plugin API 1 also took `profiles`,
    `operational_notes` and `task`; nothing read them, and API 2 dropped them.)
    """

    name: str
    # Short tool names as passed to @tool(...), e.g. ("run_scan", "read_scan").
    # `tools` holds the matching @tool-decorated callables, same order —
    # both are required and must be the same length (checked below).
    tool_names: tuple[str, ...]
    tools: tuple[Callable, ...]
    mcp_server_name: str
    scope: ScopeBoundary
    mcp_server_version: str = "1.0.0"
    # Tools every agent gets regardless of its own MCP server: ToolSearch is
    # the runtime's tool-LOADER, not something that touches the network or
    # filesystem — discovering a tool's schema is not executing it, and any
    # actual call still passes through the hard deny below. See either
    # agent's own comment on this (identical reasoning, now said once).
    extra_allowed_tools: tuple[str, ...] = ("ToolSearch",)

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("AgentContract requires a name")
        if not self.tool_names or not self.tools:
            raise ValueError(
                f"{self.name}: an agent contract must declare at least one tool. "
                f"'run anything' is not a supported shape — see docs/contributing-agents.md."
            )
        if len(self.tool_names) != len(self.tools):
            raise ValueError(
                f"{self.name}: tool_names and tools must be the same length "
                f"({len(self.tool_names)} names, {len(self.tools)} callables)"
            )
        if not isinstance(self.scope, ScopeBoundary):
            raise ValueError(
                f"{self.name}: an agent contract must declare a scope boundary "
                f"implementing ScopeBoundary (ceiling_from_engagement/narrow/"
                f"contains/describe) — got {self.scope!r}. See shared/scope_cidr.py "
                f"for the CIDR implementation, or docs/contributing-agents.md for the interface."
            )
        if not self.mcp_server_name:
            raise ValueError(f"{self.name}: mcp_server_name is required")

    # -- derived: the qualified tool-allowlist ------------------------------
    @property
    def allowed_tool_names(self) -> frozenset[str]:
        qualified = {f"mcp__{self.mcp_server_name}__{n}" for n in self.tool_names}
        return frozenset(qualified | set(self.extra_allowed_tools))

    # -- derived: the actual MCP server object ------------------------------
    # Imports claude_agent_sdk lazily, so constructing/validating a contract
    # (everything in __post_init__ above) never requires the SDK to be
    # installed — only actually building a runnable server does. That keeps
    # the contract's safety checks unit-testable on their own.
    def build_mcp_server(self):
        from claude_agent_sdk import create_sdk_mcp_server
        import agent_tools
        return create_sdk_mcp_server(
            name=self.mcp_server_name, version=self.mcp_server_version,
            tools=[agent_tools.to_sdk(t) if isinstance(t, agent_tools.ToolDef) else t
                   for t in self.tools],
        )

    # -- derived: the PreToolUse hard-deny hook ------------------------------
    # This was byte-for-byte duplicated between enum and trafficmon (down to
    # the docstring) before this migration — the ONE piece of both agents that
    # was pure boilerplate wrapping their AGENT_TOOL_ALLOWLIST set. Generating
    # it here means a third agent gets this hard boundary for free, correctly,
    # rather than needing to copy-paste it a third time.
    def make_tool_allowlist_hook(self, logger: logging.Logger) -> Callable:
        allowed = self.allowed_tool_names
        tool_desc = " / ".join(self.tool_names)

        async def enforce_tool_allowlist(input_data, tool_use_id, context):
            tool_name = input_data.get("tool_name", "")
            # An operator interrupt (agent_runtime.install_interrupt_handler)
            # aborts the in-flight tool call and asks the SDK to end the
            # turn; in the gap between those two the model may still try to
            # start another tool call. Refuse it here — the run is ending,
            # and "interrupt" must never let one more scan slip out. Lazy
            # import: the contract is importable without the harness (tests
            # do exactly that), and a missing harness just means no
            # interrupt support, not a broken hook.
            try:
                import agent_runtime as _rt
                interrupted = _rt.interrupt_requested()
            except Exception:
                interrupted = False
            if interrupted:
                logger.info("TOOL_DENIED | %s | run is being interrupted by the operator",
                            tool_name)
                return _deny("The operator has interrupted this run. No further tool "
                             "calls will execute; the run is ending and a partial "
                             "report will be written.")
            try:
                import engagement_context as _ec
                closed = _ec.run_window_closed()
            except Exception:
                closed = ""
            if closed:
                logger.info("TOOL_DENIED | %s | REFUSING: %s", tool_name, closed)
                return _deny(f"REFUSING: {closed} No further tool calls will execute. "
                             f"Stop and give your final summary now.")
            if tool_name in allowed:
                return {}   # allow: pass through to the rest of the pipeline
            logger.info("TOOL_DENIED | %s | not in agent tool allow-list", tool_name)
            return _deny(f"Tool '{tool_name}' is disabled. This agent may act ONLY via {tool_desc}.")

        return enforce_tool_allowlist

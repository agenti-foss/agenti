"""
model_session.py — the one seam between a run and its AI provider
(docs/model-providers.md).

session_runner asks open_session(spec) for a session and talks to it with four
calls, whichever provider is behind it:

    async with open_session(spec) as session:
        await session.query(text)                    # what to do next
        async for event in session.receive_response():  # until the model is done
            ...
        await session.interrupt()                    # abort the step in flight
        await session.set_model(model)               # same provider, new model

Events are the classes below. They carry the Claude Agent SDK's own class
names and fields, so everything that reads a run's stream (StateTracker,
journal_line, note_result, resource_cap_reason, the report) reads every engine
the same way: the Claude engine yields the SDK's objects as they are, the
OpenAI-compatible engine yields these.

Standard library only.
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


# ---- events (the Claude SDK's shapes) -------------------------------------
@dataclass
class TextBlock:
    text: str


@dataclass
class ToolUseBlock:
    id: str
    name: str
    input: dict


@dataclass
class ToolResultBlock:
    tool_use_id: str
    content: Any
    is_error: bool = False


@dataclass
class AssistantMessage:
    content: list
    model: str = ""


@dataclass
class UserMessage:
    content: Any


@dataclass
class SystemMessage:
    subtype: str
    data: dict = field(default_factory=dict)


@dataclass
class ResultMessage:
    subtype: str                     # success | error_max_turns | error_max_budget_usd | error_during_execution
    is_error: bool
    num_turns: int
    session_id: str
    total_cost_usd: float | None = None
    result: str | None = None
    stop_reason: str | None = None
    usage: dict | None = None
    # The whole session so far (every query); this engine's total_cost_usd and
    # num_turns are this query's alone. Read a session's cost with session_cost().
    session_cost_usd: float | None = None
    # Why the cost is None, in words for the report (an unpriced model).
    cost_note: str | None = None


def session_cost(message) -> float | None:
    """What the session has cost when this ResultMessage arrived. The OpenAI
    engine says so beside each query's own cost; Claude's total_cost_usd IS the
    running total of the session (checked against its token usage on a two-query
    run, 2026-12-22), so queries are never added up."""
    for name in ("session_cost_usd", "total_cost_usd"):
        cost = getattr(message, name, None)
        if isinstance(cost, (int, float)) and not isinstance(cost, bool):
            return float(cost)
    return None


# ---- what a session needs --------------------------------------------------
@dataclass
class SessionSpec:
    model: str                       # canonical (model_registry.canonical)
    system_prompt: str               # the text itself
    contract: Any                    # AgentContract: tools, tool names, MCP server name
    pre_tool_hook: Callable          # the allow-list guard (the SDK PreToolUse hook shape)
    post_tool_hook: Callable         # operator/team delivery (the SDK PostToolUse hook shape)
    max_turns: int
    max_budget_usd: float
    state_dir: Path                  # the run's state/ (an engine may keep its conversation here)
    resume: str | None = None        # a previous session id
    keep_conversation: bool = True   # False for a session that is never resumed (a subagent's)
    env: dict = field(default_factory=dict)      # the model client's environment (relay, keys)
    model_prices: dict = field(default_factory=dict)
    effort: str | None = None        # model_registry.EFFORT_LEVELS; None = the provider's default
    mcp_server: Any = None           # the Claude engine's tool server, if already built
    logger: Any = None


class EngineError(RuntimeError):
    """A run cannot reach or use its model: the message says why and what fixes it."""


def require_same_provider(current, model: str, label: str | None = None) -> None:
    """set_model's rule for every engine: a run keeps its provider. `current` is
    the run's model_registry.Provider; `label` is how the message names it
    (default: the provider's own label)."""
    import model_registry
    if model_registry.split(model)[0] != current.name:
        raise EngineError(f"this run uses {label or current.label}; '{model}' is another provider's "
                          f"model. A run keeps its provider: start a new run to use it.")


def open_session(spec: SessionSpec):
    """The session for spec.model's provider (an async context manager)."""
    import model_registry
    import redaction
    # The engagement's words are never sent to a model, its instructions included (audit run 4).
    spec = dataclasses.replace(spec, system_prompt=redaction.redact_prompt(spec.system_prompt))
    provider = model_registry.provider_of(spec.model)
    if provider.engine == "claude":
        import engine_claude
        return engine_claude.open_session(spec)
    import engine_openai
    return engine_openai.open_session(spec, provider)

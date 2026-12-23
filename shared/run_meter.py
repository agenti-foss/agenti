"""
run_meter.py — what one run has spent, whoever spent it: the main agent, its
subagents (subagents.py), its web searches (provider_search.py). One budget.
"""
from __future__ import annotations

import fsutil
import model_registry
import model_session


def usage_tokens(usage) -> tuple[int, int, int]:
    """(all input, output, the cached part of the input) of an Anthropic
    `usage` object; anything that is no number counts as 0."""
    n = {k: max(int(fsutil.safe_number((usage or {}).get(k))), 0) for k in
         ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")}
    cached = n["cache_read_input_tokens"]
    return n["input_tokens"] + n["cache_creation_input_tokens"] + cached, n["output_tokens"], cached


class Meter:
    """What the whole run has spent, against its one budget. A session that
    knows its own cost says so (`spent_usd`, engine_openai); for the others it
    is estimated from each reply's token usage at the model's price (cache reads
    at the cached rate). An unpriced model counts as 0: its engine's own
    limits, the step limits and the clock still hold it."""

    def __init__(self, cap_usd: float):
        self.cap = cap_usd
        self._settled: dict[str, float] = {}      # finished queries, as the engine billed them
        self._live: dict[str, float] = {}         # the query in flight
        self._seen: set[str] = set()

    def total(self) -> float:
        return sum(self._settled.values()) + sum(self._live.values())

    def of(self, who: str) -> float:
        return self._settled.get(who, 0.0) + self._live.get(who, 0.0)

    def others(self) -> float:
        """Everything but the main agent's own conversation: its engine knows
        only that one, so only this can take a run past its cap unseen."""
        return self.total() - self.of("main")

    def add(self, who: str, usd: float) -> None:
        self._settled[who] = self._settled.get(who, 0.0) + max(float(usd), 0.0)

    def left(self) -> float:
        return max(self.cap - self.total(), 0.0) if self.cap else float("inf")

    def note(self, who: str, message, session, price) -> bool:
        """Count one message; True when the run's money is used up."""
        kind = type(message).__name__
        if kind == "ResultMessage":
            cost = model_session.session_cost(message)
            self._settled[who] = self.of(who) if cost is None else max(cost, self._settled.get(who, 0.0))
            self._live[who] = 0.0
        elif kind == "AssistantMessage":
            spent = getattr(session, "spent_usd", None)
            if isinstance(spent, (int, float)):
                self._live[who] = max(float(spent) - self._settled.get(who, 0.0), 0.0)
            elif price is not None:
                mid = getattr(message, "message_id", None)
                usage = getattr(message, "usage", None)
                if isinstance(usage, dict) and not (mid and mid in self._seen):   # one reply can be several messages
                    if mid:
                        self._seen.add(mid)
                    self._live[who] = self._live.get(who, 0.0) + model_registry.cost_usd(price, *usage_tokens(usage))
        return bool(self.cap) and self.total() >= self.cap

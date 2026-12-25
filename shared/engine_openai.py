"""
engine_openai.py — Agenti's own run loop for OpenAI's models and for
self-hosted ones (Ollama, vLLM, LM Studio, llama.cpp server, LiteLLM).
docs/model-providers.md.

One loop, two wire formats, chosen by the provider (model_registry.Provider.wire):

  responses  OpenAI's Responses API (POST /responses). OpenAI's reasoning
             models take tools only here (found live 2026-11-04: gpt-5.6-terra
             refused tools on Chat Completions). Sent with store=false, so the
             conversation is not kept at OpenAI; the reasoning items come back
             encrypted and are returned with each request.
  chat       the OpenAI-compatible Chat Completions API (POST /chat/completions),
             which every self-hosted server speaks.

The model is offered ONLY the agent's own tools (agent_tools.ToolDef, the same
ones the Claude engine offers). Before any of them runs, the call goes through
the contract's allow-list guard — the very hook the Claude SDK calls — and
after it, the operator/team delivery hook, so a run hears its operator the same
way on every provider. There is no shell, no file access, no tool of the
engine's own: what the model can do is exactly the tool list.

Caps, per query() as the Claude SDK applies them (session_runner and
pump_channels add them up across the run): turns = model calls; budget = tokens
x the model's price (model_registry.price_for: the admin's, else Agenti's
list), cached input at its cached rate. A model with no known price still runs
(user's decision, 2026-12-17): its turn cap and session_runner's wall clock
bound it, and its cost is reported as not tracked (None) rather than as $0.

The model is reached through agenti-relay (AGENTI_RELAY, an HTTP CONNECT
tunnel) when the run has one — the run's kernel fence allows nothing else —
and only this connection uses it, never the tools' own processes. The
conversation is kept in the run's state/ so a stopped run can be resumed.

Standard library only.
"""
from __future__ import annotations

import asyncio
import json
import re
import os
import random
import secrets
import time
from pathlib import Path

import agent_tools
import model_registry
import redaction
from model_session import (AssistantMessage, EngineError, ResultMessage, SessionSpec,
                           SystemMessage, TextBlock, ToolResultBlock, ToolUseBlock,
                           UserMessage, require_same_provider)
from provider_http import ProviderRefused
from provider_http import post_json as _post_json

WAIT_OUT_S, FIRST_WAIT_S = 300.0, 2.0      # a speed limit or a provider's trouble, before the run gives up
TIMEOUT_S = 600              # one model call; the run's wall clock bounds the whole
CONVERSATION = "conversation.json"


# ---------------------------------------------------------------------------
# The two wire formats. Each keeps the conversation in its own item shape and
# answers the same four questions; the loop below never looks inside.
# ---------------------------------------------------------------------------
MAX_CALLS = 64          # tool calls taken from one reply: each refused one is kept for the report whole


class _Reply:
    def __init__(self, text: str, calls: list, pin: int, pout: int, done_reason: str, kept: list,
                 pcached: int = 0):
        self.text, self.calls, self.pin, self.pout = text, calls, pin, pout
        self.pcached = pcached    # of pin, served from the provider's cache (charged at the cached rate)
        self.done_reason, self.kept = done_reason, kept   # kept: items to append to the conversation


def _cached(details) -> int:
    """The cached part of a request's input (usage.*_tokens_details.cached_tokens)."""
    try:
        return max(int((details or {}).get("cached_tokens") or 0), 0)
    except (AttributeError, TypeError, ValueError):
        return 0


class ChatWire:
    name = "chat"
    endpoint = "/chat/completions"

    def __init__(self, system_prompt: str, tools: list):
        self.system = {"role": "system", "content": system_prompt}
        self.tools = [{"type": "function", "function": {
            "name": t.name, "description": t.description, "parameters": agent_tools.json_schema(t)}}
            for t in tools]

    def user(self, text: str) -> dict:
        return {"role": "user", "content": text}

    def note(self, text: str) -> dict:
        """Agenti's own words. No role between system and user is portable here."""
        return self.user(text)

    def tool_result(self, call_id: str, text: str) -> dict:
        return {"role": "tool", "tool_call_id": call_id, "content": text}

    def body(self, model: str, items: list, effort: str | None = None) -> dict:
        # Chat Completions has no portable effort setting: a self-hosted
        # model takes none (model_registry.effort_levels).
        b = {"model": model, "messages": [self.system, *items]}
        if self.tools:
            b["tools"] = self.tools
        return b

    def parse(self, reply: dict) -> _Reply:
        choice = (reply.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        text = msg.get("content") or ""
        calls = [(str(c.get("id") or ""), (c.get("function") or {}).get("name", ""),
                  (c.get("function") or {}).get("arguments") or "{}")
                 for c in msg.get("tool_calls") or []]
        kept = {"role": "assistant", "content": text or None}
        if msg.get("tool_calls"):
            kept["tool_calls"] = msg["tool_calls"]
        u = reply.get("usage") or {}
        return _Reply(text, calls, int(u.get("prompt_tokens") or 0), int(u.get("completion_tokens") or 0),
                      choice.get("finish_reason") or "stop", [kept], _cached(u.get("prompt_tokens_details")))


class ResponsesWire:
    name = "responses"
    endpoint = "/responses"

    def __init__(self, system_prompt: str, tools: list):
        self.instructions = system_prompt
        self.tools = [{"type": "function", "name": t.name, "description": t.description,
                       "parameters": agent_tools.json_schema(t)} for t in tools]

    def user(self, text: str) -> dict:
        return {"role": "user", "content": text}

    def note(self, text: str) -> dict:
        return {"role": "developer", "content": text}

    def tool_result(self, call_id: str, text: str) -> dict:
        return {"type": "function_call_output", "call_id": call_id, "output": text}

    def body(self, model: str, items: list, effort: str | None = None) -> dict:
        b = {"model": model, "instructions": self.instructions, "input": items,
             "store": False, "include": ["reasoning.encrypted_content"]}
        if self.tools:
            b["tools"] = self.tools
        if effort:
            b["reasoning"] = {"effort": effort}
        return b

    def parse(self, reply: dict) -> _Reply:
        texts, calls, kept = [], [], []
        for item in reply.get("output") or []:
            kind = item.get("type")
            if kind == "message":
                for c in item.get("content") or []:
                    if c.get("type") in ("output_text", "text"):
                        texts.append(c.get("text") or "")
                kept.append(item)
            elif kind == "function_call":
                calls.append((str(item.get("call_id") or item.get("id") or ""), item.get("name", ""),
                              item.get("arguments") or "{}"))
                kept.append(item)
            elif kind == "reasoning":
                kept.append(item)       # returned as it came (encrypted), so the model keeps its thread
        u = reply.get("usage") or {}
        done = (reply.get("incomplete_details") or {}).get("reason") or reply.get("status") or "completed"
        return _Reply("\n".join(t for t in texts if t), calls, int(u.get("input_tokens") or 0),
                      int(u.get("output_tokens") or 0), done, kept, _cached(u.get("input_tokens_details")))


WIRES = {"chat": ChatWire, "responses": ResponsesWire}


class OpenAISession:
    def __init__(self, spec: SessionSpec, provider: model_registry.Provider, *, post=_post_json):
        self.spec = spec
        self.provider = provider
        self._post = post
        env = {**os.environ, **(spec.env or {})}
        problems = model_registry.setup_problems(provider, env)    # the one readiness rule
        if problems:
            raise EngineError("; ".join(problems))
        self.base_url = (provider.base_url or env.get(provider.base_url_env, "")).rstrip("/")
        self.api_key = env.get(provider.key_env, "")
        self.relay = env.get("AGENTI_RELAY", "")
        if not self.relay:
            # No relay, no session: the model is reached only through
            # agenti-relay's allow-list (audit run 3, F31).
            raise EngineError("REFUSING: this run has no model relay (AGENTI_RELAY is not set), and a model "
                              "is reached only through agenti-relay. Re-render the agent's unit: "
                              "sudo dpkg-reconfigure agenti")
        self.model = model_registry.split(spec.model)[1]
        self.price = model_registry.price_for(spec.model, spec.model_prices)
        # Once any part of the session ran on an unpriced model, its total is
        # unknown for good: a partial dollar figure would read as the whole.
        self._cost_known = self.price is not None
        self.effort = spec.effort
        self.contract = spec.contract
        self.tools = {t.name: t for t in spec.contract.tools}
        self.wire = WIRES[provider.wire](spec.system_prompt, list(spec.contract.tools))
        self.items: list[dict] = []
        self._redacted: list[dict] = []     # items as saved: only new ones are redacted each save
        self.session_id = ""
        self._queued: list[str] = []
        self._interrupted = False
        self._announced = False
        self._session_cost = 0.0
        self.spent_usd: float | None = None      # so far, the query in flight too (run_meter.Meter)
        self._session_turns = 0      # caps are per RUN, across follow-ups (audit run 3, F12)

    async def _ask(self) -> dict | None:
        """One request to the model. A speed limit or trouble on the provider's
        side is waited out, for WAIT_OUT_S in all: it used to end the run, and
        a few subagents at once reach a small account's limit (live,
        2026-12-23). None = the operator interrupted the wait."""
        waited, tries = 0.0, 0
        while True:
            try:
                return await asyncio.to_thread(self._post, self.base_url + self.wire.endpoint,
                                               self.wire.body(self.model, self.items, self.effort),
                                               self.provider.auth_headers(self.api_key), self.relay, TIMEOUT_S)
            except ProviderRefused as e:
                wait = max(e.retry_after or 0.0, min(FIRST_WAIT_S * 2 ** tries, 60.0))
                why = model_registry.refusal_detail(e.status, e.code, e.message)
                if not model_registry.passes_by_itself(e.status, e.code, e.message) or waited + wait > WAIT_OUT_S:
                    print(f"[model] refused, {why}")
                    raise EngineError(model_registry.provider_problem(
                        self.provider.name, e.status, e.code, e.message, model=self.model)) from None
            except ConnectionError as e:     # refused or cut off, not a timeout: that one may still be billed
                wait = FIRST_WAIT_S * 2 ** tries
                if tries >= 2:
                    raise
                why = type(e).__name__
            wait *= 1 + random.random() / 4   # several sessions must not all come back at once
            tries, waited = tries + 1, waited + wait
            print(f"[model] {why}. Trying again in {wait:.0f} s")
            until = time.monotonic() + wait
            while (left := until - time.monotonic()) > 0:
                if self._interrupted:
                    return None
                await asyncio.sleep(min(left, 0.5))

    # -- the conversation on disk (resume) ---------------------------------
    def _path(self) -> Path:
        return Path(self.spec.state_dir) / CONVERSATION

    def _save(self) -> None:
        if not self.spec.keep_conversation:
            return
        p = self._path()
        tmp = p.with_name(p.name + ".tmp")
        self._redacted += redaction.redact_obj(self.items[len(self._redacted):])
        tmp.write_text(json.dumps({"session_id": self.session_id, "model": self.spec.model,
                                   "wire": self.wire.name, "items": self._redacted}))
        os.chmod(tmp, 0o600)
        tmp.replace(p)

    async def __aenter__(self):
        if self.spec.resume:
            try:
                saved = json.loads(self._path().read_text())
            except (OSError, ValueError):
                saved = {}
            if (saved.get("session_id") == self.spec.resume and saved.get("wire") == self.wire.name
                    and isinstance(saved.get("items"), list)):
                self.session_id = self.spec.resume
                self.items = redaction.redact_obj(saved["items"])      # a word added while it was stopped is out too
                self._redacted = list(self.items)
        if not self.session_id:
            self.session_id = secrets.token_hex(16)
        return self

    async def __aexit__(self, *exc):
        return False

    # -- the four calls ----------------------------------------------------
    async def query(self, text: str) -> None:
        self._queued.append(text)

    async def interrupt(self) -> None:
        self._interrupted = True

    async def set_model(self, model: str) -> None:
        require_same_provider(self.provider, model)
        bare = model_registry.split(model)[1]
        price = model_registry.price_for(model, self.spec.model_prices)
        self.model, self.price, self.canonical = bare, price, model_registry.canonical(model)
        if self.effort and self.effort not in model_registry.effort_levels(self.provider.name, bare):
            self.effort = None          # the new model has no such level: its own default
        self._cost_known = self._cost_known and price is not None

    async def receive_response(self):
        turns, cost = 0, 0.0
        usage = {"input_tokens": 0, "output_tokens": 0}
        if not self._announced:
            self._announced = True
            yield SystemMessage("init", {"session_id": self.session_id, "model": self.spec.model,
                                         "provider": self.provider.name})
        for text in self._queued:
            self.items.append(self.wire.user(text))
        self._queued.clear()
        self._save()

        def result(subtype, *, text=None, error=False, stop=None):
            self._session_cost += cost
            self._session_turns += turns
            known = self._cost_known
            return ResultMessage(subtype=subtype, is_error=error, num_turns=turns,
                                 session_cost_usd=round(self._session_cost, 6) if known else None,
                                 session_id=self.session_id, total_cost_usd=round(cost, 6) if known else None,
                                 cost_note=None if known else model_registry.UNPRICED_NOTE,
                                 result=text, stop_reason=stop, usage=dict(usage))

        last_text = ""
        while True:
            if self._interrupted:
                yield result("error_during_execution", text="interrupted by the operator", error=True)
                return
            # What the run has left, not a fresh allowance per query.
            if self._session_turns + turns >= self.spec.max_turns:
                yield result("error_max_turns", text=last_text or None, error=True)
                return
            # On what is known: a model with no price adds nothing, but never
            # switches the cap off for a priced one after it (audit run 4).
            if self._session_cost + cost >= self.spec.max_budget_usd:
                yield result("error_max_budget_usd", text=last_text or None, error=True)
                return
            raw = await self._ask()
            if raw is None:                  # interrupted while it waited: said at the top of the loop
                continue
            turns += 1
            reply = self.wire.parse(raw)
            usage["input_tokens"] += reply.pin
            usage["output_tokens"] += reply.pout
            if self.price is not None:
                cost += model_registry.cost_usd(self.price, reply.pin, reply.pout, reply.pcached)
                self.spent_usd = self._session_cost + cost
            blocks: list = [TextBlock(reply.text)] if reply.text else []
            for call_id, name, arguments in reply.calls:
                try:
                    args = arguments if isinstance(arguments, dict) else json.loads(arguments)
                    if not isinstance(args, dict):
                        raise ValueError
                except (TypeError, ValueError):
                    args = {"_unparsed": arguments}
                blocks.append(ToolUseBlock(id=call_id or secrets.token_hex(6),
                                           name=self._qualified(name), input=args))
            yield AssistantMessage(content=blocks, model=self.spec.model)
            # The model's own words go back to it with the engagement's terms
            # out too, like every tool result: what is sent never holds a term.
            self.items += redaction.redact_obj(reply.kept)
            if reply.text:
                last_text = reply.text
            if not reply.calls:
                self._save()
                yield result("success", text=reply.text, stop=reply.done_reason)
                return

            context, notes = [], []
            for n, ((call_id, _, _), block) in enumerate(zip(reply.calls, [b for b in blocks if isinstance(b, ToolUseBlock)])):
                # One reply may ask for dozens of tool calls. Each is a point
                # where the run's clock can fire (a pause), and once the run is
                # interrupted the rest are answered, not run (audit run 3, F32:
                # a batch of reads ran past the time limit).
                await asyncio.sleep(0)
                if self._interrupted:
                    out, is_error, said = "Not run: the run was interrupted.", True, ""
                elif n >= MAX_CALLS:
                    out, is_error, said = f"Not run: at most {MAX_CALLS} tool calls in one reply. Ask for the rest again.", True, ""
                else:
                    out, is_error, said = await self._run_tool(block)
                if said:
                    notes.append(said)
                self.items.append(self.wire.tool_result(call_id or block.id, out))
                yield UserMessage(content=[ToolResultBlock(tool_use_id=block.id,
                                                           content=[{"type": "text", "text": out}],
                                                           is_error=is_error)])
                extra = await self._after_tool(block)
                if extra:
                    context.append(extra)
            if notes:                    # after the answers to every call: neither wire takes them in between
                self.items.append(self.wire.note("\n\n".join(notes)))
            if context:
                self.items.append(self.wire.user("\n\n".join(context)))
            self._save()

    # -- tools ---------------------------------------------------------------
    def _qualified(self, name: str) -> str:
        """The name the guard and the ledger use (the Claude SDK's MCP form), so a
        rule or a record never depends on which engine ran. A provider chooses
        `name`: anything but a plain tool name becomes "?" (it names no tool, so
        it is refused), never journal text (audit run 3, F15)."""
        name = name if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) else "?"
        return f"mcp__{self.contract.mcp_server_name}__{name}"

    async def _run_tool(self, block: ToolUseBlock) -> tuple[str, bool, str]:
        """(its answer, is it an error, what Agenti itself adds)."""
        verdict = await self.spec.pre_tool_hook(
            {"tool_name": block.name, "tool_input": block.input}, block.id, None)
        out = (verdict or {}).get("hookSpecificOutput") or {}
        if out.get("permissionDecision") == "deny":
            return out.get("permissionDecisionReason") or "This tool call was refused.", True, ""
        bare = block.name.rsplit("__", 1)[-1]
        td = self.tools.get(bare)
        if td is None:
            return f"There is no tool named '{bare}'.", True, ""
        if "_unparsed" in block.input:
            return "The arguments were not valid JSON; send them again as a JSON object.", True, ""
        error = agent_tools.argument_error(td, block.input)
        if error:
            return error, True, ""
        try:
            answer, said = agent_tools.split_note(await td.handler(block.input))
            return *agent_tools.result_text(answer), said
        except Exception as e:  # noqa: BLE001 - a tool's failure is the model's to read, not a crash
            return f"The tool failed: {type(e).__name__}: {e}", True, ""

    async def _after_tool(self, block: ToolUseBlock) -> str:
        try:
            r = await self.spec.post_tool_hook(
                {"tool_name": block.name, "tool_input": block.input}, block.id, None)
        except Exception as e:  # noqa: BLE001 - delivery must never break a run
            print(f"[warn] inbox check failed: {e}")
            return ""
        return ((r or {}).get("hookSpecificOutput") or {}).get("additionalContext") or ""


def open_session(spec: SessionSpec, provider: model_registry.Provider) -> OpenAISession:
    return OpenAISession(spec, provider)

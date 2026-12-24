# AI providers: one Agenti, many models

How a run reaches its model, and what every provider has in common. For using and connecting
them, see [help/choosing-a-model.md](help/choosing-a-model.md).

## The rules (decided 2026-11-04)

1. **One backbone.** Everything that keeps a run safe and auditable is shared and does not know
   which model it is talking to. Only a thin adapter per provider does.
2. **Providers:** Claude (Anthropic), ChatGPT models (OpenAI), and self-hosted models (anything that
   speaks the OpenAI-compatible Chat Completions API: Ollama, vLLM, LM Studio, llama.cpp, LiteLLM).
   More come through the same seam.
3. **The OpenAI path is Agenti's own engine:** it calls the API and offers the model only Agenti's
   checked tools. The same engine serves self-hosted models.
4. **API keys only,** no ChatGPT-account sign-in. The same key tiers for every provider: user,
   agent, organization, shared.
5. **Any model, chosen at launch,** listed live from the provider. A team may mix providers.
6. **The console is not a terminal.** Typed text never reaches a shell.
7. **The exploit agent runs on any model,** with no provider check: scope, the exploit capability and
   per-action approval hold for all.

## The shape

```
            launch / team (provider + model per run)
                              |
  run-config.json  ->  session_runner.run_session(Session)      <- ONE loop for every agent
                              |
              model_session.open_session(engine options)        <- picks the engine by provider
               /                         \
  engine_claude.py                 engine_openai.py
  (Claude Agent SDK)               (Agenti's own loop: OpenAI's Responses API,
                                    Chat Completions for self-hosted servers)
               \                         /
        the SAME tools (agent_tools.tool), the SAME guard (PreToolUse
        allow-list hook), the SAME inbox delivery (PostToolUse hook), the
        SAME ledger/report, the SAME kernel fence and egress relay
```

### What every provider shares

Every safety invariant in `CLAUDE.md` holds for every provider, because none
of them lives in the model adapter:

| Invariant | Where it lives (provider-blind) |
|---|---|
| 1. Only the allow-listed tools; no shell | The model is offered only `agent_tools` tools; every call goes through the contract's PreToolUse allow-list hook first (`engine_openai` calls the same hook the SDK calls). |
| 2. Scope enforced by root and the kernel | `run_scan`'s argv checks, root-owned run files, the per-slot `IPAddressDeny` fence. Unchanged. |
| 3. Carve-outs | The same for every provider (rule 7: no provider check for exploit). |
| 4. Unprivileged runs | Unchanged: the engine runs inside the same run unit as `agenti-run`. |
| 6. Audit | Neutral events feed the same `StateTracker`, ledger and report. |
| 7. Caps reset per run | Turns, budget and wall clock enforced for every engine (below). |
| 8. Operator input redirects, never grants | `format_messages` is the one place notes and messages are split; both engines deliver its output the same way. |

### Model names

- Written `<provider>:<model>`: `anthropic:claude-sonnet-5-5`,
  `openai:gpt-5.1`, `local:qwen3-coder:30b`. Any model name the provider
  accepts; `model_registry.parse()` checks the form only (a provider it knows,
  then `[A-Za-z0-9._:/@-]{1,128}`).
- Old names keep working: `haiku`, `sonnet`, `opus` and bare `claude-…` ids
  mean `anthropic:…`.
- The org's `allowed_models` may list any such name, or `<provider>:*` for
  every model of a provider. The default (user decision 2026-12-17) is
  `anthropic:*`, `openai:*`, `local:*`: every model of every provider with a key;
  Settings → Engagement narrows it with a checkbox list per provider.
- The launch menu (`model_registry.menu`): agent-capable models only (no speech,
  image, embedding, moderation), readable names, the newest of each family
  first and the rest under "More models", a recommended one, and the effort
  levels each takes (`effort_levels`; Claude SDK `effort`, OpenAI
  `reasoning.effort`; `start --effort`, checked in precheck and `load_run_config`).
- The launch page lists what the key can use: each provider's `GET /v1/models`
  through the relay (`model_registry.list_models`), filtered by the policy.

### Providers, keys, egress

| Provider | Key (secrets tiers) | Endpoint | Engine |
|---|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | api.anthropic.com | `engine_claude` |
| `openai` | `OPENAI_API_KEY` | `https://api.openai.com/v1` | `engine_openai` |
| `local` | `LOCAL_LLM_API_KEY` (optional) | `LOCAL_LLM_BASE_URL`, e.g. `http://10.0.0.5:11434/v1` | `engine_openai` |

A run reaches its model only through `agenti-relay` (CONNECT to an allowed
host:port). The relay's default list becomes `api.anthropic.com:443` and
`api.openai.com:443`; a self-hosted endpoint is added by root
(`/etc/agenti/relay.conf`, `ALLOW=`), never by the web tier. The OpenAI
engine is stdlib HTTP (`urllib`, `HTTPS_PROXY` = the relay), so no new
package enters `agenti-runtime`. For a plain-HTTP self-hosted endpoint the
relay tunnels the TCP connection the same way.

### Caps for every engine

- **Turns:** the engine counts model calls; `max_turns` ends the run as the SDK
  does (`error_max_turns`).
- **Budget:** cost = tokens x price, always an ESTIMATE shown with "~" (no
  provider's API returns what a request cost; user's decision, 2026-12-22:
  no daily price update, no price box in Settings). Claude: the SDK's own
  estimate. OpenAI: a rate set at a terminal (`engagement set --model-price`,
  policy `model_prices`) first, then the shipped `model-prices.json` (USD per
  million tokens: input, output, cached input at its lower rate, long-context
  rates; updated each release). Not counted: discounts, other service tiers,
  the surcharge some models have for writing the cache. Since 2026-12-17 (user
  decision) a cloud model with no known price **runs**, bounded by its turn and
  time caps; its cost is reported as "not tracked" (`UNPRICED_NOTE`), never as
  $0. Self-hosted models cost 0 (turns and the wall clock still bound them).
- **Wall clock:** unchanged (`session_runner`'s deadline).

### Events

`engine_openai` speaks two wire formats behind one loop: OpenAI's Responses
API (`provider.wire = "responses"`; its reasoning models take tools only
there; `store: false`, reasoning items come back encrypted and are returned)
and Chat Completions for self-hosted servers (`"chat"`). It yields objects
with the same class names and fields the
Claude SDK uses (`AssistantMessage` with `TextBlock`/`ToolUseBlock`,
`UserMessage` with `ToolResultBlock`, `ResultMessage`, `SystemMessage`), so
`StateTracker`, `journal_line`, `note_result` and `resource_cap_reason` read
both engines unchanged. Those classes live in `model_session.py`.

### Resume

Claude: the SDK's session id, as today. OpenAI-compatible: the engine keeps
the conversation in the run's own `state/conversation.json` (root-readable,
in the slot) and a resume reloads it; its "session id" is that file's run id.

### Agenti's own notes

What Agenti itself adds to a scan's result (known trouble with a version, hosts still to assess) is a
separate item of the tool's answer (`agent_tools.reply(note=...)`), never part of the output, which is the
target's text. OpenAI's models get it as a `developer` message, self-hosted ones as a message after the
answers, Claude as a second text block. A copy of the mark inside the output stays output.

### Refusals and speed limits

`engine_openai._ask` waits out a speed limit or a provider's trouble (HTTP 429, 5xx) for up to five
minutes, following `Retry-After`. An empty account, a spending limit or a day's allowance used up ends
the run at once. `model_registry.provider_problem` turns every refusal into one plain sentence.

## How to test

- Unit: `shared/test_agent_tools.py`, `test_model_registry.py`,
  `test_engine_openai.py` (a local fake Chat Completions server: tool calls,
  a denied tool, max turns, budget, an operator message mid-run, resume).
- Everything else: `bash shared/ci.sh all`, then a real run on the box per
  provider (`CLAUDE.md` "How to work on it"), then `shared/ci.sh gui` for any
  page change.

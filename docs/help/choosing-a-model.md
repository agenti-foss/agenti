# Choosing a model and connecting providers

Every launch needs a model. On **Launch**, open the model button and pick
one. The menu shows each family's newest model by its everyday name (for
example **Opus 5.5** or **GPT-6.2 Sol**), with the recommended one marked;
older models wait under **More models**. Only models that can run an agent
are listed (no speech, image or embedding models), and a dated copy of a model
(such as *GPT-5.5 (2026-04-23)*) only when its undated name isn't listed. A
model that isn't listed? Choose **Other model…** and type its name. A name the
provider doesn't offer your key is refused before the run starts, with the
nearest real name (*did you mean openai:gpt-6.2-sol?*). Only providers an administrator
has set up are offered:

- **One provider set up:** Launch does not ask; the button is named after it
  (for example **Claude model**).
- **Several:** Launch asks **Which AI should run it?** and starts on the
  provider you launched with last in this browser.

**Effort** sits under the models in the same menu, for models that take it:
**Auto** (the model's own default), **Low**, **Medium**, **High**, and on the
newest models **Extra** and **Max**. Higher effort is more thorough and
slower, and uses more of the run's budget. Launch remembers your last choice.
At a terminal: `sudo agenti enum start -t 192.0.2.50 --model opus --effort high`.
A level the model does not take is refused before the run starts, with the
levels it does take.

A team has a separate choice for each member, so its members can use
different providers.

- **Claude (Anthropic):** uses an Anthropic API key.
- **ChatGPT (OpenAI):** uses an OpenAI API key, billed through the API.
  A ChatGPT subscription or ChatGPT sign-in cannot be used instead.
- **Self-hosted:** uses your own OpenAI-compatible model server, such as
  Ollama or vLLM. Its address is required; its API key is optional.

An administrator connects providers in **Settings → AI providers**: one
card each for Claude, ChatGPT and a self-hosted server. Saving requires a
fresh approval. Keys are never shown again; replacing one affects future
runs. **Check connection** asks the provider which of its models operators
can use, without starting a run. It confirms the key works, but it cannot
see the account's credit balance. For a self-hosted server, the card
shows the relay command for the address you type. Provider keys resolve independently:
user, agent, organization, then shared. Setting a user's Claude key does
not hide the organization's OpenAI key.

At the server, keys are entered at a hidden prompt:

```sh
sudo /usr/lib/agenti/set-secret.sh --provider anthropic
sudo /usr/lib/agenti/set-secret.sh --provider openai
sudo /usr/lib/agenti/set-secret.sh --provider local --base-url http://model.example.com:11434/v1
```

Add `--org`, `--agent enum`, or `--user alice` to choose a narrower key tier.
Do not put a key on the command line. For a self-hosted server, root must
also permit its endpoint through the relay:

```sh
sudo agenti admin relay allow model.example.com:11434
```

This keeps the existing destinations, or the cloud defaults when no custom
list exists. It restarts an active relay; let current model requests finish
before changing it. The web interface cannot add relay destinations.

Every run, of every agent, reaches its model only through the relay. A run
whose unit has no relay setting refuses to start and says how to fix it.

**A self-hosted address and its key stay together.** When a key tier names a
self-hosted address, it always holds the key line for it too (empty if the
server needs no key), so a key saved in a broader tier is never sent to a
different server named in a narrower one.

## Which models operators can use

Every model of every connected provider is allowed until an administrator
narrows it. In **Settings → Engagement → Operational policy**, under
**Models operators can use**, each provider has a box: **All Claude models**,
**All ChatGPT models**, **All self-hosted models**. Untick one to choose that
provider's models one by one; the list starts with its newest models ticked,
and older ones are under **More models**. Untick a provider's box and every
model in its list to offer none of it. The change applies at once, to the
next start and to any switch of model. A model the key no longer lists, but
the policy still names, stays in the list (ticked, marked *not offered by the
key right now*) until you untick it.

At a terminal, the same list is one name or wildcard per entry:

```sh
sudo agenti engagement set --allowed-models anthropic:* --allowed-models openai:gpt-6.2-sol
sudo agenti models --provider openai --all
```

`models --all` lists every agent-capable model the key offers, allowed or not.

## What a run costs

A run's cost is shown with a **~** because it is an estimate, not a bill. AI
providers report how many tokens a run used, not what they cost, so the cost is
worked out from their list prices. **Your provider's bill is the exact amount.**
A run is stopped when its estimated cost reaches its budget, so treat the
budget as approximate too. For a hard limit, also set a spending limit in your
account with the provider.

Providers charge per **token**, a piece of a word: one price for what the model
reads (its instructions, the target and every scan result), a higher one for
what it writes, and a much lower one for text it already read on an earlier
step. Agenti counts all three. Claude's figure is Claude Code's own estimate.

The estimate can differ from your bill if your organization pays a discounted
rate, a price changed since your version of Agenti was released, or the
provider adds charges that Agenti doesn't count.

A model Agenti has no price for still runs: it is held to its turn and time
limits instead, and its cost is shown as **not tracked**. To set a price for
one, or to use your organization's own rate, give the input and output price in
US dollars per million tokens. This doesn't change Claude's figure:

```sh
sudo agenti engagement set --model-price openai:YOUR_MODEL=INPUT,OUTPUT
```

Self-hosted models count as zero dollars; turn and time limits still apply. A
missing cloud key or self-hosted address is refused before a solo run's slot
is created.

For a team at a terminal, use `--model` for a common default, or repeat
`--member-model enum=openai:YOUR_MODEL` for individual members.

To change the model of a run that is going, tap the model chip at the top of
its console and pick one (or type `/model`); at a terminal,
`sudo agenti enum set-model sonnet`. The switch happens after the step in
progress, and the console says when it does. A run keeps its provider: a Claude
run can switch to another Claude model, but not to a ChatGPT one. The new model
must be allowed at the moment of the switch, and must take the run's effort
level, if it has one.

## Web search

The research agent searches the web with the search built into Claude and ChatGPT. There is
nothing to set up: it uses the AI key the run already has, and the searches go to that provider
and nobody else.

- **What it costs:** the provider charges for each search ($0.01 when this was written) and for
  the text it reads: about 1 to 2 cents a search on a small model, up to about 10 on the
  largest. It counts in the run's cost and
  against its budget, and a run makes at most 20.
- **What it may look at:** any public site, or only your authorized domains when the agent asks
  for that. Domains the engagement excludes are left out of every search.
- **What you see:** every search is in the report, with how many results it gave and what it cost.
- **Self-hosted models** have no built-in search. The run carries on without it and says so.

If a report says web search is **switched off in this account**, whoever manages your Claude
account can switch it on in the Claude Console, under Settings → Capabilities.

## When the provider refuses a run

A run that the provider refuses stops in its first seconds, and Launch says
why in plain words, for example:

| Launch says | What to do |
|---|---|
| *…says the account behind this API key has no credit left* | Add credit in the provider's billing page (OpenAI: platform.openai.com → Settings → Billing; Anthropic: console.anthropic.com → Settings → Billing), then run again. |
| *…refused the API key* | The key is wrong, revoked or expired. An administrator enters a new one in **Settings → AI providers**. |
| *…does not offer the model …* | Pick another model on Launch. |
| *…is limiting how fast this API key may be used* | Wait a minute and run again, or raise the key's limits with the provider. |
| *…had a problem on its side* | Try again in a few minutes. |

The message ends with the command that shows the run's whole log, including
the run's owner, for example
`sudo agenti enum logs --owner alice --copy run-1a2b3c4d -n 40`.

If the live list fails, check the provider key, server availability and relay
allow-list. A key does not override the allowed models, scope, budgets, tool
validation, or operator approvals. Exploit runs use the same gates on every
provider: approved scope, the exploit capability, and per-action approval.

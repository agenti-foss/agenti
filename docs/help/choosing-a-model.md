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

A run's budget is in US dollars. Agenti counts what each run costs and stops
it when its budget is spent. These figures are Agenti's own bookkeeping: they
never change what you pay, which is whatever your provider bills your account.

Providers charge by the **token**, a piece of a word (about three quarters of
one on average), with two prices per model in US dollars per million tokens:
**input**, what the model reads (its instructions, the target and every scan
result fed back to it, re-read at each step), and **output**, what it writes
(its reasoning, the commands it asks for, the report). Output costs more.

- **Claude:** Anthropic's toolkit reports each run's cost itself, at list
  price, and Agenti uses that figure.
- **ChatGPT (OpenAI):** OpenAI reports only how many tokens were read and
  written, so Agenti multiplies them by the model's price. Input the model
  already read on an earlier step (most of a run's input, since every step
  re-reads the run so far) is **cached** and charged at the provider's lower
  cached rate, as on your bill. Agenti ships the list prices of well-known
  models, updated with each release; the **daily price update** (off by
  default; see [Updates and model prices](updates.md)) keeps them current in
  between, from a list signed by Agenti.

Each report says where its cost figure came from, for example "ChatGPT (OpenAI)
list prices, from Agenti's price list of 2026-12-22".

A model Agenti has no price for still runs: it is held to its turn and time
limits instead, and Launch, the console and the report say its cost is **not
tracked**.

**Advanced: model prices** (same section): most organizations never need it. Add a model
there with its input and output price only when your organization pays a
negotiated rate, so Agenti's figures match your bill, or for a model Agenti
does not know yet. OpenAI lists its prices on its
[pricing page](https://developers.openai.com/api/docs/pricing); a negotiated
rate is in your contract. An administrator's price replaces Agenti's own; a price
lower than the real one lets runs spend more than their budget. A Claude price
is rarely needed, since Claude runs report their own cost. At a terminal:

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

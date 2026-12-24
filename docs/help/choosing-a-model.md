# Choosing a model and connecting providers

## The short version

- Every launch needs a **model**. Pick one from the menu; the recommended one is a good start.
- An admin connects **Claude**, **ChatGPT** or your own model server once, in **Settings → AI
  providers**.
- A run's cost is shown with a **~**: it is an estimate. Your provider's bill is the exact amount.

## Picking a model

![The model menu: the newest model of each family, and the effort](images/model-menu.webp)

- The menu shows each family's newest model. Older ones are under **More models**.
- **Other model…** takes any name your key can use. A wrong name is refused before the run
  starts, with the nearest real one (*did you mean openai:gpt-6.2-sol?*).
- **Effort** is how hard the model thinks. Higher is more thorough, slower, and uses more of the
  budget. **Auto** is the model's own default.
- With several providers connected, Launch asks **Which AI should run it?**

At a terminal: `sudo agenti enum start -t 192.0.2.50 --model opus --effort high`.

To change the model of a run that is going, click the model at the top of its console
([how](agent-page.md#changing-the-model)).

## Connecting a provider

*For admins.*

![A provider's card in Settings, AI providers](images/provider-card.webp)

| Provider | What you need |
|---|---|
| **Claude** (Anthropic) | An Anthropic API key |
| **ChatGPT** (OpenAI) | An OpenAI API key. A ChatGPT subscription can't be used instead. |
| **Self-hosted** | The address of your own OpenAI-compatible server, such as Ollama or vLLM. A key is optional. |

Saving asks you to confirm it's you. A saved key is never shown again; replacing it affects future
runs. **Check connection** shows which models the key can use. It can't see how much credit you have.

**At the server,** a key is typed at a hidden prompt, never on the command line:

```sh
sudo /usr/lib/agenti/set-secret.sh --provider anthropic
sudo /usr/lib/agenti/set-secret.sh --provider openai
sudo /usr/lib/agenti/set-secret.sh --provider local --base-url http://model.example.com:11434/v1
```

Add `--org`, `--agent enum` or `--user alice` for a key that only they use. A run takes the most
specific key there is for its provider: the user's, then the agent's, then the organization's,
then the shared one.

**A self-hosted server must also be allowed once,** at the terminal. The web interface can't do this:

```sh
sudo agenti admin relay allow model.example.com:11434
```

Agents reach their model only through Agenti's relay, which allows Anthropic, OpenAI and the servers
you add here. Adding one restarts the relay, so let runs finish first. The key and the
address of a self-hosted server are kept together, so a key is never sent to a different server.

## Which models operators can use

Every model of every connected provider, until an admin narrows it in **Settings → Engagement →
Operational policy → Models operators can use**. Untick a provider's **All … models** box to choose one by one.
The change applies at once.

```sh
sudo agenti engagement set --allowed-models anthropic:* --allowed-models openai:gpt-6.2-sol
sudo agenti models --provider openai --all
```

The second command lists every model the key offers, allowed or not.

## What a run costs

Providers charge for what a model reads and writes. Agenti counts that and works out the cost from
their list prices. The run stops when the estimate reaches its budget.

- **Treat the budget as approximate.** For a hard limit, also set a spending limit with the provider.
- The estimate can be off if you pay a discounted rate, or if a price changed since your version of Agenti.
- **A model without a known price** still runs, held to its turn and time limits. Its cost is
  shown as **not tracked**. An admin can set a price, in US dollars per million tokens:
  `sudo agenti engagement set --model-price openai:YOUR_MODEL=INPUT,OUTPUT`
- **Self-hosted models** count as free.

## Web search

The research agent searches with the search built into Claude or ChatGPT. There is nothing to set
up, and searches go to that provider only.

- **Cost:** about 1 to 2 cents a search on a small model, up to about 10 on the largest. It counts
  against the run's budget, and a run makes at most 20.
- Domains the engagement excludes are left out of every search, and every search is in the report.
- **Self-hosted models** have no search. The run carries on without it and says so.

If a report says web search is **switched off in this account**, turn it on in the Claude Console,
under Settings → Capabilities.

## When the provider refuses a run

Launch and the run's page say why in plain words:

| It says | What to do |
|---|---|
| *…has no credit left* | Add credit on the provider's billing page. |
| *…has reached the spending limit set for it* | That limit is on the key itself, so it stops even while the account has credit. Raise it on the provider's API keys page. |
| *…used up what it may use … in a day* | Wait until tomorrow, pick another model, or raise the key's limits. |
| *…is limiting how fast this API key may be used* | Agenti already waited up to five minutes. Try again later, or raise the key's limits. |
| *…refused the API key* | It is wrong, revoked or expired. An admin enters a new one in **Settings → AI providers**. |
| *…does not offer the model …* | Pick another model. |
| *…had a problem on its side* | Try again in a few minutes. |

The message ends with the command that shows the run's whole log, for example
`sudo agenti enum logs --owner alice --copy run-1a2b3c4d -n 40`.

## Teams

Each member of a team has its own model, so they can use different providers. At a terminal,
`--model` sets one for all and `--member-model enum=openai:YOUR_MODEL` one for a member.

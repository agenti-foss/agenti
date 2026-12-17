// The AI providers a run can use (Claude, ChatGPT, a self-hosted model), and
// one picker for a solo run and for each member of a mixed-provider team.
// Settings → AI providers reads the same list (settings.js).
//
// Only providers that are set up are offered. With exactly one, the question
// is not asked at all: the model field just names it ("Claude model"). With
// several, the last provider this browser launched with is chosen first
// (remember(), called by launch.js after a start).
//
// Readiness comes from GET models?status=true: whether this caller's runs
// would find a key (or, self-hosted, an address). It never contacts a
// provider and never returns a key. The model list comes from GET models,
// which asks the provider live and keeps only what the policy allows.
window.AgentiModels = (() => {
  const PROVIDERS = [
    { id: "anthropic", name: "Claude", by: "Anthropic", icon: "claude",
      blurb: "Anthropic's Claude models, through the Claude Agent SDK.",
      keyHint: "sk-ant-…", keyUrl: "https://console.anthropic.com/settings/keys", noun: "key" },
    { id: "openai", name: "ChatGPT", by: "OpenAI", icon: "openai",
      blurb: "OpenAI's GPT models, through Agenti's own run loop.",
      keyHint: "sk-…", keyUrl: "https://platform.openai.com/api-keys", noun: "key" },
    { id: "local", name: "Self-hosted", by: "Your own model server", icon: "cpu",
      blurb: "Any server speaking the OpenAI-compatible API: Ollama, vLLM, LM Studio, llama.cpp, LiteLLM.",
      keyHint: "optional", noun: "server", selfHosted: true },   // an address; the key is optional
  ];
  const IDS = PROVIDERS.map((p) => p.id);
  const LAST_PROVIDER_KEY = "agenti-last-provider";
  // Claude's short names, as an older launch may have named the model.
  const ALIASES = ["haiku", "sonnet", "opus"];
  const providerOf = (model) => {
    const prefix = String(model || "").split(":", 1)[0];
    if (IDS.includes(prefix)) return prefix;
    return model && (String(model).startsWith("claude-") || ALIASES.includes(model)) ? "anthropic" : "";
  };
  // "openai:gpt-5" → "gpt-5" for that provider; anything else as it is.
  const bareName = (model, provider) => {
    const m = String(model || "");
    return m.startsWith(provider + ":") ? m.slice(provider.length + 1) : m;
  };
  // A short name ("haiku") stands for the listed model it begins.
  const matchesAlias = (alias, listed) => ALIASES.includes(alias) && listed.startsWith(`claude-${alias}`);
  function remember(model) {
    const p = providerOf(model);
    try { if (p) localStorage.setItem(LAST_PROVIDER_KEY, p); } catch (e) { /* no persistence */ }
  }
  // How a run's model reads to a person: "Claude · haiku", "ChatGPT · gpt-5.1".
  function describe(model) {
    const id = providerOf(model);
    const provider = PROVIDERS.find((p) => p.id === id);
    const bare = bareName(model, id);
    return { provider: id, name: provider ? provider.name : "", icon: provider ? provider.icon : "cpu", bare };
  }
  // A readable name for a model id, as the launch menu shows it (model_registry
  // .display_name): "GPT-5.4 mini", "Opus 5.5", "GPT-4o (2024-11-20)".
  const LOWER_WORDS = new Set(["mini", "nano", "preview", "latest"]);
  function displayName(model) {
    const id = providerOf(model);
    let bare = bareName(model, id);
    let when = "";
    const dated = bare.match(/-(\d{4}-\d{2}-\d{2}|\d{8})$/);
    if (dated) {
      const d = dated[1].replace(/-/g, "");
      when = ` (${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6)})`;
      bare = bare.slice(0, dated.index);
    }
    const cap = (w) => w.charAt(0).toUpperCase() + w.slice(1);
    if (bare.startsWith("claude-")) {
      const parts = bare.slice(7).split("-");
      const nums = parts.slice(1).filter((x) => /^\d+$/.test(x));
      return `${cap(parts[0])} ${nums.join(".")}`.trim() + when;
    }
    if (id === "openai") {
      if (bare === "chat-latest") return "ChatGPT latest";
      const words = bare.split("-"), out = [];
      let i = 0;
      if (words[0] === "gpt" && words.length > 1) { out.push(`GPT-${words[1]}`); i = 2; }
      for (const w of words.slice(i)) out.push(LOWER_WORDS.has(w) || /^o\d/.test(w) || /^\d/.test(w) ? w : cap(w));
      return out.join(" ") + when;
    }
    return bare + when;
  }
  function lastProvider() {
    try { return localStorage.getItem(LAST_PROVIDER_KEY) || ""; } catch (e) { return ""; }
  }

  // One readiness request per page, shared by every picker on it.
  let statusRequest = null;
  function status({ fresh = false } = {}) {
    if (fresh || !statusRequest) {
      statusRequest = Agenti.get("models?status=true")
        .then((d) => d.providers || {})
        .catch(() => null);   // unknown: every provider stays choosable, the launch check still applies
    }
    return statusRequest;
  }

  // Effort, as the Claude and ChatGPT apps word it. "" = the model's own
  // default (nothing is sent), so a run started without choosing behaves as before.
  const EFFORT = [
    { id: "", label: "Auto" }, { id: "low", label: "Low" }, { id: "medium", label: "Medium" },
    { id: "high", label: "High" }, { id: "xhigh", label: "Extra" }, { id: "max", label: "Max" },
  ];
  const LAST_EFFORT_KEY = "agenti-last-effort";
  function rememberEffort(effort) {
    try { localStorage.setItem(LAST_EFFORT_KEY, effort || ""); } catch (e) { /* no persistence */ }
  }

  // One picker: the provider tiles when several are set up, then a button that
  // reads like the apps' model chip ("GPT-6.2 Sol · Medium") and opens a menu:
  // the newest model of each family, "More models" for the rest, the effort
  // levels the chosen model takes, and "Other model…" for a name not listed
  // (any name the provider accepts still works; the launch checks it).
  function mount(host, { agent = "", remembered = "", compact = false } = {}) {
    const esc = Agenti.esc;
    const id = "models-" + crypto.randomUUID();
    const rememberedProvider = providerOf(remembered);
    const preferred = rememberedProvider || lastProvider();
    host.innerHTML = `
      <fieldset class="provider-picker${compact ? " compact" : ""}">
        <legend class="${compact ? "sr-only" : "provider-legend"}">${compact ? "AI provider" : "Which AI should run it?"}</legend>
        <div class="provider-choices" hidden>
          ${PROVIDERS.map((p) => `
          <label class="provider-choice" data-provider="${p.id}">
            <input type="radio" name="${id}-provider" value="${p.id}">
            <span class="cat-icon" aria-hidden="true">${Agenti.icon(p.icon, compact ? 14 : 16)}</span>
            <span class="pc-text"><span class="pc-name">${esc(p.name)}</span><span class="pc-by">${esc(p.by)}</span></span>
            <span class="pc-state" data-state>…</span>
          </label>`).join("")}
        </div>
        <div class="field provider-model">
          <span class="model-label" id="${id}-label" data-model-label>Model</span>
          <div class="model-pick">
            <button type="button" class="model-button" id="${id}" aria-haspopup="dialog" aria-expanded="false"
                    aria-labelledby="${id}-label ${id}" aria-controls="${id}-menu" disabled>
              <span class="mb-name">Loading models…</span><span class="mb-effort" hidden></span>
              <span class="mb-caret" aria-hidden="true">${Agenti.icon("chevron-down", 14)}</span>
            </button>
            <button type="button" class="btn btn-sm icon-only" data-refresh aria-label="Refresh the model list" title="Refresh the model list">${Agenti.icon("refresh", 14)}</button>
            <div class="dropdown-panel model-menu" id="${id}-menu" role="dialog" aria-label="Choose a model" hidden>
              <div class="mm-list" role="radiogroup" aria-label="Models" data-main></div>
              <details class="mm-more" hidden><summary class="menu-item">More models <span class="mm-count"></span></summary>
                <div class="mm-list" role="radiogroup" aria-label="More models" data-more></div></details>
              <div class="mm-effort" hidden>
                <div class="menu-sep"></div>
                <div class="mm-effort-head"><span>Effort</span><span class="mm-effort-note">Higher is more thorough, slower, and uses more of the run's budget.</span></div>
                <div class="mm-effort-levels" role="radiogroup" aria-label="Effort"></div>
              </div>
              <div class="menu-sep"></div>
              <button type="button" class="menu-item" data-other>Other model…</button>
            </div>
          </div>
          <div class="provider-other" hidden>
            <label for="${id}-other" class="sr-only">Model name</label>
            <input id="${id}-other" type="text" autocomplete="off" spellcheck="false" placeholder="The model's exact name, e.g. gpt-6.1-sol">
          </div>
          <p class="hint" aria-live="polite"></p>
        </div>
      </fieldset>`;
    const radios = [...host.querySelectorAll('input[type="radio"]')];
    const button = host.querySelector(".model-button");
    const menuEl = host.querySelector(".model-menu");
    const mainList = menuEl.querySelector("[data-main]"), moreList = menuEl.querySelector("[data-more]");
    const more = menuEl.querySelector(".mm-more"), effortBox = menuEl.querySelector(".mm-effort");
    const effortLevels = menuEl.querySelector(".mm-effort-levels");
    const otherWrap = host.querySelector(".provider-other");
    const input = otherWrap.querySelector("input");
    const hint = host.querySelector(".provider-model .hint");
    const refresh = host.querySelector("[data-refresh]");
    const choices = host.querySelector(".provider-choices"), legend = host.querySelector("legend");
    const modelLabel = host.querySelector("[data-model-label]");
    let ready = {};          // provider id -> true/false; empty = unknown
    let sequence = 0;
    let menu = [];           // [{id, name, group, effort, priced, recommended}] of the chosen provider
    let chosenModel = "";    // a listed model's bare name; "" with otherWrap open = a typed one
    let effort = "";
    try { effort = localStorage.getItem(LAST_EFFORT_KEY) || ""; } catch (e) { /* no persistence */ }
    const chosen = () => (radios.find((r) => r.checked) || radios[0]).value;
    const notReadyText = (p) => p === "local"
      ? "No model server is set up yet. An admin adds its address in Settings → AI providers."
      : `No ${PROVIDERS.find((x) => x.id === p).name} key is set up yet. An admin adds one in Settings → AI providers.`;
    function choose(p) { radios.forEach((r) => { r.checked = r.value === p; }); }
    choose(IDS.includes(preferred) ? preferred : "anthropic");
    let wanted = "";
    const fillRemembered = () => {
      if (rememberedProvider && chosen() === rememberedProvider && !wanted) wanted = bareName(remembered, rememberedProvider);
    };
    const entry = (bare) => menu.find((m) => bareName(m.id, chosen()) === bare);
    const levelsOf = (bare) => (entry(bare) || {}).effort || [];

    function paintButton() {
      const name = button.querySelector(".mb-name"), eff = button.querySelector(".mb-effort");
      const typed = !otherWrap.hidden;
      const e = entry(chosenModel);
      name.textContent = typed ? (input.value.trim() || "Other model…") : (e ? e.name : chosenModel || "Choose a model");
      const level = EFFORT.find((x) => x.id === currentEffort());
      eff.hidden = !level || !level.id;
      eff.textContent = level ? level.label : "";
      const priced = typed || !e || e.priced;
      hint.dataset.cost = priced ? "" : "untracked";
      if (!typed && e && !e.priced) {
        hint.textContent = "Agenti knows no price for this model, so this run is held to its turn and time limits instead of a dollar budget, and its cost isn't tracked.";
      } else if (hint.dataset.mode === "count") {
        hint.textContent = "";
      }
    }
    // The run's effort: the chosen level if the model takes it, else Auto.
    const currentEffort = () => (otherWrap.hidden && levelsOf(chosenModel).includes(effort) ? effort : "");

    function row(m) {
      const bare = bareName(m.id, chosen());
      return `<label class="menu-item mm-row${bare === chosenModel && otherWrap.hidden ? " active" : ""}">
        <input type="radio" name="${id}-model" value="${esc(bare)}" ${bare === chosenModel && otherWrap.hidden ? "checked" : ""}>
        <span class="mm-name">${esc(m.name)}</span>
        ${m.recommended ? `<span class="mm-tag">Recommended</span>` : ""}
        ${m.priced ? "" : `<span class="mm-tag mm-tag-dim" title="No price known: held to turn and time limits">Cost not tracked</span>`}
        <span class="check" aria-hidden="true">${bare === chosenModel && otherWrap.hidden ? Agenti.icon("check", 14) : ""}</span>
      </label>`;
    }
    function paintMenu() {
      const main = menu.filter((m) => m.group === "main"), rest = menu.filter((m) => m.group !== "main");
      mainList.innerHTML = main.map(row).join("") || (rest.length ? "" : `<p class="hint mm-empty">No model is offered.</p>`);
      moreList.innerHTML = rest.map(row).join("");
      more.hidden = !rest.length;
      more.querySelector(".mm-count").textContent = rest.length ? `(${rest.length})` : "";
      // Open "More models" when the chosen one lives there, so it shows as chosen.
      if (rest.some((m) => bareName(m.id, chosen()) === chosenModel)) more.open = true;
      const levels = otherWrap.hidden ? levelsOf(chosenModel) : [];
      effortBox.hidden = compact || !levels.length;
      effortLevels.innerHTML = EFFORT.filter((x) => !x.id || levels.includes(x.id)).map((x) => `
        <label class="mm-level${x.id === currentEffort() ? " active" : ""}">
          <input type="radio" name="${id}-effort" value="${x.id}" ${x.id === currentEffort() ? "checked" : ""}>${esc(x.label)}</label>`).join("");
      paintButton();
    }

    function open() {
      menuEl.hidden = false;
      button.setAttribute("aria-expanded", "true");
      paintMenu();
      (menuEl.querySelector('input[name$="-model"]:checked') || menuEl.querySelector("input, summary, button"))?.focus();
    }
    function close(focusButton = true) {
      if (menuEl.hidden) return;
      menuEl.hidden = true;
      button.setAttribute("aria-expanded", "false");
      if (focusButton) button.focus();
    }
    button.addEventListener("click", () => (menuEl.hidden ? open() : close()));
    document.addEventListener("click", (e) => { if (!host.contains(e.target)) close(false); });
    menuEl.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } });
    menuEl.addEventListener("change", (e) => {
      const t = e.target;
      if (t.name === `${id}-model`) {
        chosenModel = t.value; wanted = t.value;
        otherWrap.hidden = true; input.required = false;
        paintMenu();
        // A model with effort levels keeps the menu open for that choice;
        // otherwise picking it is the whole decision.
        if (compact || !levelsOf(chosenModel).length) close();
        // The repaint replaced the focused row: focus its new copy, or arrow keys
        // and Escape went to the page and the menu stayed open.
        else menuEl.querySelector(`input[name="${id}-model"]:checked`)?.focus();
      } else if (t.name === `${id}-effort`) {
        effort = t.value;
        paintMenu();
        close();
      }
    });
    menuEl.querySelector("[data-other]").addEventListener("click", () => {
      otherWrap.hidden = false; input.required = true;
      close(false);
      paintMenu();
      input.focus();
    });

    function fill(models, note) {
      menu = models;
      const bares = menu.map((m) => bareName(m.id, chosen()));
      // An old short name ("haiku") is the listed model it stands for.
      const alias = bares.find((m) => matchesAlias(wanted, m));
      if (alias) wanted = alias;
      if (wanted && bares.includes(wanted)) {
        chosenModel = wanted; otherWrap.hidden = true;
      } else if (wanted) {
        chosenModel = ""; otherWrap.hidden = false; input.value = wanted;
      } else {
        const pick = menu.find((m) => m.recommended) || menu[0];
        chosenModel = pick ? bareName(pick.id, chosen()) : "";
        otherWrap.hidden = !!pick;
      }
      input.required = !otherWrap.hidden;
      hint.dataset.mode = note ? "note" : "count";
      if (note) hint.textContent = note;
      paintMenu();
    }

    async function load() {
      const request = ++sequence, p = chosen();
      button.disabled = true;
      close(false);
      if (ready[p] === false) {
        menu = []; chosenModel = ""; otherWrap.hidden = true;
        button.querySelector(".mb-name").textContent = "Not set up yet";
        hint.dataset.mode = "note";
        hint.textContent = notReadyText(p);
        refresh.disabled = false;
        return;
      }
      button.querySelector(".mb-name").textContent = "Loading models…";
      hint.textContent = "";
      refresh.disabled = true;
      try {
        const params = new URLSearchParams({ provider: p });
        if (agent) params.set("agent", agent);
        const result = await Agenti.get("models?" + params);
        if (request !== sequence) return;
        // An older server sends names only: show them as they are.
        const models = result.menu || (result.models || []).map((m) => ({ id: m, name: bareName(m, p), group: "main", effort: [], priced: true }));
        fill(models, models.length ? "" : "This provider offers no model the organization allows. An admin chooses them in Settings → Engagement, or choose “Other model…”.");
      } catch (err) {
        if (request !== sequence) return;
        fill([], Agenti.errorText(err) + " You can still choose “Other model…” and type a name; the launch checks it.");
      } finally {
        if (request === sequence) { refresh.disabled = false; button.disabled = false; }
      }
    }

    input.addEventListener("input", () => {
      wanted = input.value.trim();
      const typed = input.value.trim().split(":", 1)[0];
      input.setCustomValidity(IDS.includes(typed) && typed !== chosen()
        ? "Choose the provider that matches this model name." : "");
      paintButton();
    });
    radios.forEach((r) => r.addEventListener("change", () => {
      wanted = ""; input.value = ""; input.setCustomValidity(""); load();
    }));
    refresh.addEventListener("click", async () => { await paintReadiness(true); load(); });

    async function paintReadiness(fresh) {
      const providers = await status({ fresh });
      ready = {};
      for (const p of PROVIDERS) {
        const label = host.querySelector(`.provider-choice[data-provider="${p.id}"]`);
        const state = label.querySelector("[data-state]");
        const info = providers && providers[p.id];
        if (!info) { state.textContent = ""; label.classList.remove("not-ready"); label.hidden = false; continue; }
        ready[p.id] = !!info.ready;
        label.classList.toggle("not-ready", !info.ready);
        state.textContent = info.ready ? "Ready" : "Not set up";
      }
      const offered = PROVIDERS.filter((p) => ready[p.id]);
      // Readiness unknown, or nothing set up: show every provider, so the
      // tiles themselves say what is missing. Otherwise offer only the ready ones.
      const shown = offered.length ? offered : PROVIDERS;
      for (const p of PROVIDERS) host.querySelector(`.provider-choice[data-provider="${p.id}"]`).hidden = !shown.includes(p);
      if (offered.length && !offered.some((p) => p.id === chosen())) {
        const order = [rememberedProvider, lastProvider()];
        choose((order.map((pid) => offered.find((p) => p.id === pid)).find(Boolean) || offered[0]).id);
      }
      const single = offered.length === 1;
      choices.hidden = single;
      host.classList.toggle("single-provider", single);
      choices.style.setProperty("--n", String(shown.length));
      legend.classList.toggle("sr-only", single || compact);
      modelLabel.textContent = single ? `${offered[0].name} model` : "Model";
      fillRemembered();
    }
    paintReadiness(false).then(load);

    return {
      get value() {
        const value = (otherWrap.hidden ? chosenModel : input.value).trim(), p = chosen();
        return value ? (value.startsWith(p + ":") ? value : p + ":" + value) : "";
      },
      // "" = the model's own default (Auto, or a model with no effort setting).
      get effort() { return currentEffort(); },
      reportValidity() {
        if (!otherWrap.hidden) return input.reportValidity();
        if (!chosenModel) { button.focus(); return false; }
        return true;
      },
    };
  }

  return { PROVIDERS, EFFORT, status, mount, remember, rememberEffort, providerOf, describe, displayName, bareName, matchesAlias };
})();

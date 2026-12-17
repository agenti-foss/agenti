// First-run setup. Step 1 sends the setup
// code and a name to POST /setup/admin (no sign-in: nobody can sign in
// yet; the code, checked by agenti-authd, stands in for it) and gets back
// a one-time enrollment token. Step 2 is the ordinary enrollment page
// (password + 2FA). Step 3 is this page again, signed in.
document.addEventListener("DOMContentLoaded", async () => {
  const banner = document.getElementById("setup-banner");
  const checking = document.getElementById("setup-checking");
  const show = (id) => { checking.hidden = true; document.getElementById(id).hidden = false; };
  const step = (n) => document.querySelectorAll(".setup-progress li").forEach((li) => {
    const k = Number(li.dataset.step);
    li.classList.toggle("done", k < n);
    if (k === n) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
  });

  let st;
  try {
    st = await Agenti.get("auth/setup-status", { noRedirect: true });
  } catch (err) {
    checking.hidden = true;
    Agenti.banner(banner, "err", Agenti.errorText(err));
    return;
  }

  if (!st.setup_needed) {
    let me = null;
    try { me = await Agenti.get("auth/me", { noRedirect: true }); } catch (e) { /* not signed in */ }
    if (me && me.role === "admin") {
      step(3); show("setup-finish"); finish();
    } else {
      step(3); show("setup-done");
    }
    return;
  }
  step(1);
  if (!st.reachable) { show("setup-remote"); return; }

  const form = document.getElementById("setup-form");
  const nameInput = document.getElementById("setup-name");
  show("setup-form");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    banner.className = "banner err";
    const code = document.getElementById("setup-code").value.trim();
    const name = nameInput.value.trim();
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(name)) {
      Agenti.banner(banner, "err", "The username may use lowercase letters, digits, - or _, and must start with a letter or digit.");
      return;
    }
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      const r = await Agenti.post("setup/admin", { code, name }, { noRedirect: true });
      location.href = Agenti.linkUrl("enrol.html", r.enrolment_token, "setup=1");
    } catch (err) {
      Agenti.banner(banner, "err", Agenti.errorText(err));
      btn.disabled = false;
    }
  });

  // Step 3: everything optional, the dashboard one click away (user's notes,
  // 2026-12-17). A provider logo (its name on hover) opens the key field; the
  // key passphrase is asked for only once a key is typed and only on a machine
  // with no TPM; the vault is one link. Same route and approval as Settings →
  // AI providers.
  async function finish() {
    const $ = (id) => document.getElementById(id);
    const kBanner = $("finish-key-banner"), kForm = $("finish-key-form"), kInput = $("finish-key-input");
    const kBtn = $("finish-key-btn"), go = $("finish-go"), passWrap = $("finish-pass-wrap");
    const logos = [...document.querySelectorAll("#finish-key-provider .provider-logo")];
    const radios = logos.filter((el) => el.matches("button"));
    const providerOf = (id) => AgentiModels.PROVIDERS.find((p) => p.id === id);
    logos.forEach((el) => { el.innerHTML = Agenti.icon(providerOf(el.dataset.provider).icon, 26); });
    let needsPass = false, saved = false, chosen = "";

    // One primary button at a time: Skip until a provider is picked, Save while
    // a key is being typed, Go to the dashboard once one is saved.
    const paintGo = () => {
      go.textContent = saved ? "Go to the dashboard" : "Skip for now";
      go.classList.toggle("btn-primary", saved || kForm.hidden);
    };
    const paintPass = () => { passWrap.hidden = !(needsPass && !saved && kInput.value.trim()); };
    function choose(id) {
      const p = providerOf(id);
      chosen = id;
      radios.forEach((el) => {
        el.setAttribute("aria-checked", String(el.dataset.provider === id));
        el.tabIndex = el.dataset.provider === id ? 0 : -1;
      });
      kForm.hidden = false;
      $("finish-key-label").textContent = `${p.name} API key`;
      kInput.placeholder = p.keyHint;
      $("finish-key-get").href = p.keyUrl;
      $("finish-key-get").textContent = `Get a key from ${p.by}`;
      kBanner.className = "banner";
      paintGo();
      kInput.focus();
    }
    radios.forEach((el, i) => {
      el.tabIndex = i === 0 ? 0 : -1;
      el.addEventListener("click", () => choose(el.dataset.provider));
      el.addEventListener("keydown", (e) => {       // a radio group: arrows move along it
        const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
        if (!step) return;
        e.preventDefault();
        const next = radios[(i + step + radios.length) % radios.length];
        next.focus();
        choose(next.dataset.provider);
      });
    });
    kInput.addEventListener("input", paintPass);

    const paint = (d) => {
      if (d.api_key === "set") {
        saved = true;
        $("finish-key-title").textContent = "AI provider connected ✓";
        $("finish-key-hint").textContent = "A key is saved. Add other providers or replace it any time in Settings → AI providers.";
        kForm.hidden = true;
        $("finish-key-provider").hidden = true;
      }
      needsPass = !!(d.keys && d.keys.needs_passphrase && d.keys.state === "none");
      // Nothing to suggest when the data is already encrypted at rest.
      if (d.vault && d.vault !== "off") $("finish-vault").hidden = true;
      if (d.storage && d.storage.encrypted) $("finish-vault").hidden = true;
      paintPass();
      paintGo();
    };
    try { paint(await Agenti.get("dashboard")); } catch (e) { paintGo(); /* the steps still work */ }

    kForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const key = kInput.value.trim();
      const provider = chosen;
      const name = `${providerOf(provider).name} (${providerOf(provider).by})`;
      const keyErr = Agenti.keyProblem(provider, key);
      if (keyErr) { Agenti.banner(kBanner, "err", keyErr); return; }
      const passphrase = passWrap.hidden ? undefined : $("finish-pass").value;
      const bad = passWrap.hidden ? "" : Agenti.passphraseProblem(passphrase, { again: $("finish-pass2").value });
      if (bad) { Agenti.banner(kBanner, "err", bad); return; }
      kBtn.disabled = true;
      try {
        const r = await Agenti.approvePost("admin/api-key", { key, provider, passphrase }, {
          title: "Save the API key",
          description: `Confirm it's you to save this ${name} key for the organization's runs.`,
        });
        if (!r) { Agenti.banner(kBanner, "warn", "Canceled — nothing was saved."); return; }
        kForm.reset();
        Agenti.banner(kBanner, "ok", `${name} key saved.`);
        paint({ api_key: "set", vault: "off", keys: { state: "unlocked" } });
        go.focus();
      } catch (err) {
        Agenti.banner(kBanner, "err", Agenti.errorText(err));
      } finally {
        kBtn.disabled = false;
      }
    });
  }
});

// settings-platform.js — Settings → Platform and AI providers: the passkey domain wizard, policies,
// the vault, API key encryption, the provider cards and the update check. One section of the Settings page:
// settings.js calls it once, with what the sections share (`ctx`).

window.AgentiSettings = window.AgentiSettings || {};
AgentiSettings.platform = function (ctx) {
  const { esc, canManage, onPane, dashboard } = ctx;
  // A command to run on the host, with its copy button.
  const cmdLine = (cmd) => `<div class="copyable"><code class="cmd-block">${esc(cmd)}</code>${Agenti.copyButtonHtml(cmd, "Copy command")}</div>`;

  // ---------- Domain setup wizard for passkeys (admin) ----------
  // The one step this page deliberately does NOT turn into a button:
  // switching the deployment's own domain/certificate is a privileged,
  // root-level action (sudo agenti gui configure --hostname), the same as every
  // other deploy step in this project — an admin session being able to
  // trigger that from a web form would be a real, novel privilege surface
  // this platform's whole architecture has deliberately kept out of the
  // web tier's reach. What THIS wizard does: explain the exact DNS record,
  // build the exact command to copy, and — since turning the FEATURE on
  // once the domain exists is a narrow, already-safe API call
  // (admin/webauthn, see its own comment) — offer a real working button for
  // that one step, with a live status check driving which step to show.
  if (canManage) {
    document.getElementById("domain-setup-panel").hidden = false;
    document.getElementById("ds-current-host").textContent = location.hostname;

    const dsBanner = document.getElementById("ds-banner");
    const dsInput = document.getElementById("ds-domain-input");
    const dsCommand1 = document.getElementById("ds-command-1");
    const dsCommand2 = document.getElementById("ds-command-2");
    const dsEnableBtn = document.getElementById("ds-enable-btn");

    function dsRenderCommands() {
      const domain = dsInput.value.trim();
      const host = location.hostname;
      dsCommand1.textContent =
        "sudo rm -f /var/lib/agenti/tls/api.crt /var/lib/agenti/tls/api.key";
      dsCommand2.textContent = domain
        ? `sudo agenti gui configure --bind ${host} --tls --hostname ${domain}`
        : "enter a domain above to see the exact command";
    }
    dsInput.addEventListener("input", dsRenderCommands);
    dsRenderCommands();
    // Two independent copy buttons, each reading its OWN command's CURRENT
    // text — the function form of Agenti.copyButton exists for exactly
    // this, since the second command changes as the domain field is typed.
    dsCommand1.parentElement.appendChild(Agenti.copyButton(() => dsCommand1.textContent, "Copy command"));
    dsCommand2.parentElement.appendChild(Agenti.copyButton(() => dsCommand2.textContent, "Copy command"));

    // On load: the config passkeysUsable() already fetched; Recheck and
    // after turning it on: asked again.
    async function dsCheckStatus(fresh = false) {
      dsBanner.className = "banner";
      try {
        const cfg = await Agenti.webauthnConfig(fresh === true);
        const [kind, text, off, label] = !cfg.configured
          ? ["err", "No domain configured yet — complete steps 1 and 2 below.", true, "Turn on WebAuthn / passkeys"]
          : !cfg.enabled
            ? ["ok", `Domain configured (${cfg.rpId}). WebAuthn is still OFF — turn it on below.`, false, "Turn on WebAuthn / passkeys"]
            : ["ok", `All set — ${cfg.rpId}, WebAuthn is ON. Register a passkey under Security and test it.`, true, "Already on"];
        Agenti.banner(dsBanner, kind, text);
        dsEnableBtn.disabled = off;
        dsEnableBtn.textContent = label;
      } catch (err) {
        Agenti.banner(dsBanner, "err", Agenti.errorText(err));
      }
    }
    onPane("platform", () => dsCheckStatus());
    document.getElementById("ds-recheck-btn").addEventListener("click", () => dsCheckStatus(true));
    dsEnableBtn.addEventListener("click", async () => {
      dsEnableBtn.disabled = true;
      try {
        await Agenti.post("admin/webauthn", { enabled: true });
        await dsCheckStatus(true);
      } catch (err) {
        Agenti.banner(dsBanner, "err", Agenti.errorText(err));
        dsEnableBtn.disabled = false;
      }
    });
  }
  // ---------- Policies (admin, read-only: each shows the command that changes it) ----------
  if (canManage) {
    const panel = document.getElementById("limits-panel");
    panel.hidden = false;
    const policyList = document.getElementById("policy-list");

    // One policy as a list row: icon, the policy as the title with its
    // on/off badge, and the command that changes it as the subtitle.
    function polRow(ic, title, on, subHtml) {
      return `<div class="list-row"><span class="list-icon">${Agenti.icon(ic)}</span>
        <div class="list-main"><div class="list-title">${title}
          <span class="badge ${on ? "completed" : "incomplete"}" style="margin-left:6px;">${on ? "on" : "off"}</span></div>
          <div class="list-sub">${subHtml}</div></div></div>`;
    }
    async function paintPrices(known) {
      const panel = document.getElementById("prices-panel");
      const out = document.getElementById("prices-state");
      const bn = document.getElementById("prices-banner");
      panel.hidden = false;
      bn.innerHTML = "";
      let r = known;
      try {
        if (!r) { out.innerHTML = `<p class="hint">Loading…</p>`; r = await Agenti.get("admin/prices"); }
      } catch (err) {
        out.innerHTML = "";
        Agenti.banner(bn, "err", Agenti.errorText(err));
        return;
      }
      const secs = (iso) => (iso ? Date.parse(iso) / 1000 : 0);
      const lists = (r.lists || []).map((l) => l.source === "signed"
        ? `<li>Downloaded, signed: prices as of <strong>${esc(l.as_of)}</strong> <span class="muted">(signed ${esc(Agenti.ago(secs(l.signed_at)))})</span></li>`
        : `<li>Shipped with this version of Agenti: prices as of <strong>${esc(l.as_of)}</strong></li>`).join("");
      const intro = (r.lists || []).length > 1 ? "Agenti uses the newer of these lists, model by model." : "Agenti works out what runs cost with this price list.";
      const parts = [`<p>${intro} A price an admin sets in Settings → Engagement comes first.</p><ul class="price-lists">${lists}</ul>`];
      if (!r.enabled) {
        parts.push(`<p class="hint">The daily update is off, so prices change only when Agenti is updated, and no request is made. To turn it on, run on the host:</p>${cmdLine(r.enable_command)}`);
      } else if (r.last_check) {
        const lc = r.last_check;
        parts.push(`<p class="hint">Last checked ${esc(Agenti.ago(secs(lc.at)))}${lc.ok ? (lc.result === "installed" ? ": a newer list was installed." : ": the list is current.") : "."}</p>`);
        if (!lc.ok) Agenti.banner(bn, "warn", `The last download failed: ${lc.error || "unknown problem"}. Runs keep the prices above.`);
      } else {
        parts.push(`<p class="hint">On, not checked yet: the first check runs within a day, or now.</p>`);
      }
      if (r.stale && (!r.last_check || r.last_check.ok)) {
        Agenti.banner(bn, "warn", "No signed price list from the last week. Runs keep the prices above, which may be out of date.");
      }
      const unpriced = Object.entries(r.unpriced || {});
      if (unpriced.length) {
        parts.push(`<p><strong>No price yet:</strong> ${unpriced.map(([, ms]) => ms.map((m) => esc(m.name)).join(", ")).join(", ")}.</p>
          <p class="hint">Operators can still use them: their runs are held to turn and time limits, and their cost shows as not tracked until a price list has them or an admin adds a price (Settings → Engagement → Advanced: model prices).</p>`);
      }
      if (r.models_note) parts.push(`<p class="hint">${esc(r.models_note)}</p>`);
      out.innerHTML = parts.join("");
      document.getElementById("prices-check-row").hidden = !r.enabled;
    }
    async function paintPolicies() {
      if (!policyList.children.length) policyList.innerHTML = `<p class="hint">Loading…</p>`;
      try {
        const pol = await Agenti.get("admin/policy");
        const rows = [];
        // Two different separations of duty, named so they can't be confused.
        const sa = pol["engagement-second-approver"] === "on";
        rows.push(polRow("users", "Second approver for engagement changes", sa,
            `A saved change waits until a different admin approves it; until then, runs must fit both versions. Needs two admins: <code>sudo agenti admin set-policy engagement-second-approver ${sa ? "off" : "on"}</code>`));
        const rsa = pol["require-separate-approver"] === "on";
        rows.push(polRow("users", "Approver can't start runs", rsa,
            `Whoever approved the engagement can't also start a run against it: <code>sudo agenti admin set-policy require-separate-approver ${rsa ? "off" : "on"}</code>`));
        // require-2fa: platform default (ON unless set off) and per-account
        // exemptions — every row a set-policy command, since
        // weakening authentication is refused to the web tier by design.
        const tfa = pol["require-2fa"] !== "off";
        const exempt = Object.keys(pol).filter((k) => /^require-2fa:/.test(k)).map((k) =>
          `<div class="hint" style="margin:2px 0 0;">${esc(k.slice("require-2fa:".length))}: <span class="badge ${pol[k] === "off" ? "incomplete" : "completed"}">${esc(pol[k])}</span>
             <code>sudo agenti admin set-policy ${esc(k)} ${pol[k] === "off" ? "on" : "off"}</code></div>`).join("");
        rows.push(polRow("shield", "Two-factor authentication required", tfa,
            `<code>sudo agenti admin set-policy require-2fa ${tfa ? "off" : "on"}</code>
            <details class="disclosure" style="margin-top:4px;"><summary>Per account</summary>
              <div class="hint" style="margin:6px 0 0;">${exempt || '<span class="muted">No per-account settings.</span>'}</div>
              <div class="hint" style="margin:2px 0 0;">Exempt one account: <code>sudo agenti admin set-policy require-2fa:&lt;name&gt; off</code></div>
            </details>`));
        // WebAuthn/passkeys: status only here (read-only, like every other
        // row on this card) — the actual walkthrough, including the one
        // real working toggle button, lives in the dedicated "Set up your
        // own domain for passkeys" panel below, so there is exactly one
        // place to turn it on rather than two controls that could drift.
        const ucOn = pol["update-check"] === "on";
        rows.push(polRow("download", "Update checking (asks GitHub when you click)", ucOn,
            `Off by default. <code>sudo agenti admin set-policy update-check ${ucOn ? "off" : "on"}</code>`));
        const puOn = pol["price-update"] === "on";
        rows.push(polRow("coin", "Daily model price update (downloads a signed list from GitHub)", puOn,
            `Off by default. <code>sudo agenti admin set-policy price-update ${puOn ? "off" : "on"}</code>`));
        const webauthnOn = pol["webauthn-enabled"] === "on";
        rows.push(polRow("fingerprint", "Passkey sign-in", webauthnOn, "Turned on from the domain panel below."));

        policyList.className = "list";
        policyList.innerHTML = rows.join("");
        // A copy button after every command shown on these cards.
        policyList.querySelectorAll("code").forEach((c) => {
          if (/^sudo /.test(c.textContent)) c.insertAdjacentHTML("afterend", Agenti.copyButtonHtml(c.textContent, "Copy command"));
        });
      } catch (err) {
        policyList.innerHTML = `<p class="hint warn">${esc(Agenti.errorText(err))}</p>`;
      }
    }
    onPane("platform", paintPolicies);

    // Vault (decisions 5 and 6, audit run 1): what protects the data now, and
    // the one vault action the web may take — turning it on, behind a fresh
    // admin re-authentication. The passphrase goes to the server in the request
    // body and reaches root on stdin; nothing stores it.
    const vPanel = document.getElementById("vault-panel");
    vPanel.hidden = false;
    const vState = document.getElementById("vault-state");
    const vBanner = document.getElementById("vault-banner");
    const vBtn = document.getElementById("vault-on-btn");
    const vDlg = document.getElementById("vault-dialog");
    const vForm = document.getElementById("vault-form");
    const vFormBanner = document.getElementById("vault-form-banner");
    async function paintVault(fresh) {
      try {
        const d = await dashboard(fresh);
        const st = d.storage || {};
        document.getElementById("vault-on-row").hidden = d.vault !== "off";
        if (d.vault === "unlocked") {
          vState.innerHTML = `<p><strong>The vault is on and unlocked.</strong> Locking, unlocking, changing the passphrase and turning it off are done at the server's terminal (<code>sudo agenti vault --help</code>).</p>`;
        } else if (d.vault === "locked") {
          vState.innerHTML = `<p><strong>The vault is locked.</strong> Unlock it at the server: <code>sudo agenti vault unlock</code></p>`;
        } else if (st.encrypted) {
          vState.innerHTML = `<p>The vault is off, but this server's disk is encrypted (full-disk encryption), so the data is encrypted at rest. You can still add the vault.</p>`;
        } else {
          vState.innerHTML = "";
          Agenti.banner(vBanner, "warn", "");
          vBanner.innerHTML = "<strong>Data from agents is currently not encrypted.</strong> Reports, scans and attached files are plain files on this server's disk.";
          await Agenti.dismissibleBanner(vBanner, "vault-unencrypted");
        }
      } catch (err) {
        Agenti.banner(vBanner, "err", Agenti.errorText(err));
      }
    }
    onPane("platform", () => paintVault());
    vBtn.addEventListener("click", () => {
      vForm.reset(); vFormBanner.className = "banner err";
      vDlg.showModal();
    });
    vForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const pass = document.getElementById("vault-pass").value;
      const pass2 = document.getElementById("vault-pass2").value;
      const size = document.getElementById("vault-size").value;
      const bad = Agenti.passphraseProblem(pass, { again: pass2, ack: document.getElementById("vault-ack") });
      if (bad) { Agenti.banner(vFormBanner, "err", bad); return; }
      vDlg.close();
      vBtn.disabled = true;
      Agenti.banner(vBanner, "ok", "Turning the vault on — this takes a few minutes. Keep this page open.");
      try {
        const r = await Agenti.approvePost("admin/vault/enable", { size, passphrase: pass }, {
          title: "Turn on the vault",
          description: `Confirm it's you to create a ${size.replace("G", " GB")} encrypted vault and move the data into it.`,
        });
        if (!r) { Agenti.banner(vBanner, "warn", "Canceled — nothing was changed."); return; }
        Agenti.banner(vBanner, "ok", "The vault is on. After every restart of the server, someone must unlock it at its terminal: sudo agenti vault unlock");
        await paintVault(true);
      } catch (err) {
        Agenti.banner(vBanner, "err", Agenti.errorText(err));
      } finally {
        vBtn.disabled = false;
        vForm.reset();
      }
    });

    // API key encryption: the keys are always
    // encrypted; this says how they unlock, and offers the two things the web
    // may do, each behind a fresh re-authentication: unlock them after a
    // restart (passphrase seal), or set the first key passphrase on a box
    // upgraded from before 0.1.4 with no TPM and no vault. The passphrase goes
    // to the server in the request body and reaches root on stdin.
    const kPanel = document.getElementById("keys-panel");
    kPanel.hidden = false;
    const kState = document.getElementById("keys-state");
    const kBanner = document.getElementById("keys-banner");
    const kRow = document.getElementById("keys-action-row");
    const kBtn = document.getElementById("keys-action-btn");
    const kDlg = document.getElementById("keys-dialog");
    const kForm = document.getElementById("keys-form");
    const kFormBanner = document.getElementById("keys-form-banner");
    let kMode = "";
    const SEALED_BY = {
      tpm2: "this server's TPM security chip. They unlock by themselves when it starts; nothing to do.",
      vault: "the vault. Unlocking the vault unlocks them too.",
      passphrase: "a key passphrase. After every restart of the server, an admin unlocks them here.",
    };
    async function paintKeys(fresh) {
      try {
        const d = await dashboard(fresh);
        const k = d.keys || {};
        kBanner.className = "banner";
        kRow.hidden = true; kMode = "";
        if (k.state === "unlocked") {
          kState.innerHTML = `<p><strong>Encrypted and unlocked.</strong> Sealed by ${esc(SEALED_BY[k.seal] || "")}</p>`;
        } else if (k.state === "locked") {
          kState.innerHTML = `<p>Sealed by ${esc(SEALED_BY[k.seal] || "")}</p>`;
          if (k.seal === "vault") {
            Agenti.banner(kBanner, "err", "The API keys are locked with the vault, so no run can start. Unlock the vault at the server: sudo agenti vault unlock");
          } else {
            Agenti.banner(kBanner, "err", "The API keys are locked after a restart, so no run can start until they are unlocked.");
            kMode = "unlock"; kRow.hidden = false; kBtn.lastChild.textContent = "Unlock the keys";
          }
        } else if (k.state === "plain") {
          kState.innerHTML = "";
          Agenti.banner(kBanner, "warn", "");
          kBanner.innerHTML = "<strong>The API keys are not encrypted yet.</strong> They were saved before this version, and this server has no TPM security chip and no vault. Set a key passphrase to encrypt them.";
          kMode = "seal"; kRow.hidden = false; kBtn.lastChild.textContent = "Set a key passphrase";
        } else {
          kState.innerHTML = `<p>No key is saved yet. ${k.needs_passphrase
            ? "This server has no TPM security chip and the vault is off, so saving the first key also asks for a key passphrase."
            : `The first key will be sealed by ${k.tpm ? "this server's TPM security chip" : "the vault"}.`}</p>`;
        }
      } catch (err) {
        Agenti.banner(kBanner, "err", Agenti.errorText(err));
      }
    }
    onPane("platform", () => paintKeys());
    kBtn.addEventListener("click", () => {
      kForm.reset(); kFormBanner.className = "banner err";
      const seal = kMode === "seal";
      document.getElementById("keys-dialog-title").lastChild.textContent = seal ? "Set a key passphrase" : "Unlock the API keys";
      document.getElementById("keys-dialog-intro").innerHTML = seal
        ? `<p>The saved API keys are encrypted with this passphrase and the unencrypted files are deleted.</p>
           <ul class="hint" style="margin:0; padding-left:1.2em;">
             <li>After <strong>every restart</strong> of the server, an admin types it here (or runs <code>sudo agenti keys unlock</code>). Until then no run can start.</li>
             <li>Copies saved before may linger in the disk's free space: replace those keys at the provider afterwards.</li>
           </ul>`
        : `<p>Type the key passphrase. The keys stay unlocked until the server restarts.</p>`;
      document.getElementById("keys-pass2-field").hidden = !seal;
      document.getElementById("keys-ack-row").hidden = !seal;
      document.getElementById("keys-submit").lastChild.textContent = seal ? "Encrypt the keys" : "Unlock";
      kDlg.showModal();
      document.getElementById("keys-pass").focus();
    });
    kForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const seal = kMode === "seal";
      const pass = document.getElementById("keys-pass").value;
      const bad = Agenti.passphraseProblem(pass, seal
        ? { again: document.getElementById("keys-pass2").value, ack: document.getElementById("keys-ack") } : {});
      if (bad) { Agenti.banner(kFormBanner, "err", bad); return; }
      kDlg.close();
      kBtn.disabled = true;
      try {
        const r = await Agenti.approvePost(`admin/keys/${seal ? "seal" : "unlock"}`, { passphrase: pass }, {
          title: seal ? "Encrypt the API keys" : "Unlock the API keys",
          description: seal ? "Confirm it's you to encrypt the API keys with this passphrase."
                            : "Confirm it's you to unlock the API keys so runs can start.",
        });
        if (!r) { Agenti.banner(kBanner, "warn", "Canceled. Nothing was changed."); return; }
        await paintKeys(true);
        Agenti.banner(kBanner, "ok", seal ? "The API keys are encrypted. Replace keys saved before at the provider when you can."
                                         : "The API keys are unlocked. Runs can start.");
      } catch (err) {
        Agenti.banner(kBanner, "err", Agenti.errorText(err));
      } finally {
        kBtn.disabled = false;
        kForm.reset();
      }
    });

    // Settings → AI providers: one card per provider (models.js holds the
    // list). Saving goes behind a fresh re-authentication bound to the
    // provider, address and key (model_registry.secret_digest); the key goes to
    // the server in the request body and reaches root on stdin. Nothing here
    // ever receives a key back: readiness is a yes/no from GET models?status.
    const pList = document.getElementById("providers-list");
    const relayCmd = (address) => {
      try {
        const u = new URL(address);
        if (!/^https?:$/.test(u.protocol) || !u.hostname) return "";
        return `sudo agenti admin relay allow ${u.hostname}:${u.port || (u.protocol === "https:" ? 443 : 80)}`;
      } catch (e) { return ""; }
    };
    pList.innerHTML = AgentiModels.PROVIDERS.map((p) => {
      const local = !!p.selfHosted;
      return `
      <div class="panel provider-card" data-provider="${p.id}">
        <div class="provider-card-head">
          <span class="cat-icon" aria-hidden="true">${Agenti.icon(p.icon, 18)}</span>
          <div><h2>${esc(p.name)}</h2><p class="hint">${esc(p.by)}</p></div>
          <span class="badge incomplete" data-badge>Checking…</span>
        </div>
        <p class="hint" style="margin-top:var(--space-3);">${esc(p.blurb)}</p>
        <form class="provider-form" autocomplete="off">
          ${local ? `
          <div class="field wide">
            <label for="pv-${p.id}-address">Server address</label>
            <input id="pv-${p.id}-address" type="url" required spellcheck="false" placeholder="http://model.example.com:11434/v1">
          </div>` : ""}
          <div class="field">
            <label for="pv-${p.id}-key">API key${local ? ' <span class="hint">(optional)</span>' : ""}</label>
            <input id="pv-${p.id}-key" type="password" ${local ? "" : "required"} spellcheck="false" autocomplete="off" placeholder="${esc(p.keyHint)}">
          </div>
          <div class="key-pass-fields" data-pass hidden>
            <p class="hint">This server has no TPM security chip, so the first key is encrypted with a key passphrase. After every restart, an admin unlocks the keys with it (Settings → Platform). Store it somewhere safe.</p>
            <div class="field">
              <label for="pv-${p.id}-pass">Key passphrase</label>
              <input id="pv-${p.id}-pass" type="password" minlength="12" maxlength="512" autocomplete="off" placeholder="12+ characters">
            </div>
            <div class="field">
              <label for="pv-${p.id}-pass2">The same passphrase again</label>
              <input id="pv-${p.id}-pass2" type="password" minlength="12" maxlength="512" autocomplete="off">
            </div>
          </div>
          <button type="submit" class="btn btn-primary" data-save data-icon="key">Save</button>
        </form>
        ${local ? `
        <div class="field" data-relay hidden style="margin-top:var(--space-3);">
          <p class="hint">Agents reach a model server only through Agenti's relay. Allow this one once, on the server:</p>
          <div data-relay-cmd></div>
        </div>` : ""}
        <div class="banner" data-banner></div>
        <div class="provider-foot">
          <button type="button" class="btn btn-sm" data-check data-icon="refresh">Check connection</button>
          <span class="check-result" data-result aria-live="polite"></span>
          ${p.keyUrl ? `<a href="${esc(p.keyUrl)}" target="_blank" rel="noopener noreferrer">Get a ${esc(p.name)} API key ${Agenti.icon("open", 12)}</a>` : ""}
        </div>
      </div>`;
    }).join("");
    applyIcons(pList);

    async function paintProviders(fresh) {
      // The first key on a box with no TPM and no vault asks for the key
      // passphrase that seals it (keystore.py).
      const [providers, dk] = await Promise.all([
        AgentiModels.status({ fresh: true }),
        dashboard(fresh).then((d) => d.keys || {}).catch(() => ({})),
      ]);
      const askPass = !!(dk.needs_passphrase && dk.state === "none");
      pList.querySelectorAll("[data-pass]").forEach((el) => { el.hidden = !askPass; });
      for (const p of AgentiModels.PROVIDERS) {
        const card = pList.querySelector(`[data-provider="${p.id}"]`);
        const badge = card.querySelector("[data-badge]");
        const info = providers && providers[p.id];
        const save = card.querySelector("[data-save]");
        if (!info) { badge.className = "badge incomplete"; badge.textContent = "Unknown"; continue; }
        badge.className = "badge " + (info.ready ? "completed" : "incomplete");
        badge.textContent = info.ready ? (p.selfHosted ? "Address saved" : "Key saved") : "Not set up";
        save.lastChild.textContent = (info.ready ? "Replace" : "Save") + (p.selfHosted ? "" : " key");
        card.querySelector("[data-check]").disabled = !info.ready;
      }
    }
    onPane("providers", () => paintProviders());

    for (const p of AgentiModels.PROVIDERS) {
      const card = pList.querySelector(`[data-provider="${p.id}"]`);
      const form = card.querySelector("form");
      const keyEl = card.querySelector(`#pv-${p.id}-key`);
      const addrEl = card.querySelector(`#pv-${p.id}-address`);
      const banner = card.querySelector("[data-banner]");
      const result = card.querySelector("[data-result]");
      const save = card.querySelector("[data-save]");
      if (addrEl) {
        const relay = card.querySelector("[data-relay]"), relayHost = card.querySelector("[data-relay-cmd]");
        addrEl.addEventListener("input", () => {
          const cmd = relayCmd(addrEl.value.trim());
          relay.hidden = !cmd;
          if (cmd) relayHost.innerHTML = cmdLine(cmd);
        });
      }
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const key = keyEl.value.trim();
        const base_url = addrEl ? addrEl.value.trim() : "";
        if (!p.selfHosted && !key) { Agenti.banner(banner, "err", `Paste the ${p.name} API key first.`); keyEl.focus(); return; }
        const keyErr = key ? Agenti.keyProblem(p.id, key) : "";      // first-run setup's rule too
        if (keyErr) { Agenti.banner(banner, "err", keyErr); keyEl.focus(); return; }
        if (addrEl && !relayCmd(base_url)) { Agenti.banner(banner, "err", "Enter the server's full address, starting with http:// or https://, e.g. http://model.example.com:11434/v1"); addrEl.focus(); return; }
        const passBox = card.querySelector("[data-pass]");
        const passphrase = passBox.hidden ? undefined : card.querySelector(`#pv-${p.id}-pass`).value;
        const bad = passBox.hidden ? "" : Agenti.passphraseProblem(passphrase, { again: card.querySelector(`#pv-${p.id}-pass2`).value });
        if (bad) { Agenti.banner(banner, "err", bad); return; }
        save.disabled = true;
        try {
          const r = await Agenti.approvePost("admin/api-key", { key, provider: p.id, base_url, passphrase }, {
            title: `Save the ${p.name} settings`,
            description: `Confirm it's you to save the organization's ${p.name} ${p.noun}. Runs started from now on use it.`,
          });
          if (!r) { Agenti.banner(banner, "warn", "Canceled — nothing was changed."); return; }
          form.reset();
          if (addrEl) addrEl.dispatchEvent(new Event("input"));
          Agenti.banner(banner, "ok", `Saved. Runs started from now on use this ${p.noun}. Use Check connection to confirm it works.`);
          result.textContent = ""; result.className = "check-result";
          await paintProviders(true);
          await paintKeys();
        } catch (err) {
          Agenti.banner(banner, "err", Agenti.errorText(err));
        } finally { save.disabled = false; }
      });
      card.querySelector("[data-check]").addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true; result.className = "check-result"; result.textContent = "Asking the provider…";
        try {
          const d = await Agenti.get("models?" + new URLSearchParams({ provider: p.id }));
          const n = (d.models || []).length;
          result.className = "check-result ok";
          // Listing models costs nothing, so it cannot tell an account with no
          // credit left from one with plenty: say so, since that is the next
          // refusal a run meets (user's notes, 2026-12-17).
          const credit = p.selfHosted ? "" : " This check can't see the account's credit: if runs stop for lack of credit, add some with the provider.";
          result.textContent = (n ? `Working: ${n} model${n === 1 ? "" : "s"} ready for operators.`
            : "Working, but no model is offered to operators. An admin chooses them in Settings → Engagement.") + credit;
        } catch (err) {
          result.className = "check-result err"; result.textContent = Agenti.errorText(err);
        } finally { btn.disabled = false; }
      });
    }

    // Model prices (price_list.py): which lists are in force, the last daily
    // check, and allowed models with no price. "Check now" downloads only when
    // root switched the price-update policy on.
    onPane("platform", () => paintPrices());
    document.getElementById("prices-check-btn").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const r = await Agenti.post("admin/prices/update", {});
        paintPrices(r);
      } catch (err) {
        Agenti.banner(document.getElementById("prices-banner"), "err", Agenti.errorText(err));
      } finally { btn.disabled = false; }
    });

    // Updates: report-only. The button calls GET admin/update-check, which asks GitHub
    // only if root switched the policy on; otherwise it answers with the command to enable it.
    const upPanel = document.getElementById("updates-panel");
    upPanel.hidden = false;
    const upBtn = document.getElementById("updates-check-btn");
    const upOut = document.getElementById("updates-result");
    const upBanner = document.getElementById("updates-banner");
    upBtn.addEventListener("click", async () => {
      upBtn.disabled = true;
      upBanner.innerHTML = "";
      upOut.innerHTML = `<p class="hint">Checking…</p>`;
      try {
        const r = await Agenti.get("admin/update-check");
        const inst = esc(r.installed || "unknown");
        if (!r.enabled) {
          upOut.innerHTML = `<p>Update checking is off, so no request was made. Installed version: <strong>${inst}</strong>.</p>
            <p class="hint">To allow it, run on the host:</p>${cmdLine(r.enable_command)}`;
        } else if (!r.checked) {
          upOut.innerHTML = "";
          Agenti.banner(upBanner, "warn", `Could not check for updates: ${r.error || "unknown problem"}.`);
        } else if (r.update_available) {
          upOut.innerHTML = `<p>Installed <strong>${inst}</strong>. A newer version, <strong>${esc(r.latest)}</strong>, is available.</p>
            <p class="hint">Nothing has been installed. To update, run on the host:</p>${cmdLine(r.install_command)}
            ${r.release_url ? `<p class="hint"><a href="${esc(r.release_url)}" target="_blank" rel="noopener noreferrer">Release notes</a></p>` : ""}`;
        } else {
          upOut.innerHTML = `<p>Installed <strong>${inst}</strong>. You are up to date (latest release: ${esc(r.latest)}).</p>`;
        }
      } catch (err) {
        upOut.innerHTML = "";
        Agenti.banner(upBanner, "err", Agenti.errorText(err));
      } finally {
        upBtn.disabled = false;
      }
    });
  }
};

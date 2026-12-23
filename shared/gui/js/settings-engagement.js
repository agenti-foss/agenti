// settings-engagement.js — Settings → Engagement: the card, the dialog (current | pending, approve,
// reject, withdraw) and the organization instructions. One section of the Settings page:
// settings.js calls it once, with what the sections share (`ctx`).

window.AgentiSettings = window.AgentiSettings || {};
AgentiSettings.engagement = function (ctx) {
  const { esc, linesOf, me, canReadIam, canEditEngagement, canApproveEngagement, showEngagementBtn, onPane, stoppedNote } = ctx;

  // ---------- Engagement (admin) ----------
  // The organization's ONE engagement record: client, authorization, the
  // scope every agent is narrowed from, the validity window and the
  // operational policy (caps, models). A card summarizes it; the dialog
  // edits it:
  //   * the second-approver policy OFF (default): one "Save and close", one
  //     confirmation — the save also records you as its approver;
  //   * ON: a save becomes a pending change that ANOTHER admin approves or
  //     rejects (its author may withdraw it). The card gets an amber outline
  //     and says so; the dialog shows Current | Pending. Until it is decided,
  //     runs must fit both versions. Caps, models and prices apply at once.
  // Nothing is ever lost by pressing the wrong button: Approve and Reject
  // are offered only while the form shows the change exactly as submitted.
  if (showEngagementBtn) {
    const engDlg = document.getElementById("engagement-dialog");
    const engForm = document.getElementById("engagement-form");
    const engBanner = document.getElementById("engagement-banner");
    const engStatus = document.getElementById("engagement-status");
    const engSaveBtn = document.getElementById("engagement-save");
    const engApproveBtn = document.getElementById("engagement-approve");
    const engApprovePendingBtn = document.getElementById("engagement-approve-pending");
    const engRejectBtn = document.getElementById("engagement-reject-pending");
    const engWithdrawBtn = document.getElementById("engagement-withdraw-pending");
    const engToggle = document.getElementById("eng-view-toggle");
    const rejectField = document.getElementById("eng-reject-field");
    const $id = (id) => document.getElementById(id);
    const when = (ts) => { const a = ts ? Agenti.ago(ts) : ""; return /ago|now/.test(a) ? a : a ? `on ${a}` : ""; };
    let data = null;            // GET /engagement, as opened
    let view = "current";       // which version the form shows
    let snapshot = "";          // the form as filled, to know if it was edited
    let clearCeilings = new Set();
    // Which ceilings the admin asked to revert to the platform default this
    // dialog session (Reset button) — "blank" already means "leave it alone".
    engForm.querySelectorAll("[data-clear-ceiling]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.clearCeiling;
        clearCeilings.add(key);
        const input = $id(`eng2-${key}-ceiling`);
        input.value = "";
        input.disabled = true;
        btn.hidden = true;
        refreshButtons();
      });
    });

    // ---- the record <-> the form ----
    const FIELD_IDS = { engagement_id: "eng2-id", client: "eng2-client", authorizing_party: "eng2-party",
      authorizing_title: "eng2-title", valid_from: "eng2-from",
      valid_until: "eng2-until", emergency_contact: "eng2-contact", notes: "eng2-notes" };
    const LIST_IDS = { "scope.cidr.in_scope": "eng2-cidr-in", "scope.cidr.out_of_scope": "eng2-cidr-out",
      "scope.domain.in_scope": "eng2-domain-in", "scope.domain.out_of_scope": "eng2-domain-out",
      redact: "eng2-redact" };
    const pick = (rec, path) => path.split(".").reduce((o, k) => (o || {})[k], rec);
    function fillAuth(rec) {
      rec = rec || {};
      for (const [k, id] of Object.entries(FIELD_IDS)) $id(id).value = rec[k] || "";
      for (const [k, id] of Object.entries(LIST_IDS)) $id(id).value = (pick(rec, k) || []).join("\n");
      $id("eng2-capture").checked = !!rec.capture_payloads;
      $id("eng2-exploitation-enabled").checked = (rec.enabled_capabilities || []).includes("exploit");
      $id("eng2-retention").value = rec.retention_days || 0;
      // Exceptions fold away unless there are some: then they are shown.
      $id("eng-exceptions").open = !!($id("eng2-cidr-out").value || $id("eng2-domain-out").value);
    }
    function fillPolicy(rec) {
      // Values: what the record itself sets (blank = the platform default);
      // placeholders: the platform default a Reset goes back to.
      const pol = (rec || {}).policy || {};
      const def = data.platform_default_policy || {};
      const set = (id, v, ph) => { const el = $id(id); el.value = v != null ? v : ""; el.placeholder = ph; el.disabled = false; };
      set("eng2-turns-ceiling", pol.max_turns_ceiling, `default ${def.max_turns_ceiling ?? 40}`);
      set("eng2-budget-ceiling", pol.max_budget_usd_ceiling, `default $${def.max_budget_usd_ceiling ?? 10}`);
      // In hours or minutes: "default 3600" did not fit its field.
      const sec = def.timeout_s_ceiling ?? 3600;
      set("eng2-timeout-ceiling", pol.timeout_s_ceiling,
        `default ${sec % 3600 === 0 ? `${sec / 3600} h` : sec % 60 === 0 ? `${sec / 60} min` : `${sec} s`}`);
      // A record with no list of its own uses the platform's (every provider's models).
      modelEntries = [...(pol.allowed_models && pol.allowed_models.length ? pol.allowed_models : (def.allowed_models || []))];
      paintPrices(pol.model_prices || {});
      paintModels();
    }
    // The allowed list is data, not the checkboxes: they arrive after the
    // dialog opens (each provider's live list), and must not read as an edit.
    const formState = () => JSON.stringify([...engForm.querySelectorAll("input, textarea")]
      .filter((el) => el.id && !el.closest("#eng-reject-field") && !el.closest("#eng2-models"))
      .map((el) => (el.type === "checkbox" ? el.checked : el.value)).concat([...clearCeilings], [[...modelEntries].sort()]));

    // ---- Models operators can use: a checkbox list per provider ----
    // (user's notes, 2026-12-17: "the admins simply check the boxes"). Each
    // provider: "All <provider> models" (= provider:*), or, unticked, its
    // live models one by one with their readable names.
    let modelEntries = [];
    const modelLists = {};      // provider -> Promise of its menu (GET models?all=true), asked once
    const wild = (p) => `${p}:*`;
    const entryProvider = (e) => AgentiModels.providerOf(String(e).endsWith(":*") ? String(e).slice(0, -2) + ":x" : e);
    const entryCovers = (e, m, p) => {
      const bare = AgentiModels.bareName(m.id, p);
      return e === m.id || AgentiModels.bareName(e, p) === bare || AgentiModels.matchesAlias(e, bare);
    };
    function listFor(p) {
      modelLists[p] = modelLists[p] || Agenti.get(`models?${new URLSearchParams({ provider: p, all: "true" })}`)
        .then((r) => r.menu || (r.models || []).map((id) => ({ id, name: AgentiModels.bareName(id, p), group: "main" })))
        .catch((err) => { delete modelLists[p]; throw err; });
      return modelLists[p];
    }
    async function paintModels() {
      const host = $id("eng2-models");
      const status = await AgentiModels.status().catch(() => null) || {};
      host.innerHTML = AgentiModels.PROVIDERS.map((p) => {
        const info = status[p.id] || {};
        const all = modelEntries.includes(wild(p.id));
        return `<div class="eng-provider" data-provider="${p.id}">
          <label class="check-row eng-provider-all">
            <input type="checkbox" id="eng2-all-${p.id}" ${all ? "checked" : ""}>
            <span class="cat-icon" aria-hidden="true">${Agenti.icon(p.icon, 14)}</span>
            <span><span class="check-title">All ${esc(p.id === "local" ? "self-hosted" : p.name)} models</span>
              ${info.ready === false ? `<span class="hint"> · not set up yet (Settings → AI providers)</span>` : ""}</span>
          </label>
          <div class="eng-provider-models" ${all ? "hidden" : ""}></div>
        </div>`;
      }).join("");
      for (const p of AgentiModels.PROVIDERS) {
        const box = host.querySelector(`[data-provider="${p.id}"]`);
        box.querySelector(`#eng2-all-${p.id}`).addEventListener("change", (e) => toggleAll(p.id, e.target.checked));
        if (!modelEntries.includes(wild(p.id))) paintProviderModels(p, box.querySelector(".eng-provider-models"), status[p.id]);
      }
    }
    async function paintProviderModels(p, el, info) {
      el.hidden = false;
      const mine = modelEntries.filter((e) => entryProvider(e) === p.id);
      let menu = [];
      if (info && info.ready === false) {
        el.innerHTML = `<p class="hint">Set this provider up in Settings → AI providers to choose its models.</p>`;
      } else {
        el.innerHTML = `<p class="hint">Loading ${esc(p.name)} models…</p>`;
        try { menu = await listFor(p.id); } catch (err) {
          el.innerHTML = `<p class="hint">${esc(Agenti.errorText(err))}</p>`;
        }
      }
      // Entries the key does not list right now stay visible, so nothing is dropped unseen.
      const unlisted = mine.filter((e) => !menu.some((m) => entryCovers(e, m, p.id)));
      const rows = menu.map((m) => ({ id: m.id, name: m.name, more: m.group !== "main", on: mine.some((e) => entryCovers(e, m, p.id)) }))
        .concat(unlisted.map((e) => ({ id: e, name: AgentiModels.bareName(e, p.id), note: "not offered by the key right now", on: true })));
      if (!rows.length) { if (menu.length === 0 && !(info && info.ready === false) && !el.querySelector(".hint")) el.innerHTML = `<p class="hint">No model listed.</p>`; return; }
      const cb = (r, i) => `<label class="check-row eng-model">
          <input type="checkbox" id="eng2-m-${p.id}-${i}" data-model="${esc(r.id)}" ${r.on ? "checked" : ""}>
          <span>${esc(r.name)}${r.note ? ` <span class="hint">· ${esc(r.note)}</span>` : ""}</span></label>`;
      const main = rows.filter((r) => !r.more), more = rows.filter((r) => r.more);
      el.innerHTML = `<div class="eng-model-grid">${main.map((r) => cb(r, rows.indexOf(r))).join("")}</div>`
        + (more.length ? `<details class="eng-more"${more.some((r) => r.on) ? " open" : ""}><summary>More ${esc(p.name)} models (${more.length})</summary>
            <div class="eng-model-grid">${more.map((r) => cb(r, rows.indexOf(r))).join("")}</div></details>` : "");
      // A change rewrites this provider's part of the list from its boxes, so
      // what is ticked is exactly what is saved (an old alias such as "opus"
      // becomes the models it covered, and unticking one leaves the rest).
      el.querySelectorAll("input[data-model]").forEach((box) => box.addEventListener("change", () => {
        modelEntries = modelEntries.filter((e) => entryProvider(e) !== p.id)
          .concat([...el.querySelectorAll("input[data-model]:checked")].map((b) => b.dataset.model));
        refreshButtons();
      }));
    }
    async function toggleAll(pid, on) {
      const p = AgentiModels.PROVIDERS.find((x) => x.id === pid);
      const el = $id("eng2-models").querySelector(`[data-provider="${pid}"] .eng-provider-models`);
      modelEntries = modelEntries.filter((e) => entryProvider(e) !== pid);
      if (on) {
        modelEntries.push(wild(pid));
        el.hidden = true;
      } else {
        // Narrowing starts from the provider's main models, ticked: untick what to leave out.
        try { (await listFor(pid)).filter((m) => m.group === "main").forEach((m) => modelEntries.push(m.id)); } catch (e) { /* shown in the list */ }
        const status = await AgentiModels.status().catch(() => null) || {};
        await paintProviderModels(p, el, status[pid]);
      }
      refreshButtons();
    }

    // ---- Advanced: model prices, one row each ----
    function priceRow(name = "", pair = ["", ""]) {
      const i = crypto.randomUUID().slice(0, 8);
      const row = document.createElement("div");
      row.className = "eng-price-row";
      row.innerHTML = `
        <div class="field"><label for="eng2-pm-${i}">Model</label>
          <input id="eng2-pm-${i}" data-price="model" value="${esc(name)}" placeholder="e.g. openai:gpt-6.1-sol" autocomplete="off" spellcheck="false"></div>
        <div class="field"><label for="eng2-pi-${i}">Input price</label>
          <input id="eng2-pi-${i}" data-price="in" type="number" min="0" step="0.01" value="${esc(String(pair[0]))}"></div>
        <div class="field"><label for="eng2-po-${i}">Output price</label>
          <input id="eng2-po-${i}" data-price="out" type="number" min="0" step="0.01" value="${esc(String(pair[1]))}"></div>
        <button type="button" class="btn btn-sm icon-only" aria-label="Remove this price" title="Remove this price">${Agenti.icon("close", 14)}</button>`;
      row.querySelector("button").addEventListener("click", () => { row.remove(); refreshButtons(); });
      return row;
    }
    function paintPrices(prices) {
      const host = $id("eng2-model-prices");
      host.replaceChildren(...Object.entries(prices).map(([n, pair]) => priceRow(n, pair)));
      $id("eng-prices").open = Object.keys(prices).length > 0;
      paintPriceList();
    }
    // Which list Agenti's own prices come from, and allowed models with none
    // (price_list.py, Settings → Platform). Quiet if it can't be read.
    async function paintPriceList() {
      const el = $id("eng-price-list");
      try {
        const r = await Agenti.get("admin/prices");
        const missing = Object.values(r.unpriced || {}).flat().map((m) => esc(m.name));
        el.innerHTML = `Agenti's prices come from its price list of <strong>${esc(r.newest_as_of || "unknown")}</strong>`
          + (r.enabled ? ", updated daily." : "; the daily update is off (Settings → Platform).")
          + (missing.length ? ` <strong>No price yet:</strong> ${missing.join(", ")}.` : "");
        el.hidden = false;
        if (missing.length) $id("eng-prices").open = true;
      } catch (err) {
        el.hidden = true;
      }
    }
    $id("eng2-add-price").addEventListener("click", () => {
      const row = priceRow();
      $id("eng2-model-prices").appendChild(row);
      row.querySelector("input").focus();
      refreshButtons();
    });
    function pricesFromForm() {
      const out = {};
      for (const row of $id("eng2-model-prices").querySelectorAll(".eng-price-row")) {
        const name = row.querySelector('[data-price="model"]').value.trim();
        const pin = row.querySelector('[data-price="in"]').value, pout = row.querySelector('[data-price="out"]').value;
        if (!name && !pin && !pout) continue;
        const values = [Number(pin), Number(pout)];
        if (!name || pin === "" || pout === "" || values.some((v) => !Number.isFinite(v) || v < 0)) {
          throw new Error("Each price needs a model name and two amounts of 0 or more: what the provider charges per million tokens read (input) and written (output).");
        }
        out[name] = values;
      }
      return out;
    }
    const edited = () => formState() !== snapshot;

    // Pending view: each field the change touches says so, with what is in
    // force now under it.
    function markChanges() {
      engForm.querySelectorAll(".field.changed, .check-row.changed").forEach((el) => el.classList.remove("changed"));
      engForm.querySelectorAll(".was").forEach((el) => el.remove());
      if (view !== "pending" || !data.pending || !data.record) return;
      const live = data.record, prop = data.pending.record;
      const show = (path, was) => {
        const host = engForm.querySelector(`[data-eng="${path}"]`);
        if (!host) return;
        host.classList.add("changed");
        const note = document.createElement("p");
        note.className = "was";
        note.textContent = `In force now: ${was === "" || was == null ? "(empty)" : was}`;
        host.appendChild(note);
      };
      for (const k of Object.keys(FIELD_IDS)) if ((live[k] || "") !== (prop[k] || "")) show(k, live[k] || "");
      for (const k of Object.keys(LIST_IDS)) {
        const a = pick(live, k) || [], b = pick(prop, k) || [];
        if (a.join("\n") !== b.join("\n")) show(k, a.join(", "));
      }
      if (!!live.capture_payloads !== !!prop.capture_payloads) show("capture_payloads", live.capture_payloads ? "on" : "off");
      const ex = (r) => (r.enabled_capabilities || []).includes("exploit");
      if (ex(live) !== ex(prop)) show("enabled_capabilities", ex(live) ? "allowed" : "not allowed");
      if ((live.retention_days || 0) !== (prop.retention_days || 0)) show("retention_days", String(live.retention_days || 0));
      for (const fold of ["eng-data-handling", "eng-exceptions"]) {
        if (engForm.querySelector(`#${fold} .changed`)) $id(fold).open = true;
      }
    }

    // ---- what the dialog says and offers ----
    const policyOn = () => data && data.second_approver === "on";
    const isAuthor = () => !!(data && data.pending && data.pending.author === me.user);
    function status(kind, text, extraHtml) {
      Agenti.banner(engStatus, kind, text);
      if (extraHtml) engStatus.insertAdjacentHTML("beforeend", extraHtml);
    }
    function paintStatus() {
      const st = data.approval_status || {}, p = data.pending;
      if (data.pending_invalid) {
        return status("err", `A waiting change can't be read, so runs are refused until it is replaced or rejected: ${data.pending_invalid}`);
      }
      if (!data.exists && !p) return status("warn", "No engagement yet: nothing can be scanned until one is saved.");
      if (p && view === "pending") {
        if (p.stale) return status("err", `${isAuthor() ? "Your" : `${p.author}'s`} change was made against an older version. Save it again, or reject it.`);
        if (isAuthor() && !policyOn()) return status("warn", "The second-approver policy is off now, so you may approve your own change.");
        if (isAuthor()) {
          if (p.approvers_available === false) {
            const cmd = "sudo agenti admin set-policy engagement-second-approver off";
            return status("warn", "Your change is waiting, but no other admin can approve it. Add an admin in Settings → Users, withdraw the change, or turn the policy off on the host and approve it yourself: ",
              `<span class="cmd-inline"><code>${esc(cmd)}</code>${Agenti.copyButtonHtml(cmd, "Copy command")}</span>`);
          }
          return status("warn", `Your change, saved ${when(p.authored_at)}, is waiting for another admin to approve it. Until then, runs must fit both versions.`);
        }
        return status("warn", `${p.author} submitted this change ${when(p.authored_at)}. Review it, then approve or reject it. Until then, runs must fit both versions.`);
      }
      if (p && view === "current") return status("ok", "The version in force. Switch to Pending to see the change waiting for approval.");
      if (data.exists && !st.current) {
        return status("warn", policyOn()
          ? "Not approved yet. Another admin approves it here before a run can start."
          : "Not approved yet. Save and close approves it as shown.");
      }
      if (policyOn()) {
        const lone = data.approvers_count != null && data.approvers_count < 2;
        return status(lone ? "warn" : "ok", lone
          ? "A save waits for another admin's approval, and no other admin can approve yet. Add one in Settings → Users first, or turn the second-approver policy off on the host."
          : "A save waits for another admin's approval. Until then, runs must fit both versions.");
      }
      engStatus.className = "banner";      // in force, approved, one-step saves: nothing to say
    }
    function refreshButtons() {
      const p = data && data.pending;
      const viewingPending = !!p && view === "pending";
      const untouched = !edited();
      const editable = canEditEngagement && (!p || viewingPending);
      engForm.querySelectorAll("input, textarea").forEach((el) => {
        if (el.closest("#eng-reject-field")) return;
        if (el.closest("[data-clear-ceiling]")) return;
        el.disabled = !editable || (el.id.endsWith("-ceiling") && clearCeilings.has(el.id.split("-")[1]));
      });
      engForm.querySelectorAll("[data-clear-ceiling]").forEach((b) => { b.hidden = !editable || clearCeilings.has(b.dataset.clearCeiling); });
      // One main action at a time: on a waiting change shown as submitted,
      // the choices are Approve / Reject (or Withdraw); editing it offers Save.
      engSaveBtn.hidden = !editable || (viewingPending && untouched);
      engSaveBtn.lastChild.textContent = p && !isAuthor() && viewingPending && !untouched ? "Save my version" : "Save and close";
      engApprovePendingBtn.hidden = !(viewingPending && canApproveEngagement && (!policyOn() || !isAuthor()) && !p.stale && untouched);
      engRejectBtn.hidden = !(viewingPending && canApproveEngagement && !isAuthor() && untouched);
      rejectField.hidden = engRejectBtn.hidden;
      engWithdrawBtn.hidden = !(viewingPending && isAuthor() && canEditEngagement && untouched);
      const st = (data && data.approval_status) || {};
      engApproveBtn.hidden = !(data && data.exists && !p && !st.current && policyOn() && canApproveEngagement
                               && (data.record || {}).updated_by !== me.user && untouched);
      if (data && data.pending_invalid && canApproveEngagement) { engRejectBtn.hidden = false; engRejectBtn.lastChild.textContent = "Discard it"; }
      else engRejectBtn.lastChild.textContent = "Reject";
    }
    function setView(v) {
      view = v;
      Agenti.selectTab(engToggle.querySelectorAll("[data-view]"), "view", v);
      fillAuth(v === "pending" && data.pending ? data.pending.record : data.record);
      fillPolicy(data.record || (data.pending || {}).record);
      clearCeilings = new Set();
      snapshot = formState();
      markChanges();
      paintStatus();
      refreshButtons();
    }
    engToggle.querySelectorAll("[data-view]").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
    engForm.addEventListener("input", refreshButtons);

    // ---- the card on the Engagement tab ----
    const engCard = $id("eng-card");
    const engSummary = $id("eng-summary");
    const engNote = $id("eng-edit-note");
    async function paintEngagementSummary(message) {
      const msg = $id("eng-card-msg");
      if (message) Agenti.banner(msg, "ok", message); else msg.className = "banner ok";
      try {
        const d = await Agenti.get("engagement");
        const rec = d.record || {};
        const p = d.pending;
        engCard.classList.toggle("attention", !!(p || d.pending_invalid));
        $id("eng-card-title").querySelector(".eng-card-icon").innerHTML = Agenti.icon(p ? "warning" : "shield", 18);
        if (p) {
          engNote.hidden = false;
          engNote.textContent = p.author === me.user
            ? "Engagement change submitted, pending approval of another admin"
            : canApproveEngagement ? `${p.author} submitted a change: it's waiting for your approval`
              : `${p.author} submitted a change, pending approval of another admin`;
        } else {
          engNote.hidden = true;
        }
        if (!d.exists && !p) {
          engSummary.innerHTML = `<p class="hint">No engagement yet. Nothing can be scanned until one is saved.</p>`;
          return;
        }
        const r = d.exists ? rec : p.record;
        const scope = r.scope || {};
        const count = (k) => ((scope[k] || {}).in_scope || []).length;
        const st = d.approval_status || {};
        const approval = st.current
          ? `<span class="ok-text">Approved by ${esc(st.approved_by || "?")}</span>`
          : `<span class="warn-text">${d.exists ? "Not approved" : "Waiting for its first approval"}</span>`;
        engSummary.innerHTML = `<dl class="kv">
          <dt>Engagement</dt><dd>${esc(r.engagement_id || "—")}</dd>
          <dt>Client</dt><dd>${esc(r.client || "—")}</dd>
          <dt>Valid</dt><dd>${esc(r.valid_from || "?")} to ${esc(r.valid_until || "?")}</dd>
          <dt>In scope</dt><dd>${count("cidr")} network range${count("cidr") === 1 ? "" : "s"}, ${count("domain")} domain${count("domain") === 1 ? "" : "s"}</dd>
          <dt>Approval</dt><dd>${approval}</dd>
          ${p ? `<dt>Pending</dt><dd>Change by ${esc(p.author === me.user ? "you" : p.author)}: until it's approved, runs must fit both versions.</dd>` : ""}
        </dl>`;
      } catch (err) {
        engSummary.innerHTML = `<p class="hint warn">${esc(Agenti.errorText(err))}</p>`;
      }
    }
    onPane("engagement", () => paintEngagementSummary());

    async function openEngagement() {
      engBanner.className = "banner";
      engStatus.className = "banner";
      $id("eng-reject-reason").value = "";
      engDlg.showModal();
      try {
        data = await Agenti.get("engagement");
      } catch (err) {
        // GET answers 200 with exists:false before the first engagement is
        // written; reaching this catch means a real failure.
        Agenti.banner(engBanner, "err", Agenti.errorText(err));
        return;
      }
      engToggle.hidden = !(data.pending && data.exists);
      setView(data.pending ? "pending" : "current");
    }
    // Exposed on window so gui_check.py (and a future deep link) can open the
    // dialog without synthesizing a click.
    window.__agentiOpenEngagement = openEngagement;
    $id("eng-edit-btn").addEventListener("click", openEngagement);
    // Closed any way (Close, ✕, Esc): the card shows what is true now.
    engDlg.addEventListener("close", () => { if (!engDlg.dataset.keepMsg) paintEngagementSummary(); delete engDlg.dataset.keepMsg; });
    function done(message) {
      engDlg.dataset.keepMsg = "1";
      engDlg.close();
      paintEngagementSummary(message);
    }

    function formBody() {
      const body = {
        engagement_id: $id("eng2-id").value.trim(),
        client: $id("eng2-client").value.trim(),
        authorizing_party: $id("eng2-party").value.trim(),
        authorizing_title: $id("eng2-title").value.trim(),
        valid_from: $id("eng2-from").value,
        valid_until: $id("eng2-until").value,
        cidr_in: linesOf("eng2-cidr-in"),
        cidr_out: linesOf("eng2-cidr-out"),
        domain_in: linesOf("eng2-domain-in"),
        domain_out: linesOf("eng2-domain-out"),
        emergency_contact: $id("eng2-contact").value.trim(),
        notes: $id("eng2-notes").value.trim(),
        capture_payloads: $id("eng2-capture").checked,
        enabled_capabilities: $id("eng2-exploitation-enabled").checked ? ["exploit"] : [],
        retention_days: parseInt($id("eng2-retention").value, 10) || 0,
        redact: linesOf("eng2-redact"),
        allowed_models: [...modelEntries],
        model_prices: pricesFromForm(),
      };
      // An empty list means "the platform default" to the server, which would
      // quietly allow everything again: refuse it here, in words.
      if (!body.allowed_models.length) throw new Error("Choose at least one model operators can use.");
      // Each ceiling: reset to the platform default, or a new value, or left alone.
      for (const [key, clear, field, num] of [["turns", "clear_max_turns_ceiling", "max_turns_ceiling", (v) => parseInt(v, 10)],
                                              ["budget", "clear_max_budget_ceiling", "max_budget_ceiling", parseFloat],
                                              ["timeout", "clear_timeout_ceiling", "timeout_ceiling", (v) => parseInt(v, 10)]]) {
        if (clearCeilings.has(key)) body[clear] = true;
        else { const v = $id(`eng2-${key}-ceiling`).value; if (v) body[field] = num(v); }
      }
      // What was being edited, and under which policy: a save is refused if
      // either moved on meanwhile (nobody's change is silently overwritten).
      body.base_digest = data.pending ? data.pending.digest : (data.digest || "none");
      if (data.second_approver) body.expect_second_approver = data.second_approver;
      return body;
    }

    engForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (engSaveBtn.hidden) return;
      engBanner.className = "banner";
      // Nothing changed and nothing to approve: just close (no 2FA code spent).
      const st = data.approval_status || {};
      if (!edited() && data.exists && (st.current || policyOn())) { engDlg.close(); return; }
      let body;
      try { body = formBody(); } catch (err) { Agenti.banner(engBanner, "err", err.message); return; }
      engSaveBtn.disabled = true;
      try {
        // The engagement is the legal boundary: saving it is confirmed like
        // any other admin action (audit run 1, F13).
        const r = await Agenti.approvePost("engagement", body, {
          title: policyOn() ? "Submit the engagement change" : "Save the engagement",
          description: policyOn()
            ? "Confirm it's you. Another admin approves it before it takes effect; until then, runs must fit both versions."
            : "Confirm it's you. It takes effect at once, approved by you.",
        });
        if (!r) return;
        done((r.pending ? "Change submitted: another admin approves it before it takes effect."
          : r.cleared ? "Saved back to the version in force: nothing is waiting any more."
          : r.unchanged ? "Nothing changed."
          : "Saved and approved by you: it is in force now.") + stoppedNote(r));
      } catch (err) {
        Agenti.banner(engBanner, "err", Agenti.errorText(err));
      } finally {
        engSaveBtn.disabled = false;
      }
    });

    async function decide(btn, { title, description, path, body, message }) {
      engBanner.className = "banner";
      btn.disabled = true;
      try {
        const r = await Agenti.approvePost(path, body, { title, description });
        if (!r) return;
        done(message + stoppedNote(r));
      } catch (err) {
        Agenti.banner(engBanner, "err", Agenti.errorText(err));
      } finally {
        btn.disabled = false;
      }
    }
    engApprovePendingBtn.addEventListener("click", () => {
      const p = data.pending;
      decide(engApprovePendingBtn, {
        title: `Approve ${p.author === me.user ? "your" : `${p.author}'s`} change`,
        description: "Confirm it's you. The change takes effect at once, exactly as shown.",
        path: "engagement/pending/approve",
        body: { digest: p.digest, engagement_id: p.record.engagement_id },
        message: `Approved: ${p.author === me.user ? "your" : `${p.author}'s`} change is in force now.`,
      });
    });
    engRejectBtn.addEventListener("click", () => {
      const p = data.pending;
      const reason = $id("eng-reject-reason").value.trim();
      if (!p && data.pending_invalid) {
        // An unreadable change has no digest to name: the CLI discards it.
        Agenti.banner(engBanner, "err", "Discard it at the server: sudo agenti engagement reject-pending");
        return;
      }
      decide(engRejectBtn, {
        title: `Reject ${p.author}'s change`,
        description: "Confirm it's you. The change is discarded; the version in force stays.",
        path: "engagement/pending/reject",
        body: { digest: p.digest, ...(reason ? { reason } : {}) },
        message: "Rejected: the version in force stays.",
      });
    });
    engWithdrawBtn.addEventListener("click", () => {
      const p = data.pending;
      decide(engWithdrawBtn, {
        title: "Withdraw your change",
        description: "Confirm it's you. The change is discarded; the version in force stays.",
        path: "engagement/pending/withdraw",
        body: { digest: p.digest },
        message: "Withdrawn: the version in force stays.",
      });
    });
    engApproveBtn.addEventListener("click", () => {
      // An older record nobody approved (the policy on): another admin
      // approves exactly the version shown (F25).
      decide(engApproveBtn, {
        title: "Approve the engagement",
        description: "Confirm it's you to approve the engagement exactly as shown.",
        path: "engagement/approve",
        body: { digest: data.digest, engagement_id: (data.record || {}).engagement_id },
        message: "Approved: runs may start against it now.",
      });
    });

    // The organization's own instructions (org.md): rules every agent reads,
    // e.g. report style or contacts. Guides behavior only.
    if (canReadIam) {
      onPane("engagement", () => AgentiContextEditor.mount(document.getElementById("org-policy-editor"), {
        url: "context/org", postUrl: "context/org",
        title: "Organization instructions", where: "everyone", reauth: true, blurb: "",
      }));
    }
  }
};

// settings-agents.js — Settings → Agents: the agent types on this server, building and removing one,
// and the control center (drift check, per-agent scope, the program allow-list,
// the context editor). One section of the Settings page:
// settings.js calls it once, with what the sections share (`ctx`).

window.AgentiSettings = window.AgentiSettings || {};
AgentiSettings.agents = function (ctx) {
  const { esc, linesOf, canManage, canReadIam, onPane, stoppedNote } = ctx;

  // ---------- Agents: the agent types on this server, and building one ----------
  // Hand-built agents arrive with a deploy; built agents (manifest "built")
  // were made with the wizard (agent-builder.js) and can be removed here.
  const SCOPE_WORD = { cidr: "Network (IP ranges)", domain: "Web (domains)", files: "Attached files" };
  const agentOptions = (list) => list.map((a) => `<option value="${esc(a.agent)}">${esc(a.title || a.agent)}</option>`).join("");
  let agentCatalog = [];   // the latest GET /agents rows, refreshed after a build or removal
  async function paintDeployedAgents() {
    const panel = document.getElementById("deployed-agents-panel");
    panel.hidden = false;
    const banner = document.getElementById("deployed-agents-banner");
    const list = document.getElementById("deployed-agents-list");
    banner.className = "banner";
    if (!list.children.length) list.innerHTML = `<p class="hint">Loading…</p>`;
    document.getElementById("build-agent-btn").hidden = !canManage;
    try {
      const r = await Agenti.agents({ fresh: true });   // read again after every build or removal
      const rows = r.agents || [];
      agentCatalog = rows;
      list.innerHTML = rows.length ? rows.map((a) => {
        const built = a.built && a.built.by;
        const when = built && a.built.at ? new Date(a.built.at).toLocaleDateString() : "";
        return `<article class="agent-type" data-agent="${esc(a.agent)}">
          <div class="agent-type-main">
            <div class="agent-type-title"><strong>${esc(a.title || a.agent)}</strong>
              ${a.title && a.title !== a.agent ? `<span class="muted mono">${esc(a.agent)}</span>` : ""}</div>
            ${a.description ? `<p class="agent-type-desc">${esc(a.description)}</p>` : ""}
            <div class="agent-type-meta">
              <span class="chip">${esc(SCOPE_WORD[a.scope_kind] || a.scope_kind || "?")}</span>
              <span class="chip">${(a.programs || a.tools || []).length} ${(a.programs || []).length ? "program" : "tool"}${(a.programs || a.tools || []).length === 1 ? "" : "s"}</span>
              <span class="muted">${built ? `Built by ${esc(a.built.by)}${when ? ` · ${esc(when)}` : ""}` : "Hand-built"}</span>
            </div>
          </div>
          <div class="agent-type-actions">
            ${canManage && built ? `<button type="button" class="btn btn-sm" data-edit-agent="${esc(a.agent)}" data-icon="edit">Edit</button>` : ""}
            ${canManage ? `<button type="button" class="btn btn-sm" data-open-controls="${esc(a.agent)}" data-icon="sliders">Controls</button>` : ""}
            ${canManage && built ? `<button type="button" class="btn btn-sm btn-danger compact" data-remove-agent="${esc(a.agent)}" data-icon="trash" title="Remove ${esc(a.agent)}" aria-label="Remove ${esc(a.agent)}"><span>Remove</span></button>` : ""}
          </div>
        </article>`;
      }).join("") : `<p class="hint">No agent types are installed yet.${canManage ? " Build one, or deploy a hand-built one from a terminal." : ""}</p>`;
      applyIcons(list);
      return rows;
    } catch (err) {
      Agenti.banner(banner, "err", Agenti.errorText(err));
      return [];
    }
  }

  // ---------- Agents: control center + per-agent scope (admin) ----------
  async function paintAgentScope(deployedAgents) {
    const panel = document.getElementById("agent-scope-panel");
    if (!canManage || !deployedAgents.length) { panel.hidden = true; return; }
    panel.hidden = false;
    const aSel = document.getElementById("agent-scope-agent");
    const editor = document.getElementById("agent-scope-editor");
    const banner = document.getElementById("agent-scope-banner");
    const drift = document.getElementById("agent-drift");
    const controls = document.getElementById("agent-controls");
    if (!aSel.options.length) aSel.innerHTML = agentOptions(deployedAgents);
    const path = (kind) => `admin/${kind}/${encodeURIComponent(aSel.value)}`;
    const isScoped = () => {
      const a = agentCatalog.find((x) => x.agent === aSel.value);
      return !!a && /cidr|domain/i.test(a.scope_kind || "");
    };

    function paintControls(c) {
      const d = c.drift || {};
      const failing = (d.checks || []).filter((x) => x.status === "fail");
      drift.className = "banner show " + (failing.length ? "err" : (d.loaded ? "ok" : "warn"));
      drift.innerHTML = `<strong>Drift check:</strong> ${esc(d.summary || "")}` + (failing.length
        ? `<ul style="margin:6px 0 0 18px;">${failing.map((x) =>
            `<li>${esc(x.name)}: deployed <code>${esc(x.declared || "—")}</code>, running <code>${esc(x.live || "—")}</code></li>`).join("")}</ul>` : "");
      // Each section: an icon, its title, and a small badge saying whether
      // it can be changed here (where, on hover). Each row is a title over
      // an italic subtitle; a row with no value (a guard, a refused pattern)
      // is one line.
      const SECTION_ICON = { identity: "info", scope: "target", instructions: "file", limits: "sliders",
        tools: "wrench", programs: "terminal", denied: "lock", privileges: "shield", isolation: "eye", guards: "check" };
      controls.innerHTML = (c.sections || []).map((s) => `
        <details class="disclosure cc-section" ${s.id === "scope" || s.id === "limits" ? "open" : ""}>
          <summary><span class="ih">${Agenti.icon(SECTION_ICON[s.id] || "info")}<strong>${esc(s.title)}</strong></span>
            <span class="chip cc-badge${s.editable ? " cc-edit" : ""}" title="${esc(s.edit_where || "")}">${s.editable ? "editable" : "view only"}</span></summary>
          <div class="list" style="margin-top:6px;">${(s.rows || []).map(([k, v]) => v
            ? `<div class="list-row"><div class="list-main"><div class="list-title">${esc(k)}</div><div class="list-sub">${esc(v)}</div></div></div>`
            : s.id === "denied"
              ? `<div class="list-row"><code>${esc(k)}</code></div>`
              : `<div class="list-row cc-plain">${Agenti.icon("check", 14)}<span>${esc(k)}</span></div>`).join("")}</div>
        </details>`).join("");
    }

    const ctxKind = document.getElementById("agent-context-kind");
    function mountContext() {
      const kind = ctxKind.value, agent = aSel.value;
      const perAgent = kind !== "platform-skills";
      const q = perAgent ? `?agent=${encodeURIComponent(agent)}` : "";
      const blurbs = {
        "system-prompt": "What this agent is for and how it works. Required: a run is refused without one.",
        "skills": "Techniques this agent may try, using only the tools it already has.",
        "platform-skills": "Techniques every agent may try, using only the tools each already has.",
      };
      AgentiContextEditor.mount(document.getElementById("agent-context-editor"), {
        url: `admin/context/${kind}${q}`, postUrl: `admin/context/${kind}`,
        postExtra: perAgent ? { agent } : {},
        title: { "system-prompt": "System prompt", "skills": "Skills", "platform-skills": "Skills for every agent" }[kind],
        where: perAgent ? agent : "all agents", blurb: blurbs[kind], reauth: true, required: kind === "system-prompt",
      });
    }

    async function load() {
      mountContext();
      banner.className = "banner";
      controls.innerHTML = `<p class="hint">Loading…</p>`;
      // The three reads go out together; each panel is painted as before, in order.
      const settled = (pr) => pr.then((v) => ({ v }), (e) => ({ e }));
      const controlsP = settled(Agenti.get(path("agent-controls")));
      const scopeP = isScoped() ? settled(Agenti.get(path("agent-scope"))) : null;
      const toolsP = settled(Agenti.get(path("tool-settings")));
      const c = await controlsP;
      if (c.e) {
        controls.innerHTML = ""; drift.className = "banner";
        Agenti.banner(banner, "err", Agenti.errorText(c.e));
      } else {
        paintControls(c.v);
      }
      // The scope editor and the tool-allowlist editor are two independent
      // panels on this same agent — one's early return (no scope
      // kind, or no engagement yet) must never skip loading the other.
      editor.hidden = true;
      if (scopeP) {
        const { v: r, e } = await scopeP;
        if (e) {
          Agenti.banner(banner, "err", Agenti.errorText(e));
        } else if (!(r.org_in_scope || []).length) {
          Agenti.banner(banner, "warn", "No engagement scope here yet — set it under Engagement.");
        } else {
          document.getElementById("agent-scope-org-in").textContent = (r.org_in_scope || []).join(", ");
          document.getElementById("agent-scope-in").value = (r.agent_in_scope || []).join("\n");
          document.getElementById("agent-scope-out").value = (r.agent_out_of_scope || []).join("\n");
          document.getElementById("agent-scope-effective").textContent = (r.effective_in_scope || []).join(", ") || "NOTHING — runs are refused";
          if (r.effective_error) Agenti.banner(banner, "err", r.effective_error);
          editor.hidden = false;
        }
      }
      await loadToolSettings(toolsP);
    }

    // ---------- the tool allow-list override ----------
    const toolsEditor = document.getElementById("agent-tools-editor");
    const toolsBanner = document.getElementById("agent-tools-banner");
    let toolsCatalog = [];
    let toolsEnabled = new Set(), toolsApprovable = new Set();
    // The reviewed + admin-added programs, searchable, each marked installed
    // or not. Rows are hidden (never removed) by the search so Save still
    // sees every row's checkboxes.
    // The programs ticked in one column ("enable" or "approvable").
    const pickedNames = (mode) => [...document.querySelectorAll("#agent-tools-catalog [data-cat]")]
      .filter((r) => r.querySelector(`input[data-mode="${mode}"]`).checked).map((r) => r.dataset.cat);
    function currentPicks() {
      if (!document.querySelector("#agent-tools-catalog [data-cat]")) return { enable: toolsEnabled, approvable: toolsApprovable };
      return { enable: new Set(pickedNames("enable")), approvable: new Set(pickedNames("approvable")) };
    }
    function paintCatalog() {
      const { enable: enabled, approvable } = currentPicks();
      const q = (document.getElementById("agent-tools-search") || {}).value || "";
      const groups = {};
      for (const p of toolsCatalog) (groups[p.group || "other"] = groups[p.group || "other"] || []).push(p);
      const row = (p) => {
        const off = p.installed === false;
        const on = enabled.has(p.name), appr = approvable.has(p.name);
        const admin = p.source === "admin";
        return `
        <div class="list-row prog-row" data-cat="${esc(p.name)}" data-text="${esc((p.name + " " + (p.purpose || "") + " " + (p.group || "")).toLowerCase())}" style="flex-wrap:wrap;">
          <div class="list-main" style="min-width:12rem;"><div class="list-title">${esc(p.name)}
            ${off ? `<span class="wiz-tag prog-missing" title="Not installed on this server">Not installed</span>` : ""}
            ${admin ? `<span class="wiz-tag" title="Added by ${esc(p.added_by || "an admin")}">Added by admin</span>` : ""}</div>
            <div class="list-sub">${esc(p.purpose || "")}</div>
            ${off ? `<br><span class="hint warn">Install it first: <code>${esc(p.install_hint || "sudo apt install " + p.name)}</code>
              ${Agenti.copyButtonHtml(p.install_hint || "sudo apt install " + p.name, "Copy the install command")}</span>` : ""}
          </div>
          <label style="display:flex;gap:6px;align-items:center;cursor:pointer;">
            <input type="checkbox" data-mode="enable" ${on ? "checked" : ""} ${off && !on ? "disabled" : ""}> Always allow</label>
          <label style="display:flex;gap:6px;align-items:center;cursor:pointer;">
            <input type="checkbox" data-mode="approvable" ${appr ? "checked" : ""} ${off && !appr ? "disabled" : ""}> Operators may approve</label>
          ${admin ? `<span class="list-actions">
            <button type="button" class="btn btn-sm btn-ghost" data-cat-edit="${esc(p.name)}" title="Edit ${esc(p.name)}" aria-label="Edit ${esc(p.name)}">${Agenti.icon("edit", 14)}</button>
            <button type="button" class="btn btn-sm btn-ghost" data-cat-remove="${esc(p.name)}" title="Remove ${esc(p.name)} from the catalog" aria-label="Remove ${esc(p.name)} from the catalog">${Agenti.icon("trash", 14)}</button></span>` : ""}
        </div>`;
      };
      document.getElementById("agent-tools-catalog").innerHTML = `
        <div class="panel-head" style="margin-bottom:6px;">
          <div class="ti" style="flex:1;min-width:14rem;"><span class="ti-icon">${Agenti.icon("terminal")}</span><div class="ti-body">
            <div class="ti-title">Program catalog</div>
            <div class="ti-sub">Reviewed recon tools. "Operators may approve" lets the operator allow it for one run.</div></div></div>
          <button type="button" class="btn btn-sm btn-primary" id="catalog-add-btn" data-icon="plus">Add a program</button>
        </div>
        <div class="field" style="margin-bottom:6px;"><input type="search" id="agent-tools-search" placeholder="Search programs…" aria-label="Search programs" value="${esc(q)}" autocomplete="off"></div>
        <p class="hint" id="agent-tools-none" hidden>No program matches.</p>
        ${Object.keys(groups).sort().map((g) => `
          <div class="prog-group" data-group="${esc(g)}">
            <p class="muted prog-group-label">${esc(g)}</p>
            <div class="list">${groups[g].map(row).join("")}</div></div>`).join("")}`;
      applyIcons(document.getElementById("agent-tools-catalog"));
      filterCatalog();
    }
    function filterCatalog() {
      const q = ((document.getElementById("agent-tools-search") || {}).value || "").trim().toLowerCase();
      let shown = 0;
      document.querySelectorAll("#agent-tools-catalog .prog-row").forEach((r) => {
        const hit = !q || r.dataset.text.includes(q); r.hidden = !hit; if (hit) shown++;
      });
      document.querySelectorAll("#agent-tools-catalog .prog-group").forEach((g) => {
        g.hidden = !g.querySelector(".prog-row:not([hidden])");
      });
      const none = document.getElementById("agent-tools-none"); if (none) none.hidden = shown > 0;
    }
    // `pending`: the read load() already started, settled as { v } or { e }.
    async function loadToolSettings(pending) {
      toolsEditor.hidden = true;
      let r;
      try {
        if (!pending) r = await Agenti.get(path("tool-settings"));
        else { const got = await pending; if (got.e) throw got.e; r = got.v; }
      } catch (err) {
        // An agent with no shell allow-list at all (research, trafficmon) answers a plain, expected refusal here — hide the
        // section rather than show it as an error. Anything else (a real
        // failure) still shows, same as every other panel on this page.
        if (!(err && err.code === "no-allowlist")) Agenti.banner(toolsBanner, "err", Agenti.errorText(err));
        return;
      }
      toolsEditor.hidden = false;
      toolsBanner.className = "banner";
      toolsCatalog = r.catalog || [];
      const disabled = new Set(r.settings.disable || []);
      const enabled = new Set(r.settings.enable || []);
      const loose = new Set((agentCatalog.find((a) => a.agent === aSel.value) || {}).unchecked || []);
      document.getElementById("agent-tools-baseline").innerHTML = `
        <div class="ti" style="margin:4px 0 8px;"><span class="ti-icon">${Agenti.icon("check")}</span><div class="ti-body">
          <div class="ti-title">This agent's own programs</div><div class="ti-sub">Uncheck to remove one.</div></div></div>
        <div class="list">${(r.baseline || []).map((n) => `
          <div class="list-row" data-base="${esc(n)}">
            <label style="display:flex;gap:8px;align-items:flex-start;flex:1;cursor:pointer;">
              <input type="checkbox" ${disabled.has(n) ? "" : "checked"} style="margin-top:3px;">
              <span class="list-main"><span class="list-title" style="display:block;">${esc(n)}${loose.has(n) ? ` <span class="wiz-tag warn">Options not checked</span>${Agenti.uncheckedTip()}` : ""}</span><span class="list-sub" style="display:block;">${esc((r.purposes || {})[n] || "")}</span></span>
            </label>
          </div>`).join("")}</div>`;
      const approvable = new Set(r.settings.approvable || []);
      toolsApprovable = approvable; toolsEnabled = enabled;
      document.getElementById("agent-tools-catalog").innerHTML = "";   // rows from another agent must not leak in
      paintCatalog();
      const hist = r.history || [];
      document.getElementById("agent-tools-hist-count").textContent = hist.length ? `(${hist.length})` : "(no changes yet)";
      document.getElementById("agent-tools-hist-list").innerHTML = hist.map((row) => `
        <div class="list-row"><div class="list-main"><div class="list-title">Changed by ${esc(row.by)}</div><div class="list-sub">${esc(Agenti.when(row.ts))}</div>
          ${(row.enable || []).length ? `<br>added: ${esc(row.enable.join(", "))}` : ""}
          ${(row.approvable || []).length ? `<br>operators may approve: ${esc(row.approvable.join(", "))}` : ""}
          ${(row.disable || []).length ? `<br>removed: ${esc(row.disable.join(", "))}` : ""}</div></div>`).join("");
    }
    if (!toolsEditor.dataset.wired) {
      toolsEditor.dataset.wired = "1";
      // "Always allow" and "operators may approve" exclude each other: always
      // already means allowed, so there is nothing left to approve.
      document.getElementById("agent-tools-catalog").addEventListener("input", (e) => {
        if (e.target.id === "agent-tools-search") filterCatalog();
      });
      const refreshCatalog = async (msg) => {
        await loadToolSettings();
        if (msg) Agenti.banner(toolsBanner, "ok", msg);
      };
      document.getElementById("agent-tools-catalog").addEventListener("click", (e) => {
        const groups = [...new Set(toolsCatalog.map((p) => p.group || "other"))].sort();
        if (e.target.closest("#catalog-add-btn")) {
          AgentiCatalog.open({ entry: null, groups, onSaved: (n) => refreshCatalog(`Added ${n} to the catalog. Switch it on below to give this agent the program.`) });
          return;
        }
        const ed = e.target.closest("[data-cat-edit]");
        if (ed) {
          const entry = toolsCatalog.find((p) => p.name === ed.dataset.catEdit);
          AgentiCatalog.open({ entry, groups, onSaved: (n, _e, res) => refreshCatalog(`Updated ${n}.${stoppedNote(res)}`) });
          return;
        }
        const rm = e.target.closest("[data-cat-remove]");
        if (rm) {
          AgentiCatalog.remove(rm.dataset.catRemove, (n) => refreshCatalog(`Removed ${n} from the catalog.`))
            .catch((err) => Agenti.banner(toolsBanner, "err", Agenti.errorText(err)));
        }
      });
      document.getElementById("agent-tools-catalog").addEventListener("change", (e) => {
        const box = e.target.closest('input[data-mode]'); if (!box || !box.checked) return;
        const other = box.closest("[data-cat]").querySelector(`input[data-mode="${box.dataset.mode === "enable" ? "approvable" : "enable"}"]`);
        if (other) other.checked = false;
      });
      document.getElementById("agent-tools-save").addEventListener("click", async (e) => {
        e.target.disabled = true; toolsBanner.className = "banner";
        const disable = [...document.querySelectorAll('#agent-tools-baseline [data-base]')]
          .filter((row) => !row.querySelector("input").checked).map((row) => row.dataset.base);
        const enable = pickedNames("enable"), approvable = pickedNames("approvable");
        try {
          const r = await Agenti.post(path("tool-settings"), { enable, disable, approvable });
          await loadToolSettings();
          Agenti.banner(toolsBanner, "ok", (r.unchanged ? "No change." : "Saved.") + stoppedNote(r));
        } catch (err) {
          Agenti.banner(toolsBanner, "err", Agenti.errorText(err));
        } finally { e.target.disabled = false; }
      });
    }
    if (!panel.dataset.wired) {
      panel.dataset.wired = "1";
      aSel.addEventListener("change", load);
      ctxKind.addEventListener("change", mountContext);
      document.getElementById("agent-scope-save").addEventListener("click", async (e) => {
        e.target.disabled = true; banner.className = "banner";
        try {
          const body = { in_scope: linesOf("agent-scope-in"), out_of_scope: linesOf("agent-scope-out") };
          let r;
          try {
            r = await Agenti.post(path("agent-scope"), body);
          } catch (err) {
            // A widening (an added entry, a removed exclusion, clearing the
            // narrowing) takes a fresh re-authentication; narrowing saves at once.
            if (err.code !== "grant-required") throw err;
            r = await Agenti.approvePost(path("agent-scope"), body, {
              title: "Widen this agent's scope?",
              description: "This lets the agent touch more of the engagement's scope than it may now.",
            });
            if (!r) return;
          }
          await load();
          Agenti.banner(banner, "ok", (r.unchanged ? "No change." : "Saved.") + stoppedNote(r));
        } catch (err) {
          Agenti.banner(banner, "err", Agenti.errorText(err));
        } finally { e.target.disabled = false; }
      });
    }
    await load();
  }

  // ---------- Agents: build, open controls, remove ----------
  async function refreshAgents(selectAgent) {
    const deployed = await paintDeployedAgents();
    const aSel = document.getElementById("agent-scope-agent");
    const keep = selectAgent || aSel.value;
    aSel.innerHTML = agentOptions(deployed);
    if (deployed.some((a) => a.agent === keep)) aSel.value = keep;
    await paintAgentScope(deployed);   // which loads the chosen agent's controls
    return deployed;
  }

  function openControls(agent) {
    const aSel = document.getElementById("agent-scope-agent");
    const panel = document.getElementById("agent-scope-panel");
    if (panel.hidden || ![...aSel.options].some((o) => o.value === agent)) return;
    aSel.value = agent;
    aSel.dispatchEvent(new Event("change"));
    panel.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function removeBuiltAgent(name) {
    const banner = document.getElementById("deployed-agents-banner");
    banner.className = "banner";
    let pv;
    try {
      pv = await Agenti.get(`admin/agent-builder/${encodeURIComponent(name)}/remove-preview`);
    } catch (err) { Agenti.banner(banner, "err", Agenti.errorText(err)); return; }
    if (pv.blocked) {
      Agenti.banner(banner, "warn", `“${pv.title}” can't be removed yet: ${pv.blocked}.`);
      return;
    }
    const dataLine = (pv.slots || pv.reports)
      ? ` This also permanently deletes its ${pv.slots} run slot${pv.slots === 1 ? "" : "s"}. ${pv.reports ? `Their audit records and ${pv.reports} report${pv.reports === 1 ? "" : "s"} go` : "Their audit records go"} to the archive on the server.`
      : " It has no runs or reports yet.";
    const r = await Agenti.approvePost(`admin/agent-builder/${encodeURIComponent(name)}/remove`, {}, {
      title: `Remove ${pv.title}?`,
      description: `Removes “${pv.title}” from everyone's Launch page.${dataLine}`
        + ` Kept outputs are not touched. This cannot be undone.`,
      confirmText: "DELETE",
    });
    if (!r) return;
    await refreshAgents();
    Agenti.banner(banner, "ok", `Removed “${pv.title}”.`);
  }

  if (canReadIam) {
    const list = document.getElementById("deployed-agents-list");
    list.addEventListener("click", (e) => {
      const ctl = e.target.closest("[data-open-controls]");
      const rm = e.target.closest("[data-remove-agent]");
      const ed = e.target.closest("[data-edit-agent]");
      if (ed) {
        window.AgentiBuilder.open({ edit: ed.dataset.editAgent, existing: agentCatalog.map((a) => a.agent),
          onBuilt: async () => { await refreshAgents(ed.dataset.editAgent);
            Agenti.banner(document.getElementById("deployed-agents-banner"), "ok", "Saved. The changes apply from the next run."); } });
      }
      if (ctl) openControls(ctl.dataset.openControls);
      if (rm) removeBuiltAgent(rm.dataset.removeAgent);
    });
    document.getElementById("build-agent-btn").addEventListener("click", () => {
      window.AgentiBuilder.open({
        existing: agentCatalog.map((a) => a.agent),
        onBuilt: async (result) => {
          await refreshAgents(result.name);
          const banner = document.getElementById("deployed-agents-banner");
          Agenti.banner(banner, "ok", `Built “${result.title}”. Its controls are below.`);
        },
      });
    });
    onPane("agents", async () => { await paintAgentScope(await paintDeployedAgents()); });
  }
};

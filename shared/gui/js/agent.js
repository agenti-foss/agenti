// agent.js — one agent: the console (activity + chat + controls), history,
// report.
//
// This is the page the dashboard cards open. It reads ?agent=, and
// optionally ?copy= (a second concurrent run of the agent), ?run= (a history
// row to show the report for) and ?user= (another user's run, opened from
// their dashboard by an admin; ?embed=1 when inside
// the Settings pop-up).
//
// THE CONSOLE reads the run's ledger (findings.jsonl via GET /agents/{a}/findings
// or, for a live run, the SSE stream at /agents/{a}/stream). That ledger
// carries four kinds of row, and they are rendered differently:
//   agent:says / text     what the model wrote between tool calls — prose;
//   <tool> / call         a tool call as it is issued, with its arguments —
//                         the "what is it doing right now" line, marked as
//                         running until its result lands;
//   <tool> / ok | error   the result, summarized — a finding;
//   operator:* / received a note or message the run consumed.
// A message the person sends is shown at once as "queued" and replaced by
// the real operator:message row when the run consumes it at a turn
// boundary — so the delay between typing and delivery is visible rather
// than mysterious.
//
// Which controls are drawn: your own run gets everything your role allows
// (GET /auth/me); someone else's (?user=) gets only what an admin
// may do there — stop, interrupt, mark complete. The routes enforce both;
// this only decides what to draw.

document.addEventListener("DOMContentLoaded", async function () {
  const { params, user: viewUser, qs: viewQS, dashboardHref } = runPageView();
  const agent = params.get("agent") || "";
  const wantRun = params.get("run") || "";
  const copy = params.get("copy") || "";
  const base = `agents/${encodeURIComponent(agent)}`;
  // Per-RUN routes say which run (copy) and whose (user); per-agent-TYPE ones
  // (tools, permissions, engagement) describe the agent, not a run.
  const runQS = [copy && `copy=${encodeURIComponent(copy)}`, viewUser && `user=${encodeURIComponent(viewUser)}`]
    .filter(Boolean).join("&");
  const u = (path) => (runQS ? `${path}${path.includes("?") ? "&" : "?"}${runQS}` : path);
  const esc = Agenti.esc;
  // The scope kind in words (the API gives the class or kind name).
  const SCOPE_WORDS = { CIDRScope: "network ranges", cidr: "network ranges", DomainScope: "domains",
                        domain: "domains", FilesScope: "attached files", files: "attached files" };
  const scopeWords = (k) => SCOPE_WORDS[k] || k;
  const R = Agenti.run;

  if (!agent) { pageEmpty("No agent named in the URL.", dashboardHref); return; }

  // Fetched once, used wherever a recorded name (launched_by, hidden_by,
  // acknowledged_by) is rendered, so a renamed/deleted account still reads
  // sensibly instead of silently going stale — see api.js's own comment on
  // userLabel() for the one known, accepted edge case. Fails silently
  // to [] for a plain viewer (no iam:read), which is fine: every name then
  // simply displays as recorded, exactly as it always has.
  const userHistoryRows = await Agenti.userHistory();
  const plabel = (n) => n ? Agenti.userLabel(n, userHistoryRows) : n;

  const els = {
    avatar: document.getElementById("ag-avatar"),
    title: document.getElementById("ag-title"),
    meta: document.getElementById("ag-meta"),
    badge: document.getElementById("ag-badge"),
    awaiting: document.getElementById("ag-awaiting"),
    needsInput: document.getElementById("ag-needs-input"),
    controls: document.getElementById("ag-controls"),
    consoleStatus: document.getElementById("ag-console-status"),
    feed: document.getElementById("ag-feed"),
    chatForm: document.getElementById("ag-chat-form"),
    chatInput: document.getElementById("ag-chat-input"),
    sendBtn: document.getElementById("ag-send-btn"),
    noteBtn: document.getElementById("ag-note-btn"),
    modelChip: document.getElementById("ag-model-chip"),
    reviewPanel: document.getElementById("ag-review-panel"),
    markBtn: document.getElementById("ag-mark-complete"),
    reportKv: document.getElementById("ag-report-kv"),
    reportActions: document.getElementById("ag-report-actions"),
    reportToggle: document.getElementById("ag-report-toggle"),
    reportPage: document.getElementById("ag-report-page"),
    reportPdf: document.getElementById("ag-report-pdf"),
    reportDocx: document.getElementById("ag-report-docx"),
    msg: document.getElementById("ag-msg"),
    report: document.getElementById("ag-report-body"),
    toolsSummary: document.getElementById("ag-tools-summary"),
    toolsBody: document.getElementById("ag-tools-body"),
    engPanel: document.getElementById("ag-engagement-panel"),
    engSummary: document.getElementById("ag-engagement-summary"),
    engBody: document.getElementById("ag-engagement-body"),
  };

  els.avatar.innerHTML = Agenti.avatarInner(agent);
  // A team member's page was reached from its team, so "back" goes there, not
  // to the dashboard.
  if (copy.startsWith("team-")) {
    document.getElementById("ag-back").href = `team.html?team=${encodeURIComponent(copy.slice(5))}${viewQS}`;
    document.getElementById("ag-back-label").textContent = "Team";
  }
  // A team member's run says which team in the title; someone else's run says
  // whose it is. The generated label every start gets (run-1a2b3c4d) is
  // plumbing, not a name an operator should have to read, so it is not shown —
  // the page tells runs apart by target and start time.
  const autoRun = /^run-[0-9a-f]{8}$/.test(copy);
  const copyLabel = copy.startsWith("team-") ? `team ${copy.slice(5)}` : (autoRun ? "" : copy);
  els.title.textContent = (viewUser ? `${viewUser}'s ` : "") + (copyLabel ? `${agent} · ${copyLabel}` : agent);

  // ---------- the run's name ----------
  // Its name is the title; the kind of agent sits under it in italics. A run
  // from before names existed keeps the agent as its title. Only the owner
  // renames (display only: nothing addresses a run by its name).
  const kindEl = document.getElementById("ag-kind");
  const renameBtn = document.getElementById("ag-rename");
  const renameForm = document.getElementById("ag-rename-form");
  const renameInput = document.getElementById("ag-rename-input");
  let runName = "";
  const agentTitleP = Agenti.agents()
    .then((c) => ((c.agents || []).find((a) => a.agent === agent) || {}).title || agent)
    .catch(() => agent);
  function paintName(name) {
    if (!name || copy.startsWith("team-")) return;
    runName = name;
    els.title.textContent = (viewUser ? `${viewUser}'s ` : "") + name;
    document.title = `${name} — Agenti`;
    agentTitleP.then((t) => { kindEl.textContent = t; kindEl.hidden = false; });
    renameBtn.hidden = !!viewUser;
  }
  renameBtn.addEventListener("click", () => {
    renameInput.value = runName;
    renameForm.hidden = false;
    els.title.parentElement.hidden = true;
    renameInput.focus(); renameInput.select();
  });
  const closeRename = () => { renameForm.hidden = true; els.title.parentElement.hidden = false; };
  document.getElementById("ag-rename-cancel").addEventListener("click", closeRename);
  renameInput.addEventListener("keydown", (e) => { if (e.key === "Escape") closeRename(); });
  renameForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = renameInput.value.trim();
    if (!name || name === runName) { closeRename(); return; }
    try {
      const r = await Agenti.post(u(`${base}/rename`), { name });
      paintName(r.name || name);
      closeRename();
    } catch (err) {
      renameInput.setCustomValidity(Agenti.errorText(err));
      renameInput.reportValidity();
      renameInput.addEventListener("input", () => renameInput.setCustomValidity(""), { once: true });
    }
  });

  // ---------- tools & permissions ----------
  // What this agent is actually able to do, from the same declarations that
  // enforce it. Loaded once; reaching this page already required agent:read.
  (async function loadTools() {
    try {
      const t = await Agenti.memo(`${base}/tools`);
      const mcp = t.mcp_tools || [];
      const cli = t.command_line_tools || { items: [] };
      const items = cli.items || [];
      els.toolsSummary.textContent =
        `${mcp.length} tool${mcp.length === 1 ? "" : "s"}` +
        (items.length ? `, ${items.length} ${cli.enforced ? "allowed program" : "external tool"}${items.length === 1 ? "" : "s"}` : "") +
        (t.scope_kind ? ` · ${scopeWords(t.scope_kind)}` : "");
      // Each tool and program is a title (its name) over an italic subtitle
      // (what it does) — the site-wide .ti item, not "name — description".
      const toolList = mcp.map((x) => Agenti.ti(x.name, x.purpose, { icon: "wrench", mono: true })).join("");
      const cliList = items.map((x) => Agenti.ti(x.name, x.purpose, { icon: "terminal", mono: true })).join("");
      const denied = t.denied_patterns || [];
      els.toolsBody.innerHTML = `
        ${t.scope_kind === "FilesScope"
          ? Agenti.ti("Attached files", "Works only on files an operator attached to the run. No network, no target.", { icon: "target", cls: "ti-scope" })
          : t.scope_kind ? Agenti.ti(`Scope: ${scopeWords(t.scope_kind)}`, "The engagement's boundary — a target can only narrow it.", { icon: "target", cls: "ti-scope" }) : ""}
        <h3 class="ih" data-icon="wrench">Tools</h3>
        <div class="ti-grid">${toolList || '<p class="muted">None declared.</p>'}</div>
        ${items.length ? `<h3 class="ih" data-icon="terminal">${cli.enforced ? "Programs it may run" : "External programs"}</h3>
        <div class="ti-grid">${cliList}</div>` : ""}
        ${denied.length ? `<h3 class="ih" data-icon="lock">Always refused</h3>
        <p class="denied-patterns">${denied.map((p) => `<code>${esc(p)}</code>`).join(" ")}</p>` : ""}
        <p class="hint ih" data-icon="shield">No raw shell. Scope is enforced outside the conversation.</p>`;
      applyIcons(els.toolsBody);
    } catch (err) {
      els.toolsSummary.textContent = "";
      els.toolsBody.innerHTML = `<p class="hint warn">${esc(Agenti.errorText(err))}</p>`;
    }
  })();

  const say = (kind, el, text) => Agenti.hint(el, kind === "err", text);

  // ---------- the console ----------
  // What the agent said, every step it took, and what you or a teammate said
  // to it, in session form — see activity.js. Built here, filled below. A
  // model switch the run applied updates the model chip.
  let currentModel = "";
  const feed = new AgentiActivity.Feed(els.feed, {
    you: viewUser || "You", session: true,
    onModel: (m) => { currentModel = m; paintModel(); },
    onSubagent: (id) => openSubagent(id),
  });
  // ---------- a console's rows ----------
  // Followed live, or read once; `query` picks a subagent's ("?subagent=sub-1").
  function follow(into, query, onEnd, more = {}) {
    const stream = Agenti.stream(u(`${base}/stream${query}`), {
      // The server ended the feed for good (access removed, or too many feeds
      // open): stop reconnecting and say why.
      ended: (d) => { stream.close(); onEnd(); say("err", els.msg, d.reason || "This live feed ended — reload the page."); },
      reset: () => into.clear(),
      finding: (f) => into.add(f, { live: true }),
      error: () => { /* EventSource reconnects on its own */ },
      ...more,
    });
    return stream;
  }
  const recorded = (query = "") => Agenti.get(u(`${base}/findings?n=500${query}`));

  // ---------- subagents ----------
  // Helpers the agent started (subagents.py): a list behind one button. The
  // one picked shows its console in the main one's place, with a way back.
  // Messages always go to the main agent.
  const subs = { nav: document.getElementById("ag-subagents"), btn: document.getElementById("ag-sub-btn"),
                 menu: document.getElementById("ag-sub-menu"), back: document.getElementById("ag-sub-back"),
                 bar: document.getElementById("ag-subagent-bar"), el: document.getElementById("ag-sub-feed"),
                 open: "", stream: null, ending: null, rows: [] };
  const subFeed = new AgentiActivity.Feed(subs.el, { you: viewUser || "You", session: true });
  wireDropdown(subs.btn, subs.menu);
  const SUB_WORDS = { waiting: "Waiting its turn", working: "Working", done: "Done", stopped: "Stopped", failed: "Failed" };
  const subBusy = (r) => r.status === "working" || r.status === "waiting";
  const count = Agenti.count;
  // What it has found, in the colour of the worst of it.
  const subFound = (r) => {
    const sev = r.findings && AgentiMarkdown.SEVERITIES.includes(r.worst) ? r.worst : "";
    return sev ? `<span class="sev sev-${sev}" title="${esc(`Worst: ${sev}`)}">${esc(count(r.findings, "finding"))}</span>`
      : `<span class="sub-none">${subBusy(r) ? "" : "No findings"}</span>`;
  };
  // Sets el's HTML when it changed, keeping the keyboard's place in it.
  function setHtml(el, html) {
    if (el.dataset.shown === html) return;
    const at = el.contains(document.activeElement) ? document.activeElement.dataset.sub : null;
    el.innerHTML = html;
    el.dataset.shown = html;
    if (at) el.querySelector(`[data-sub="${CSS.escape(at)}"]`)?.focus({ preventScroll: true });
  }
  function paintSubagents(live, runGoing) {
    subs.rows = Array.isArray(live.subagents) ? live.subagents : [];
    subs.nav.hidden = !subs.rows.length;
    const working = subs.rows.filter((r) => r.status === "working").length;
    setHtml(subs.btn, `${Agenti.icon("team", 15)}<span>Subagents</span><span class="sub-count">${subs.rows.length}</span>`
      + `${working && runGoing ? `<span class="sub-busy"><span class="sub-dot" aria-hidden="true"></span>${working} working</span>` : ""}${Agenti.icon("chevron-down", 13)}`);
    const groups = [["Working now", (r) => r.status === "working"], ["Waiting", (r) => r.status === "waiting"], ["Finished", (r) => !subBusy(r)]];
    setHtml(subs.menu, groups.map(([title, pick]) => [title, subs.rows.filter(pick)]).filter(([, rows]) => rows.length)
      .map(([title, rows]) => `<div class="sub-group">${esc(title)}</div>${rows.map((r) => AgentiActivity.subagentRow(r,
        `${r.status === "stopped" || r.status === "failed" ? `<span class="sub-none">${esc(SUB_WORDS[r.status])}</span>` : ""}${subFound(r)}`,
        { button: true, current: r.id === subs.open })).join("")}`).join(""));
    const row = subs.rows.find((r) => r.id === subs.open);
    if (!row) return;
    const state = SUB_WORDS[row.status] ? row.status : "stopped";
    setHtml(subs.bar, `<div class="sub-open-head"><div class="sub-text"><span class="sub-name">${esc(row.label || row.id)}</span>
        <span class="sub-where">${esc([row.label ? row.id : "", AgentiActivity.shortTargets(row.target, 12)].filter(Boolean).join(" · "))}</span></div>
        ${subBusy(row) && runGoing && may("agent:stop") ? `<button type="button" class="btn btn-sm danger" data-stop-sub="${esc(row.id)}">Stop</button>` : ""}</div>
      <div class="sub-facts"><span class="sub-state ${state}"><span class="sub-dot" aria-hidden="true"></span>${esc(SUB_WORDS[state])}</span><span>${esc(count(row.turn || 0, "step"))}</span>${subFound(row)}</div>
      ${row.why ? `<p class="sub-why">${esc(row.why.charAt(0).toUpperCase() + row.why.slice(1))}</p>` : ""}
      <details class="sub-task"${subs.taskOpen ? " open" : ""}><summary>What it was asked to do</summary><p>${esc(row.task || "")}</p></details>`);
    subFeed.working(row.status === "working" && runGoing);
    // Done: its feed has nothing more to bring, but lets its last rows arrive.
    if (subs.stream && !subs.ending && !subBusy(row)) subs.ending = setTimeout(closeSubagentFeed, 5000);
  }
  function closeSubagentFeed() {
    clearTimeout(subs.ending);
    if (subs.stream) subs.stream.close();
    subs.stream = subs.ending = null;
  }
  async function openSubagent(id) {
    closeSubagentFeed();
    subs.open = id;
    subs.bar.hidden = subs.el.hidden = subs.back.hidden = !id;
    els.feed.hidden = !!id;
    subs.taskOpen = false;
    paintSubagents(status.live || {}, isActive);
    if (!id) { els.feed.scrollTop = els.feed.scrollHeight; return; }
    subFeed.clear();
    const query = `subagent=${encodeURIComponent(id)}`;
    const row = subs.rows.find((x) => x.id === id);
    if (isActive && row && subBusy(row)) {
      subs.stream = follow(subFeed, `?${query}`, () => { subs.stream = null; });
      return;
    }
    try {
      const fx = await recorded(`&${query}`);
      if (subs.open !== id) return;
      subFeed.clear();
      if (fx && fx.length) { fx.forEach((f) => subFeed.add(f)); subs.el.scrollTop = 0; }
      else subFeed.empty("It had not started when it ended.");
    } catch (e) { subFeed.empty(Agenti.errorText(e)); }
  }
  subs.menu.addEventListener("click", (e) => {
    const b = e.target.closest("[data-sub]");
    if (!b) return;
    subs.btn.click();                                    // closes the list
    if (b.dataset.sub !== subs.open) openSubagent(b.dataset.sub);
  });
  subs.back.addEventListener("click", () => openSubagent(""));
  subs.bar.addEventListener("toggle", (e) => { subs.taskOpen = e.target.open; }, true);     // stays as left on a repaint
  subs.bar.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-stop-sub]");
    if (!b) return;
    const id = b.dataset.stopSub;
    if (!(await Agenti.ask({ title: `Stop ${id}?`, ok: `Stop ${id}`, danger: true,
      body: "Only this subagent ends. What it recorded stays in the report, and the run goes on without it." }))) return;
    b.disabled = true;
    try { await Agenti.post(u(`${base}/subagents/${encodeURIComponent(id)}/stop`)); say("ok", els.msg, `Stopping ${id}.`); }
    catch (err) { say("err", els.msg, Agenti.errorText(err)); b.disabled = false; }
  });

  // A run's report page: `r` a history row (its file), or none for the latest.
  const reportHref = (r, extra) => `report.html?agent=${encodeURIComponent(agent)}`
    + (copy ? `&copy=${encodeURIComponent(copy)}` : "") + (r && r.report ? `&file=${encodeURIComponent(r.report)}` : "")
    + viewQS + (extra || "");

  // ---------- permissions ----------
  let perms = [];
  try {
    const p = await Agenti.me();
    perms = p.permissions || [];
  } catch (err) {
    pageEmpty(Agenti.errorText(err), dashboardHref);
    return;
  }
  // On someone else's run an admin may only end it or mark it reviewed.
  const ADMIN_VIEW = new Set(["agent:stop", "agent:note:ack"]);
  const may = (p) => perms.includes(p === "agent:note:ack" ? "agent:note" : p)
    && (!viewUser || ADMIN_VIEW.has(p));

  // "Send output to another agent" (send-output.js): your own run only, and only
  // if you may start agents — it ends in an attached file for your next run.
  const sendBtn = document.getElementById("ag-send");
  sendBtn.dataset.sendAgent = agent;
  sendBtn.dataset.sendCopy = copy || "";
  sendBtn.hidden = !!viewUser || !perms.includes("agent:start");

  // ---------- exploit approvals: per-action, CLAUDE.md safety invariant 3 ----
  // Unlike the tool-allowlist offers below, approving one of these FIRES a
  // real Metasploit module against a real target immediately — so deciding
  // needs a fresh re-authentication (password+2FA or a passkey), bound to
  // exactly this request, via the same popup admin-sensitive actions use.
  const exploitBox = document.getElementById("ag-exploit-approvals");
  let exploitKey = null;
  async function refreshExploitApprovals(question) {
    // This endpoint only exists for the exploit agent (CLAUDE.md safety
    // invariant 3, carve-out B) — every other agent's page would otherwise
    // poll it on every SSE event and get a 400 back for no reason.
    if (agent !== "exploit") return;
    if (!question) { exploitKey = null; exploitBox.hidden = true; exploitBox.innerHTML = ""; return; }
    if (exploitKey === question) return;
    exploitKey = question;
    let list = [];
    try { list = await Agenti.get(`${base}/action-pending`); } catch (e) { return; }
    // The list holds every run of yours that waits; this page is about one of them.
    if (copy) list = list.filter((r) => String(r.slot || "").endsWith(`.${copy}`));
    exploitBox.hidden = !list.length;
    exploitBox.innerHTML = list.map((r) => {
      // The module and every option exactly as they will be used: the summary is the run's own words.
      const options = Object.entries(r.options || {}).map(([k, v]) =>
        `<dt>${esc(Agenti.visible(k))}</dt><dd><code>${esc(Agenti.visible(v))}</code></dd>`).join("");
      return `
      <div class="banner warn show" data-id="${esc(r.request_id)}" data-hash="${esc(r.options_hash)}" data-what="${esc(Agenti.visible(`${r.module} on ${(r.options || {}).RHOSTS || (r.target_hosts || []).join(", ") || "its session"}`))}" style="margin:6px 0;">
        <strong>APPROVE THIS?</strong>
        <div style="margin:4px 0;overflow-wrap:anywhere;">${esc(Agenti.visible(r.plain_summary || ""))}</div>
        <dl class="kv"><dt>Module</dt><dd><code>${esc(Agenti.visible(r.module))}</code></dd>${options}</dl>
        <div class="muted" style="overflow-wrap:anywhere;">Its reason (written by the agent): "${esc(r.reason || "none given")}"</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:6px;">
          <button type="button" class="btn btn-sm btn-primary" data-decide="approve">Approve — fire it now</button>
          <button type="button" class="btn btn-sm" data-decide="reject">Reject</button>
        </div>
        <p class="hint" style="margin:6px 0 0;">This fires immediately on approval. Scope is still enforced; nothing outside the engagement can be targeted.</p>
      </div>`;
    }).join("");
  }
  exploitBox.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-decide]"); if (!b) return;
    const row = b.closest("[data-id]");
    const requestId = row.dataset.id;
    const decision = b.dataset.decide;
    let reason = "";
    if (decision === "reject") {
      reason = await Agenti.ask({ title: "Reject this exploit action?", ok: "Continue",
        input: { label: "Why? The agent will be told.", placeholder: "e.g. Too noisy for business hours" } });
      if (!reason) return;
    }
    const busy = (on) => row.querySelectorAll("button").forEach((x) => (x.disabled = on));
    busy(true);
    try {
      const res = await Agenti.approvePost(`${base}/action-pending/${encodeURIComponent(requestId)}`,
        { decision, options_hash: row.dataset.hash, reason: reason || undefined }, {
          title: decision === "approve" ? "Approve this exploit action?" : "Reject this exploit action?",
          description: decision === "approve"
            ? `This fires ${row.dataset.what} the moment you confirm.`
            : "The agent will be told why and asked to wait for guidance.",
        });
      if (!res) { busy(false); return; }
      exploitKey = null; await refreshExploitApprovals(`force-${Date.now()}`);
    } catch (err) {
      busy(false);
      Agenti.ask({ title: "The decision wasn't recorded", body: Agenti.errorText(err), notice: true });
    }
  });

  // ---------- tool approvals ----------
  const approvalBox = document.getElementById("ag-tool-approvals");
  let approvalKey = null;
  async function refreshToolApprovals(question) {
    if (!question) { approvalKey = null; approvalBox.hidden = true; approvalBox.innerHTML = ""; return; }
    if (approvalKey === question) return;       // already drawn for this state of the run
    approvalKey = question;
    let list = [];
    try { list = (await Agenti.get(`${base}/tool-approvals`)).requests || []; } catch (e) { return; }
    const offered = list.filter((r) => r.offered);
    approvalBox.hidden = !offered.length;
    approvalBox.innerHTML = offered.map((r) => `
      <div class="banner warn show" data-id="${esc(r.id)}" data-slot="${esc(r.slot)}" style="margin:6px 0;">
        <strong>The agent asks to use <code>${esc(r.program)}</code> for this run.</strong>
        <div class="muted">${esc(r.purpose || "")}</div>
        <div style="margin:4px 0;overflow-wrap:anywhere;">Its reason (written by the agent): “${esc(r.reason || "none given")}”</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-sm btn-primary" data-decide="approve">Allow for this run</button>
          <button type="button" class="btn btn-sm" data-decide="deny">Decline</button>
          ${Agenti.tip("For this run only. Scope and safety checks still apply.")}
        </div>
      </div>`).join("");
  }
  approvalBox.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-decide]"); if (!b) return;
    const row = b.closest("[data-id]");
    b.disabled = true;
    try {
      const url = `${base}/tool-approvals/${encodeURIComponent(row.dataset.id)}`;
      const body = { slot: row.dataset.slot, decision: b.dataset.decide };
      // Allowing a program widens what the run may do: it takes your password
      // and a fresh 2FA code, or a passkey (decision 6). Declining is one click.
      if (b.dataset.decide === "approve") {
        const res = await Agenti.approvePost(url, body, {
          title: "Allow this program for this run?",
          description: "The agent may use it for this run only, on in-scope targets, with every safety check still applied.",
        });
        if (!res) { b.disabled = false; return; }
      } else {
        await Agenti.post(url, body);
      }
      approvalKey = null; approvalBox.hidden = true; approvalBox.innerHTML = "";
    } catch (err) { b.disabled = false; Agenti.ask({ title: "The decision wasn't recorded", body: Agenti.errorText(err), notice: true }); }
  });

  // ---------- preferences (memory.md): this user's notes for this agent ----------
  // Yours to edit with just your session; an admin viewing your dashboard
  // gets it read-only. It never widens anything — the server frames it so.
  if (viewUser ? true : perms.includes("agent:start")) {
    const memPanel = document.getElementById("ag-memory-panel");
    memPanel.hidden = false;
    document.getElementById("ag-memory-title").textContent = viewUser ? `${viewUser}'s preferences` : "My preferences";
    document.getElementById("ag-memory-summary").textContent = viewUser
      ? "view only" : "style notes for your runs";
    // Preferences the agent itself SUGGESTED during this user's runs. Nothing
    // is saved until the owner says yes; an admin looking in never sees these.
    const propBox = document.getElementById("ag-memory-proposals");
    async function loadProposals() {
      if (viewUser) return;
      let list = [];
      try { list = (await Agenti.get(`${base}/memory/proposals`)).proposals || []; } catch (e) { return; }
      const sum = document.getElementById("ag-memory-summary");
      sum.textContent = list.length
        ? `${list.length} suggestion${list.length === 1 ? "" : "s"} from the agent waiting for you`
        : "style notes for your runs";
      propBox.innerHTML = list.length ? `
        <div class="banner warn show" style="margin:8px 0;">
          <strong>The agent suggests remembering:</strong>
          <div class="list" style="margin-top:6px;">${list.map((p) => `
            <div class="list-row" data-id="${esc(p.id)}">
              <div style="flex:1;overflow-wrap:anywhere;">${esc(p.text)}</div>
              <button type="button" class="btn btn-sm btn-primary" data-decide="approve">Add to my preferences</button>
              <button type="button" class="btn btn-sm" data-decide="dismiss">Dismiss</button>
            </div>`).join("")}</div>
          <p class="hint" style="margin:6px 0 0;">Written by the agent${Agenti.tip("Nothing is saved unless you add it.")}</p>
        </div>` : "";
    }
    propBox.addEventListener("click", async (e) => {
      const b = e.target.closest("[data-decide]"); if (!b) return;
      const id = b.closest("[data-id]").dataset.id;
      b.disabled = true;
      try {
        await Agenti.post(`${base}/memory/proposals/${encodeURIComponent(id)}`, { decision: b.dataset.decide });
        await loadProposals();
        if (b.dataset.decide === "approve" && mounted) { mounted = false; memPanel.open = false; memPanel.open = true; }
      } catch (err) { b.disabled = false; Agenti.ask({ title: "The decision wasn't recorded", body: Agenti.errorText(err), notice: true }); }
    });
    loadProposals();
    let mounted = false;
    memPanel.addEventListener("toggle", () => {
      if (!memPanel.open || mounted) return;
      mounted = true;
      AgentiContextEditor.mount(document.getElementById("ag-memory-editor"), {
        url: `${base}/memory${viewUser ? `?user=${encodeURIComponent(viewUser)}` : ""}`,
        postUrl: `${base}/memory`, title: "Preferences", readOnly: !!viewUser,
        blurb: viewUser
          ? "View only — preferences belong to their owner."
          : "Read at the start of each of your runs. Style only — never scope or tools.",
      });
    });
  }

  // ---------- engagement ----------
  // The organization's, shared by every agent: read-only here, always.
  // Authoring and approving it lives in Settings.
  async function paintEngagement() {
    let data;
    try {
      data = await Agenti.get(`${base}/engagement`);
    } catch (err) {
      els.engBody.innerHTML = `<p class="hint warn">${esc(Agenti.errorText(err))}</p>`;
      return;
    }
    const record = data.record || {};
    // `view` is THIS agent's own scope-kind-filtered slice (a CIDR agent
    // never sees a domain agent's entries, or vice versa) — the same split
    // the tool allow-list/scope boundary itself enforces, not just this
    // page's own choice of what to show.
    const view = data.view || { in_scope: [], out_of_scope: [] };
    const st = data.approval_status || {};
    const lineCount = (view.in_scope || []).length + (view.out_of_scope || []).length;
    if (!data.exists) {
      els.engSummary.textContent = "not set";
      els.engBody.innerHTML = `<p class="hint warn">No engagement yet — an admin must set one before this agent can start.</p>${engagementLink()}`;
      return;
    }
    if (data.invalid) {
      els.engSummary.textContent = "invalid record";
      els.engBody.innerHTML = `<p class="hint warn">${esc(data.invalid)}</p>${engagementLink()}`;
      return;
    }
    els.engSummary.textContent = `${record.engagement_id || "?"} · ${lineCount} scope ${lineCount === 1 ? "entry" : "entries"}`;
    let statusLine;
    if (st.current) statusLine = `<span class="ok-text">approved by ${esc(st.approved_by || "?")} — current</span>`;
    else if (st.approved) statusLine = `<span class="warn-text">stale — ${esc(st.reason || "edited since approval")}</span>`;
    else statusLine = `<span class="warn-text">not approved — ${esc(st.reason || "no approval on record")}</span>`;
    // A change waiting for a second admin narrows what runs may touch now.
    if (data.pending) statusLine += `<br><span class="warn-text">a change by ${esc(data.pending.author)} is waiting for approval: until then, runs must fit both versions (the scope below is what both allow)</span>`;
    const pol = data.effective_policy || {};
    const models = (pol.allowed_models || []).join(", ") || "(none)";
    const policyLine = `caps up to ${esc(String(pol.max_turns_ceiling))} turns / `
      + `$${esc(String(pol.max_budget_usd_ceiling))} / ${esc(String(pol.timeout_s_ceiling))}s &middot; models: ${esc(models)}`;
    els.engBody.innerHTML = `
      <dl class="kv">
        <dt>Engagement</dt><dd>${esc(record.engagement_id || "—")}</dd>
        <dt>Client</dt><dd>${esc(record.client || "—")}</dd>
        <dt>Authorized by</dt><dd>${esc(record.authorizing_party || "—")}${record.authorizing_title ? ` (${esc(record.authorizing_title)})` : ""}</dd>
        <dt>Valid</dt><dd>${esc(record.valid_from || "?")} to ${esc(record.valid_until || "?")}</dd>
        <dt>This agent's scope (${esc(view.scope_kind ? scopeWords(view.scope_kind) : "?")})</dt>
        <dd>${(view.in_scope || []).map((s) => esc(s)).join("<br>") || '<span class="warn-text">none — this agent cannot start</span>'}</dd>
        <dt>Out of scope</dt><dd>${(view.out_of_scope || []).map((s) => esc(s)).join("<br>") || "(none)"}</dd>
        <dt>Emergency contact</dt><dd>${esc(record.emergency_contact || "—")}</dd>
        <dt>Approval</dt><dd>${statusLine}</dd>
        <dt>Policy</dt><dd>${policyLine}</dd>
      </dl>
      ${record.updated_by ? `<p class="hint">last changed by ${esc(record.updated_by)}</p>` : ""}
      ${engagementLink()}`;
  }

  function engagementLink() {
    return `<p class="hint">Shared by every agent · <a href="settings.html#engagement">Edit in Settings</a></p>`;
  }

  (async function loadEngagement() {
    // A file-analysis agent runs without an engagement (it touches no network
    // or client asset), so there is nothing to show for it. The same /tools
    // read as loadTools() above (one request: Agenti.memo).
    try {
      const t = await Agenti.memo(`${base}/tools`);
      if (t.scope_kind === "FilesScope") return;
    } catch (err) { /* fall through: show the panel, which reports its own error */ }
    els.engPanel.hidden = false;
    await paintEngagement();
  })();

  // ---------- status ----------
  let status;
  try {
    status = await Agenti.get(u(`${base}/status`));
  } catch (err) {
    say("err", els.awaiting, Agenti.errorText(err));
    status = { live: {} };
  }
  // Repainted in place on every status (applyStatus, at the end): the page
  // never reloads to follow the run.
  let isActive = status.state === "active";
  let isFrozen = isActive && status.freezer === "frozen";

  function paintHeader(st) {
    const l = st.live || {};
    if (st.name && st.name !== runName) paintName(st.name);
    const meta = [
      st.target || l.target || "no target",
      l.turn !== undefined ? `turn ${l.turn}` : null,
      l.findings_count !== undefined ? Agenti.count(l.findings_count, "finding") : null,
      l.launched_by ? `launched by ${plabel(l.launched_by)}${l.launched_via ? ` (${l.launched_via})` : ""}` : null,
    ].filter(Boolean).join(" · ");
    els.meta.textContent = meta;
    els.meta.title = meta;
    const question = (l.awaiting_operator && l.awaiting_operator.question) || null;
    // An exploit/session-command proposal already gets its own banner with
    // real Approve/Reject buttons (refreshExploitApprovals) — typing a
    // reply in the composer below does NOT approve anything, it is just a
    // steering message the model sees next turn. Saying "answer in the box
    // below" here for this case is actively misleading (the exact
    // confusion that caused "it keeps requesting approval and timing out"
    // in practice), so this case points at that banner instead.
    const isExploitQuestion = /^\[(Exploit|Command) approval pending\]/.test(question || "");
    if (question && st.state === "active") {
      Agenti.banner(els.needsInput, "warn", isExploitQuestion
        ? `Waiting on ${viewUser || "you"} to approve or reject below: ${question.replace(/ \(request_id=[0-9a-f]+\)$/, "")}`
        : viewUser ? `Waiting on ${viewUser}: ${question}` : `Waiting on you: ${question} — answer in the box below.`);
    } else if (question) {
      // The run ended (turn cap, stop, timeout) with its question still open.
      Agenti.banner(els.needsInput, "warn", `Before it ended, the agent asked: ${question}${viewUser ? "" : " — resume the run to answer."}`);
    } else {
      els.needsInput.hidden = true;
    }
    // A tool request is a question with buttons: the agent asked to use one
    // program from the admin-reviewed catalog for THIS run. Only the run's
    // owner decides, so an admin looking in sees the question but no buttons.
    // Keyed on the run's state and question, not on the question's wording: an
    // agent may ask something else afterwards, and the request is still waiting.
    refreshExploitApprovals(viewUser ? null : `${l.phase || ""}|${question || ""}`);
    refreshToolApprovals(viewUser ? null : `${l.phase || ""}|${question || ""}`);
    const [cls, label, full] = R.badge(st);
    els.badge.innerHTML = `<span class="badge ${cls}" title="${esc(full)}">${esc(label)}</span>`;
    els.consoleStatus.className = `console-status ${cls}`;
    // "paused" here means a frozen LIVE run; a finished run shows its outcome
    // (its badge class may also be "paused" — the Task History reading of
    // "incomplete" — which is not the same thing as someone pressing Pause).
    els.consoleStatus.textContent = st.state === "active"
      ? (cls === "warn-soft" ? `? waiting on ${viewUser || "you"}`
        : st.freezer === "frozen" ? "❚❚ paused" : `● live — turn ${l.turn ?? 0}`)
      : l.phase === "finished" ? `ended — ${full}` : "no run";
    // "Working… 12s" at the foot of the console while the run is busy, not
    // while it is paused or waiting on someone.
    feed.working(st.state === "active" && st.freezer !== "frozen" && !question);
    paintSubagents(l, st.state === "active");
  }
  paintHeader(status);

  // ---------- controls (icon buttons in the composer) ----------
  // Which are offered follows the run's state (paintControls, on every
  // status). After an action the page re-reads the status and repaints.
  const controlPerm = { pause: "agent:pause", resume: "agent:resume", stop: "agent:stop", interrupt: "agent:stop" };
  const controlBtns = Array.from(els.controls.querySelectorAll("[data-action]"));
  function paintControls() {
    const resumable = isFrozen || (!isActive && (status.live || {}).phase === "finished");
    controlBtns.forEach((btn) => {
      const action = btn.dataset.action;
      const relevant = action === "resume" ? resumable
        : action === "pause" ? (isActive && !isFrozen) : isActive;
      btn.hidden = !may(controlPerm[action]) || !relevant;
    });
    // A single visible control is an unlabeled glyph with no siblings to give
    // it context — a finished run leaves just "▶". One control gets its name;
    // several stay compact, where their grouping and tooltips carry it.
    const shown = controlBtns.filter((b) => !b.hidden);
    controlBtns.forEach((b) => b.classList.toggle("with-label", shown.length === 1 && b === shown[0]));
    els.controls.hidden = !shown.length;
  }
  controlBtns.forEach((btn) => {
    const action = btn.dataset.action;
    btn.addEventListener("click", async () => {
      if (action === "interrupt" && !(await Agenti.ask({ title: "Interrupt this run?", ok: "Interrupt", danger: true,
        body: "The step in flight is aborted immediately and the run ends. A partial report is still written. To carry on with the same context afterwards, resume it." }))) return;
      if (action === "stop" && !(await Agenti.ask({ title: "Stop this run?", ok: "Stop run", danger: true,
        body: "It ends once the step in flight finishes, and a partial report is written. Use Interrupt to abort that step now." }))) return;
      btn.disabled = true;
      try {
        const r = await Agenti.post(u(`${base}/${action}`));
        say("ok", els.msg, r.note || { pause: "Paused.", resume: "Resumed.", stop: "Stopped — a partial report was written.",
                                       interrupt: "Interrupt sent — the run is ending." }[action]);
        await refreshStatus();
      } catch (e) {
        say("err", els.msg, Agenti.errorText(e));
      } finally {
        btn.disabled = false;
      }
    });
  });
  paintControls();

  // ---------- the model, and /model ----------
  // The chip names the run's model ("Claude · haiku"), following any switch
  // the run applies. On a live, unpaused run you may steer (agent:chat: a new
  // model changes what the run spends, so it needs at least what a message
  // needs), it opens /model. A switch stays within the run's provider and
  // takes effect after the step in flight; the run re-checks the allowed list
  // itself and records a refusal, which the console shows.
  currentModel = status.model || "";
  const canSwitch = () => isActive && !isFrozen && may("agent:chat") && !viewUser;
  function paintModel() {
    if (!currentModel) { els.modelChip.hidden = true; return; }
    const can = canSwitch();
    if (can && !chipSelect) makeChipSelect();
    if (chipSelect) {
      chipSelect.disabled = !can;
      chipSelect.style.display = can ? "" : "none";
      els.modelChip.tabIndex = can ? -1 : 0;
      if (can) els.modelChip.setAttribute("aria-hidden", "true"); else els.modelChip.removeAttribute("aria-hidden");
    }
    const d = AgentiModels.describe(currentModel);
    els.modelChip.hidden = false;
    els.modelChip.innerHTML = `<span class="cat-icon" aria-hidden="true">${Agenti.icon(d.icon, 13)}</span>`
      + `<span>${d.name ? `${esc(d.name)} · ` : ""}${esc(AgentiModels.displayName(currentModel))}</span>`
      + (can ? `<span class="chev" aria-hidden="true"></span>` : "");
    els.modelChip.disabled = !can;
    els.modelChip.title = can ? "Switch the model after the step it is on (/model)" : "The model this run uses";
    els.modelChip.setAttribute("aria-label", `Model: ${d.name ? d.name + " " : ""}${AgentiModels.displayName(currentModel)}${can ? ". Switch it" : ""}`);
    if (chipSelect && modelNames) modelNames.then(paintChipOptions);
  }

  // The run's provider's models, live, kept to what the policy allows (the
  // same list the launch page offers). Asked once.
  let modelNames = null, chipSelect = null;
  const readable = new Map();     // bare id -> "Opus 5.5" (the launch menu's names)
  function loadModelNames() {
    const provider = AgentiModels.providerOf(currentModel) || "anthropic";
    modelNames = modelNames || Agenti.get(`models?${new URLSearchParams({ provider, agent })}`)
      .then((r) => {
        for (const m of r.menu || []) readable.set(AgentiModels.bareName(m.id, provider), m.name);
        return (r.models || []).map((m) => AgentiModels.bareName(m, provider));
      })
      .catch((e) => { modelNames = null; say("err", els.msg, Agenti.errorText(e) + " You can still type /model and a model name."); return []; });
    return modelNames;
  }
  // "haiku" (as launched) is the listed claude-haiku-… model.
  function isCurrent(bare) {
    const now = AgentiModels.describe(currentModel).bare;
    return bare === now || AgentiModels.matchesAlias(now, bare);
  }
  async function switchOptions() {
    return (await loadModelNames()).map((b) => ({ value: b, hint: isCurrent(b) ? "current" : "" }));
  }
  // The chip opens the browser's own dropdown (on a phone, the OS picker):
  // a native <select> laid invisibly over it.
  // "Other model…" types /model in the message box for a name not listed.
  function paintChipOptions(names) {
    if (!chipSelect) return;
    const cur = names.find(isCurrent);
    chipSelect.innerHTML = (cur ? "" : `<option value="" selected disabled>${esc(AgentiModels.describe(currentModel).bare)}</option>`)
      + names.map((b) => `<option value="${esc(b)}"${b === cur ? " selected" : ""}>${esc(readable.get(b) || b)}${b === cur ? " (current)" : ""}</option>`).join("")
      + `<option value="__other__">Other model…</option>`;
  }
  // Made the first time the run can switch (paintModel).
  function makeChipSelect() {
    const wrap = document.createElement("span");
    wrap.className = "model-chip-wrap";
    els.modelChip.replaceWith(wrap);
    wrap.appendChild(els.modelChip);
    chipSelect = document.createElement("select");
    chipSelect.className = "model-chip-select";
    chipSelect.setAttribute("aria-label", "Switch the model, after the step it is on");
    wrap.appendChild(chipSelect);
    loadModelNames().then(paintChipOptions);
    chipSelect.addEventListener("change", async () => {
      const v = chipSelect.value;
      paintChipOptions(await loadModelNames());       // the chip shows the run's model until it switches
      if (v === "__other__") slash.open("/model ");
      else if (v) switchModel(v);
    });
  }
  paintModel();
  async function switchModel(name) {
    if (!name) { slash.open("/model "); return; }
    const provider = AgentiModels.providerOf(currentModel) || "anthropic";
    const typed = name.split(":", 1)[0];
    const full = AgentiModels.PROVIDERS.some((p) => p.id === typed) ? name : `${provider}:${name}`;
    if (AgentiModels.providerOf(full) !== provider) {
      say("err", els.msg, `This run uses ${AgentiModels.describe(currentModel).name || "its provider"}. A run keeps its provider: start a new run to use ${name}.`);
      return;
    }
    try {
      await Agenti.post(u(`${base}/set-model`), { model: full });
      feed.switchPending(name);
      say("ok", els.msg, `Switching to ${name} after the step it is on.`);
    } catch (e) {
      say("err", els.msg, Agenti.errorText(e));
    }
  }
  els.modelChip.addEventListener("click", () => { if (canSwitch()) slash.open("/model "); });

  // ---------- composer ----------
  async function send(kind, typed) {
    const text = (typed ?? els.chatInput.value).trim();
    if (!text) return;
    els.sendBtn.disabled = true; els.noteBtn.disabled = true;
    try {
      await Agenti.post(u(`${base}/${kind === "note" ? "note" : "say"}`), { body: text });
      els.chatInput.value = "";
      if (kind === "message") {
        // Visible at once, replaced by the consumed row once the step in flight ends.
        feed.queue(text);
        say("ok", els.msg, "Sent — the agent sees it after the step it is on.");
      } else {
        say("ok", els.msg, "Note recorded. It appears in the report and in the ledger, and never reaches the model.");
      }
    } catch (e) {
      say("err", els.msg, Agenti.errorText(e));
    } finally {
      paintComposer();
      els.chatInput.focus();
    }
  }
  if (matchMedia("(max-width: 480px)").matches) els.chatInput.placeholder = "Message, or / for commands";
  const basePlaceholder = els.chatInput.placeholder;
  if (viewUser) els.chatForm.hidden = true;   // nobody steers someone else's run
  function paintComposer() {
    els.sendBtn.disabled = !isActive || !may("agent:chat");
    els.noteBtn.disabled = !may("agent:note");
    els.chatInput.disabled = !isActive || !(may("agent:chat") || may("agent:note"));
    els.chatInput.placeholder = !isActive ? "This run has ended — resume it to keep talking to it."
      : !may("agent:chat") ? "You may add notes, but not steer this run." : basePlaceholder;
    // The whole bar reads as inert when nothing in it can be used, rather than
    // leaving a fully-styled Send button beside a disabled input.
    els.chatForm.classList.toggle("is-disabled", els.sendBtn.disabled && els.noteBtn.disabled);
  }
  paintComposer();
  // "/" commands: the same actions as the buttons beside the box, offered
  // only when the button would be (your role, the run's state).
  const control = (action) => {
    const btn = els.controls.querySelector(`[data-action="${action}"]`);
    return btn && !btn.hidden ? btn : null;
  };
  const slash = AgentiSlash.attach(els.chatInput, {
    onError: (text) => say("err", els.msg, text),
    commands: () => [
      canSwitch() && { name: "model", args: "<name>", about: "Switch the model after the step it is on",
        optionsTitle: `${AgentiModels.describe(currentModel).name || "Models"} models allowed here`,
        options: switchOptions, run: switchModel },
      may("agent:note") && { name: "note", args: "<text>", about: "Add a note to the ledger and report; the model never sees it",
        run: (text) => (text ? send("note", text) : slash.open("/note ")) },
      ...[["pause", "Freeze the run where it is"], ["resume", "Carry on from where it stopped"],
          ["stop", "End after the step in flight; a partial report is written"],
          ["interrupt", "Abort the step in flight now and end the run"]]
        .filter(([a]) => control(a)).map(([a, about]) => ({ name: a, about, run: () => control(a).click() })),
      !document.getElementById("ag-attach-btn").hidden && { name: "attach", about: "Attach a file to this run",
        run: () => document.getElementById("ag-attach-btn").click() },
      { name: "help", about: "List these commands", run: () => slash.open("/") },
    ].filter(Boolean),
  });
  els.chatForm.addEventListener("submit", (e) => {
    e.preventDefault();
    if (slash.handle(els.chatInput.value.trim())) return;
    send("message");
  });
  els.noteBtn.addEventListener("click", () => send("note"));

  // ---------- files ----------
  // What the operator attached to this run, and any waiting for the next.
  // The paperclip adds more: a run going now gets a file at once (and is
  // told), otherwise the next run does. Never on someone else's run.
  const filesPanel = document.getElementById("ag-files-panel");
  async function loadFiles() {
    try {
      const l = await Agenti.get(u(`${base}/files`));
      const n = AgentiFiles.render(document.getElementById("ag-files-body"), l, viewUser ? {} : {
        onRemove: async (name) => {
          try { await Agenti.del(u(`${base}/files/${encodeURIComponent(name)}`)); }
          catch (e) { say("err", els.msg, Agenti.errorText(e)); }
          loadFiles();
        },
      });
      const run = (l.run || []).length, waiting = (l.pending || []).length;
      document.getElementById("ag-files-summary").textContent =
        [run && `${run} on this run`, waiting && `${waiting} waiting for the next`].filter(Boolean).join(" · ");
      filesPanel.hidden = !n;
    } catch (e) { filesPanel.hidden = true; }
  }
  loadFiles();
  const attachBtn = document.getElementById("ag-attach-btn");
  if (viewUser || !may("agent:start")) attachBtn.hidden = true;
  else AgentiFiles.wireAttachButton(attachBtn, {
    path: () => u(`${base}/files`), say: (kind, text) => say(kind, els.msg, text), done: loadFiles,
  });

  // ---------- the console feed ----------
  // While the run is live its stream drives the page: every status repaints
  // in place (applyStatus), and once the run has stopped AND finished writing
  // (Agenti.run.ended; "deactivating" is still writing its report), the
  // finished view — report, "Mark complete" — is painted without a reload.
  let liveFeed = null, sawLive = false;
  function openFeed() {
    liveFeed = follow(feed, "", () => { liveFeed = null; }, { status: applyStatus });
  }
  if (isActive) {
    sawLive = true;
    openFeed();
  } else {
    try {
      const fx = await recorded();
      if (fx && fx.length) {
        feed.clear();
        fx.forEach((f) => feed.add(f));
        feed.finish(reportHref());
        els.feed.scrollTop = els.feed.scrollHeight;
      } else {
        feed.empty("No activity recorded for the last run.");
      }
    } catch (e) {
      feed.empty(Agenti.errorText(e));
    }
  }

  // ---------- this run's record + review ----------
  // Every start is its own isolated run, so this page is about ONE run; there
  // is no list of earlier runs here (Task History, on the dashboard, is that
  // list). What this needs from the history record is the finished run's row:
  // its outcome and report link, and whether it still awaits "Mark complete".
  let history = [];
  let reviewTarget = null;
  let selected = null;   // the run's history row, once it has finished
  let fileQuery = "";    // ?file= for that row's report (paintReport)

  async function loadHistory() {
    try {
      history = await Agenti.get(u(`${base}/history?n=50`));
    } catch (e) { history = []; }
    const mine = wantRun ? history.filter((r) => r.run_id === wantRun) : history;
    const unreviewed = mine.filter((r) => !r.acknowledged);
    if (unreviewed.length && may("agent:note:ack")) {
      els.reviewPanel.hidden = false;
      reviewTarget = unreviewed[0];
      els.reviewPanel.querySelector("[data-run]").textContent = reviewTarget.run_id;
    } else {
      els.reviewPanel.hidden = true;
      reviewTarget = null;
    }
    selected = wantRun ? history.find((r) => r.run_id === wantRun) : history[0];
  }

  els.markBtn.addEventListener("click", async () => {
    if (!reviewTarget) return;
    els.markBtn.disabled = true;
    try {
      await Agenti.post(u(`${base}/acknowledge`), { run_id: reviewTarget.run_id });
      Agenti.flash(`Marked ${agent} complete — it's now in Task History.`);
      location.href = dashboardHref;
    } catch (e) {
      say("err", els.msg, Agenti.errorText(e));
      els.markBtn.disabled = false;
    }
  });

  await loadHistory();

  // ---------- report ----------
  els.reportToggle.addEventListener("click", async () => {
    if (!els.report.hidden) { els.report.hidden = true; els.reportToggle.querySelector("span").textContent = "Show report here"; return; }
    els.report.hidden = false;
    els.reportToggle.querySelector("span").textContent = "Hide report";
    els.report.innerHTML = `<p class="muted">loading…</p>`;
    try {
      const r = await Agenti.get(u(`${base}/report${fileQuery}`));
      els.report.innerHTML = r.report_markdown ? AgentiMarkdown.render(r.report_markdown) : `<p class="muted">(empty report)</p>`;
      AgentiReport.paginate(els.report);
    } catch (err) {
      els.report.innerHTML = `<p class="hint warn">${esc(Agenti.errorText(err))}</p>`;
    }
  });
  function paintReport() {
    els.report.hidden = true;
    els.reportToggle.querySelector("span").textContent = "Show report here";
    if (!selected && !status.last_report) {
      els.reportKv.innerHTML = `<dt>Status</dt><dd class="muted">No report yet — one is written when a run finishes, is stopped, or is interrupted.</dd>`;
      els.reportActions.hidden = true;
      return;
    }
    els.reportActions.hidden = false;
    els.reportKv.innerHTML = selected ? `
      <dt>Run</dt><dd><code>${esc(selected.run_id || "?")}</code></dd>
      <dt>Outcome</dt><dd>${esc(selected.status)}${selected.reason ? ` (${esc(selected.reason)})` : ""}</dd>
      <dt>Findings</dt><dd>${esc(selected.findings_count || 0)}</dd>
      <dt>Ended</dt><dd>${esc(Agenti.when(selected.ended))}</dd>
      <dt>Reviewed by</dt><dd>${selected.acknowledged ? esc(selected.acknowledged_by) : "—"}</dd>
      <dt>File</dt><dd>${selected.report ? `<code>${esc(selected.report)}</code>` : '<span class="muted">latest (this run predates per-run report tracking)</span>'}</dd>`
      : `<dt>Latest report</dt><dd>${esc(status.last_report)}</dd>`;
    fileQuery = selected && selected.report ? `?file=${encodeURIComponent(selected.report)}` : "";
    els.reportPage.href = reportHref(selected);
    els.reportPdf.href = reportHref(selected, "#print");
    els.reportDocx.href = Agenti.withCsrf(u(`${base}/report.docx${fileQuery}`));
  }
  paintReport();

  // ---------- following the run, in place ----------
  // A status from the stream, or re-read after an action. The stream sends
  // only the fields that change, so it is merged over what the page has.
  function applyStatus(st) {
    status = { ...status, ...st };
    isActive = status.state === "active";
    isFrozen = isActive && status.freezer === "frozen";
    if (isActive) sawLive = true;
    paintHeader(status); paintControls(); paintModel(); paintComposer();
    if (isActive && !liveFeed) openFeed();               // resumed: follow it again
    else if (liveFeed && sawLive && R.ended(status)) finishRun();
  }
  async function refreshStatus() {
    try { applyStatus(await Agenti.get(u(`${base}/status`))); }
    catch (e) { say("err", els.msg, Agenti.errorText(e)); }
  }
  async function finishRun() {
    liveFeed.close(); liveFeed = null; sawLive = false;
    closeSubagentFeed();
    await loadHistory();   // its outcome, report and "Mark complete"
    paintReport();
    feed.finish(reportHref(selected));
  }
});

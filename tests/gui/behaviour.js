// behaviour.js — what the GUI's shared pieces DO, in a real browser.
//
//   node tests/gui/behaviour.js        (CHROME=<path to chrome or chromium>)
//
// visual.js checks how every page looks; this checks how the shared parts
// behave when used, against the same recorded answers (serve.py):
//   - the one question popup (Agenti.ask) that replaced confirm/prompt/alert;
//   - live feeds and timed re-reads that rest while the tab is hidden;
//   - the run console's "Working…" line surviving an empty feed;
//   - the passkey settings read once per page, a failed read retried;
//   - banners keeping their marker classes, the byte and key-shape rules;
//   - copy buttons and icons on markup added after the page loaded;
//   - the run page following a run that ends while it is open, in place
//     (fixtures/run-ends.json), never by reloading;
//   - the dashboard's re-read keeping the cards that did not come or go
//     (fixtures/dashboard-cards.json);
//   - the team chat repainting only what a new snapshot changed
//     (fixtures/team-chat.json);
//   - Settings reading each admin tab's data when the tab first opens;
//   - the Docs search: in place from the bar, This page / All docs, the panel;
//   - the launch page's model menu: newest models first, More models, effort;
//   - the launch options for a network (every port, subagents), a run's
//     subagents with their own consoles, and a report's severities
//     (fixtures/subagents.json).
// Each check prints ok/FAIL; any FAIL exits 1.
const { chromium } = require("playwright-core");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const PORT = 8433;
const BASE = `http://127.0.0.1:${PORT}`;
const CHROME = process.env.CHROME || ["/usr/bin/chromium", "/usr/bin/google-chrome", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));

const failures = [];
function check(name, ok, detail) {
  if (!ok) failures.push(name);
  console.log(`${ok ? " ok " : "FAIL"} ${name}${ok || detail === undefined ? "" : `\n       got: ${JSON.stringify(detail)}`}`);
}

function startServer() {
  return new Promise((resolve, reject) => {
    const srv = spawn("python3", [path.join(__dirname, "serve.py"), "--port", String(PORT)], { stdio: ["ignore", "pipe", "inherit"] });
    srv.stdout.on("data", (d) => { if (String(d).includes("serving")) resolve(srv); });
    srv.on("exit", (c) => reject(new Error(`serve.py exited (${c})`)));
  });
}

async function openPage(ctx, as, url) {
  await ctx.clearCookies();
  await ctx.addCookies([{ name: "gui-test", value: as, url: BASE }]);
  const p = await ctx.newPage();
  const errors = [];
  p.on("pageerror", (e) => errors.push(e.message));
  let loads = 0;
  p.on("framenavigated", (f) => { if (f === p.mainFrame()) loads++; });
  await p.goto(BASE + url, { waitUntil: "networkidle" });
  return { p, errors, loads: () => loads };
}

// Opens Agenti.ask(opts) and leaves its answer in window.__ans.
const ask = (p, opts) => p.evaluate((o) => { window.__ans = "pending"; Agenti.ask(o).then((v) => { window.__ans = v; }); }, opts);
const answer = async (p) => { await p.waitForFunction(() => window.__ans !== "pending"); return p.evaluate(() => window.__ans); };
const DLG = "#agenti-ask-dialog";

async function askChecks(p) {
  await ask(p, { title: "Plain question?", body: "Some detail." });
  check("ask: title and body shown", await p.evaluate((d) => {
    const el = document.querySelector(d);
    return el.open && el.querySelector(".approval-title").textContent === "Plain question?"
      && el.querySelector(".approval-desc").textContent === "Some detail." && !!el.querySelector(".dlg-x");
  }, DLG));
  await p.click(`${DLG} .ask-cancel`);
  check("ask: Cancel answers false", (await answer(p)) === false);

  await ask(p, { title: "Plain?" });
  await p.click(`${DLG} .ask-go`);
  check("ask: OK answers true", (await answer(p)) === true);

  await ask(p, { title: "Escape?" });
  await p.keyboard.press("Escape");
  check("ask: Escape answers false", (await answer(p)) === false);

  await ask(p, { title: "The X?" });
  await p.click(`${DLG} .dlg-x`);
  check("ask: the X answers false", (await answer(p)) === false);

  await ask(p, { title: "Stop it?", danger: true, ok: "Stop" });
  check("ask: a destructive question starts on Cancel", await p.evaluate(() => document.activeElement.classList.contains("ask-cancel")));
  check("ask: its button is the danger kind, named", await p.evaluate((d) => {
    const b = document.querySelector(`${d} .ask-go`); return b.classList.contains("danger-go") && b.textContent === "Stop";
  }, DLG));
  await p.keyboard.press("Enter");
  check("ask: Enter alone never confirms it", (await answer(p)) === false);

  await ask(p, { title: "Delete?", word: "DELETE" });
  const goOff = () => p.evaluate((d) => document.querySelector(`${d} .ask-go`).disabled, DLG);
  check("ask: word — disabled until typed", await goOff());
  await p.fill("#ask-input", "DELET");
  check("ask: word — a near miss stays disabled", await goOff());
  await p.fill("#ask-input", "DELETE");
  check("ask: word — enabled once typed", !(await goOff()));
  await p.click(`${DLG} .ask-go`);
  check("ask: word — answers true", (await answer(p)) === true);

  await ask(p, { title: "Why?", input: { label: "Reason" } });
  check("ask: input — disabled while empty", await goOff());
  await p.fill("#ask-input", "  too noisy  ");
  await p.click(`${DLG} .ask-go`);
  check("ask: input — answers the trimmed text", (await answer(p)) === "too noisy");
  await ask(p, { title: "Why?", input: { label: "Reason" } });
  await p.keyboard.press("Escape");
  check("ask: input — Escape answers null", (await answer(p)) === null);

  await ask(p, { title: "It failed", body: "Because.", notice: true });
  check("ask: notice — OK only", await p.evaluate((d) => document.querySelector(`${d} .ask-cancel`).hidden, DLG));
  await p.keyboard.press("Enter");
  check("ask: notice — answers true once read", (await answer(p)) === true);

  const both = await p.evaluate(async () => {
    const first = Agenti.ask({ title: "First?" });
    const second = Agenti.ask({ title: "Second?" });
    document.querySelector("#agenti-ask-dialog .ask-go").click();
    return [await first, await second];
  });
  check("ask: a newer question answers the older one \"no\"", both[0] === false && both[1] === true, both);
}

async function hiddenTabChecks(p) {
  const r = await p.evaluate(async () => {
    let hidden = false;
    Object.defineProperty(document, "hidden", { configurable: true, get: () => hidden });
    const flip = (h) => { hidden = h; document.dispatchEvent(new Event("visibilitychange")); };
    const made = [], closed = [];
    window.EventSource = class { constructor(u) { made.push(u); this.readyState = 1; } addEventListener() {} close() { closed.push(1); this.readyState = 2; } };
    const out = {};
    const s = Agenti.stream("/agents/enum/stream", {});
    out.opened = made.length;
    flip(true);
    out.closedWhenHidden = closed.length;
    out.stateWhenHidden = s.readyState;
    flip(false);
    out.reopened = made.length;
    s.close();
    flip(true); flip(false);
    out.afterClose = [made.length, closed.length, s.readyState];
    let polls = 0;
    flip(true);
    Agenti.poll(() => { polls++; }, 40);
    await new Promise((res) => setTimeout(res, 200));
    out.pollsHidden = polls;
    flip(false);
    out.pollsOnShow = polls;
    await new Promise((res) => setTimeout(res, 120));
    out.pollsVisible = polls;
    return out;
  });
  check("stream: opens at once in a visible tab", r.opened === 1, r);
  check("stream: closed while the tab is hidden", r.closedWhenHidden === 1 && r.stateWhenHidden === 0, r);
  check("stream: reopened when shown again", r.reopened === 2, r);
  check("stream: close() stays closed", r.afterClose[0] === 2 && r.afterClose[1] === 2 && r.afterClose[2] === 2, r);
  check("poll: nothing while hidden", r.pollsHidden === 0, r);
  check("poll: at once when shown, then on its timer", r.pollsOnShow === 1 && r.pollsVisible > 1, r);
}

async function sharedPieceChecks(p) {
  const md = await p.evaluate(() => typeof AgentiMarkdown === "undefined" ? null
    : AgentiMarkdown.render("**`10.0.0.5` answered** and *`ftp` too*"));
  check("markdown: code inside bold or italic is code, not backticks (as models write findings)",
    md !== null && /<strong><code>10\.0\.0\.5<\/code> answered<\/strong>/.test(md) && /<em><code>ftp<\/code> too<\/em>/.test(md), md);
  const feed = await p.evaluate(() => {
    const el = document.createElement("div");
    document.body.appendChild(el);
    const f = new AgentiActivity.Feed(el, { session: true });
    f.working(true);
    f.empty("Nothing yet.");
    const afterEmpty = [!!el.querySelector(".act-empty"), el.lastElementChild === f.workingEl];
    let threw = null;
    try { f.add({ tool: "agent:says", verdict: "text", summary: "Starting." }); } catch (e) { threw = e.message; }
    const r = { afterEmpty, threw, emptyGone: !el.querySelector(".act-empty"), workingLast: el.lastElementChild === f.workingEl };
    f.working(false); el.remove();
    return r;
  });
  check("feed: empty() keeps the Working… line", feed.afterEmpty[0] && feed.afterEmpty[1], feed);
  check("feed: a step after empty() lands above it", feed.threw === null && feed.emptyGone && feed.workingLast, feed);

  const wa = await p.evaluate(async () => {
    const real = window.fetch;
    let asked = 0, fail = true;
    window.fetch = (u, o) => {
      if (String(u).includes("auth/webauthn/config")) {
        asked++;
        if (fail) { fail = false; return Promise.resolve(new Response('{"detail":"down"}', { status: 503, headers: { "Content-Type": "application/json" } })); }
      }
      return real(u, o);
    };
    const out = {};
    out.failed = await Agenti.webauthnConfig(true).then(() => "resolved", () => "rejected");
    out.usable = await Agenti.passkeysUsable();       // asks again: the failure was not kept
    const before = asked;
    await Agenti.webauthnConfig(); await Agenti.passkeysUsable();
    out.shared = asked === before;                    // a good answer is shared
    out.asked = asked;
    window.fetch = real;
    return out;
  });
  check("passkeys: a failed settings read is not kept", wa.failed === "rejected" && wa.asked === 2, wa);
  check("passkeys: a good read is shared by the page", wa.shared, wa);

  const misc = await p.evaluate(() => {
    const b = document.createElement("div");
    b.className = "banner banner-card";
    Agenti.banner(b, "ok", "Saved.");
    Agenti.banner(b, "err", "Failed.");
    return {
      banner: [...b.classList].sort().join(" "),
      size: [Agenti.size(0), Agenti.size(1023), Agenti.size("x")],
      keys: [Agenti.keyProblem("anthropic", "sk-ant-abcdefgh12"), Agenti.keyProblem("openai", "sk-abcdefgh12"),
             !!Agenti.keyProblem("anthropic", "abc"), !!Agenti.keyProblem("openai", "sk-abc def")],
    };
  });
  check("banner: a new kind replaces the old, marker classes stay", misc.banner === "banner banner-card err show", misc.banner);
  check("size: bytes under 1 KB, junk as 0 B", misc.size.join("|") === "0 B|1023 B|0 B", misc.size);
  check("key shape: right prefixes pass, wrong ones and spaces don't",
    misc.keys[0] === "" && misc.keys[1] === "" && misc.keys[2] && misc.keys[3], misc.keys);

  await p.evaluate(() => {
    window.__copied = null;
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: async (t) => { window.__copied = t; } } });
    const box = document.createElement("div");
    box.id = "late-markup";
    box.innerHTML = Agenti.copyButtonHtml("agenti relay allow 10.0.0.5:11434", "Copy command")
      + '<button type="button" id="late-icon" data-icon="refresh">Again</button>';
    document.body.appendChild(box);
  });
  await p.click("#late-markup .copy-btn");
  await p.waitForFunction(() => window.__copied !== null, null, { timeout: 3000 }).catch(() => {});
  check("copy: a button added after load copies its text", await p.evaluate(() => window.__copied) === "agenti relay allow 10.0.0.5:11434");
  check("icons: markup added after load gets its icon", await p.waitForFunction(() => !!document.querySelector("#late-icon svg"), null, { timeout: 3000 }).then(() => true, () => false));
}

async function runEndsChecks(ctx) {
  const { p, errors, loads } = await openPage(ctx, "run-ends", "/agent.html?agent=enum&copy=run-5c1a7e20");
  const painted = await p.waitForSelector("#ag-review-panel:not([hidden])", { timeout: 8000 }).then(() => true, () => false);
  check("run ends: the finished view is painted (Mark complete offered)", painted);
  const s = await p.evaluate(() => ({
    input: [document.getElementById("ag-chat-input").disabled, document.getElementById("ag-chat-input").placeholder],
    shown: [...document.querySelectorAll("#ag-controls [data-action]")].filter((b) => !b.hidden).map((b) => b.dataset.action),
    report: document.getElementById("ag-report-kv").textContent,
    docx: document.getElementById("ag-report-docx").getAttribute("href") || "",
    working: !!document.querySelector(".sess-working"),
    chip: document.getElementById("ag-model-chip").disabled,
  }));
  check("run ends: the composer says it ended", s.input[0] && /has ended/.test(s.input[1]), s.input);
  check("run ends: only Resume is offered", s.shown.join(",") === "resume", s.shown);
  check("run ends: the report panel names the run and its file", /run-5c1a7e20/.test(s.report) && /report-2\.md/.test(s.docx), s);
  check("run ends: no Working… line, the model can't be switched", !s.working && s.chip, s);
  check("run ends: the page never reloaded", loads() === 1, loads());
  check("run ends: no script errors", errors.length === 0, errors);
  await p.close();
}

// An exploit run waits for a person (fixtures/exploit-approval.json): this run's request alone, with
// every option exactly as it will be used, hidden characters written out (audit run 4, F34).
async function approvalChecks(ctx) {
  const { p, errors } = await openPage(ctx, "exploit-approval", "/agent.html?agent=exploit&copy=run-5c1a7e20");
  await p.waitForSelector("#ag-exploit-approvals [data-decide=approve]");
  const s = await p.evaluate(() => ({ boxes: [...document.querySelectorAll("#ag-exploit-approvals [data-id]")].map((b) => b.dataset.id.slice(0, 8)),
    options: Object.fromEntries([...document.querySelectorAll("#ag-exploit-approvals dt")].map((dt) => [dt.textContent, dt.nextElementSibling.textContent])) }));
  check("approval: only this run's request, not another run's", s.boxes.join() === "0a1b2c3d", s.boxes);
  check("approval: the module and every option", Object.keys(s.options).join() === "Module,RHOSTS,RPORT,PAYLOAD,TARGETURI,COMMENT", s.options);
  check("approval: hidden characters are written out", s.options.COMMENT === "looks plain\\u{200b}\\u{202e}exe", s.options.COMMENT);
  check("approval: no script errors", errors.length === 0, errors);
  await p.close();
}

// The dashboard re-reads every few seconds (fixtures/dashboard-cards.json has every kind of card).
// A re-read builds or removes only the cards that came or went: the rest stay, with their live
// stream open and what was typed in them, and take what moved in place.
async function dashboardCardChecks(ctx) {
  const { p, errors } = await openPage(ctx, "dashboard-cards", "/dashboard.html");
  // A finished run's buttons, on a card too narrow for one row: still apart, not touching (user, 2026-12-22).
  await p.waitForSelector(".agent-card [data-ack]");
  const gap = await p.evaluate(() => {
    const row = document.querySelector(".agent-card [data-ack]").parentElement;
    row.style.width = "260px";
    const boxes = [...row.children].map((el) => el.getBoundingClientRect());
    row.style.width = "";
    const tops = [...new Set(boxes.map((b) => Math.round(b.top)))].sort((a, b) => a - b);
    return { rows: tops.length, between: tops[1] - Math.max(...boxes.filter((b) => Math.round(b.top) === tops[0]).map((b) => b.bottom)) };
  });
  check("dashboard: a card's buttons keep a gap between their rows when they wrap", gap.rows > 1 && gap.between >= 6, gap);
  await p.waitForSelector(".team-card [data-members] .team-member");
  await p.evaluate(async () => {
    window.__dash = await (await fetch("dashboard")).json();
    window.__asked = [];
    window.__streams = 0;
    const RealES = window.EventSource;
    window.EventSource = class extends RealES { constructor(...a) { super(...a); window.__streams++; } };
    const real = window.fetch;
    window.fetch = (url, opts) => {
      window.__asked.push(String(url));
      if (/(^|\/)dashboard$/.test(String(url))) return Promise.resolve(new Response(JSON.stringify(window.__dash), { status: 200, headers: { "Content-Type": "application/json" } }));
      return real(url, opts);
    };
    document.querySelectorAll(".agent-card").forEach((c, i) => { c.__tag = i; });
    window.__reread = async (change) => {
      if (change) change(window.__dash);
      window.__asked = [];
      document.dispatchEvent(new Event("visibilitychange"));   // Agenti.poll re-reads at once
      await new Promise((r) => setTimeout(r, 400));
    };
  });
  const cardsNow = () => p.evaluate(() => [...document.querySelectorAll("#active-agents-grid .agent-card")]
    .map((c) => ({ tag: c.__tag, name: (c.querySelector(".name") || {}).textContent, meta: (c.querySelector(".meta") || {}).textContent,
                   badge: c.querySelector(".badge").textContent, feed: (c.querySelector("[data-feed]") || {}).textContent })));
  const before = await cardsNow();
  await p.fill(".agent-card [data-chat] input", "half a message");
  await p.focus(".agent-card [data-chat] input");

  await p.evaluate(() => window.__reread());
  let after = await cardsNow();
  check("dashboard: a re-read with nothing new keeps every card", JSON.stringify(after.map((c) => c.tag)) === JSON.stringify(before.map((c) => c.tag)), after.map((c) => c.tag));
  const kept = await p.evaluate(() => {
    const i = document.querySelector(".agent-card [data-chat] input");
    return { value: i.value, focused: document.activeElement === i, streams: window.__streams,
             team: window.__asked.filter((u) => u.includes("teams/")).length };
  });
  check("dashboard: what was typed in a card stays, and its box keeps the cursor", kept.value === "half a message" && kept.focused, kept);
  check("dashboard: no live stream is reopened", kept.streams === 0, kept.streams);
  check("dashboard: a team whose members did not move is not asked again", kept.team === 0, kept.team);

  // The fifth running run has no live stream: the re-read is how it moves on.
  await p.evaluate(() => window.__reread((d) => {
    const s = d.slots.find((x) => x.copy === "run-000000a5");
    s.live.turn = 9; s.live.findings_count = 3;
    s.live.awaiting_operator = { question: "Shall I look at the mail server?" };
    s.recent = [{ turn: 9, tool: "agent:says", verdict: "text", summary: "Three records found so far.", ts: 1793004090 }];
  }));
  after = await cardsNow();
  const fifth = after.find((c) => c.name === "fifth-wheel");
  check("dashboard: a card with no stream takes its turn, findings and activity from the re-read",
    /turn 9/.test(fifth.meta) && /3 findings/.test(fifth.meta) && /Three records/.test(fifth.feed), fifth);
  check("dashboard: …and its question, in place", fifth.badge === "Needs input" && fifth.tag === before.find((c) => c.name === "fifth-wheel").tag, fifth);

  // A finished run marked complete elsewhere: its card goes, the rest stay; it is in Task History.
  await p.evaluate(() => window.__reread((d) => { d.slots.find((x) => x.copy === "run-000000b1").history[0].acknowledged = true; }));
  after = await cardsNow();
  check("dashboard: a run reviewed elsewhere loses its card, and only that card",
    after.length === before.length - 1 && !after.some((c) => c.name === "done-deal")
    && after.every((c) => c.tag !== undefined), after.map((c) => [c.name, c.tag]));
  check("dashboard: …and shows in Task History", await p.evaluate(() => /done-deal/.test(document.getElementById("history-tbody").textContent)));

  // A new run: one card is built, with its own stream (four streams are allowed: this one has none to spare).
  await p.evaluate(() => window.__reread((d) => {
    d.slots.unshift({ ...JSON.parse(JSON.stringify(d.slots[0])), slot: "b-admin-run-000000e1", copy: "run-000000e1", name: "new-arrival",
                      live: { ...d.slots[0].live, run_id: "run-000000e1", started: 1793004099 } });
  }));
  after = await cardsNow();
  const fresh = after.filter((c) => c.tag === undefined).map((c) => c.name);
  check("dashboard: a new run builds its card; the cards whose stream it took are rebuilt without one",
    fresh.includes("new-arrival") && fresh.length === 2 && fresh.includes("enum · weekly"), fresh);

  // A team member moved on: the team card asks for the chat and votes again, and is kept.
  const teamTag = await p.evaluate(() => document.querySelector(".team-card").__tag);
  await p.evaluate(() => window.__reread((d) => { d.slots.find((x) => x.copy === "team-alpha" && x.agent === "enum").live.turn = 6; }));
  const t = await p.evaluate(() => ({ tag: document.querySelector(".team-card").__tag, asked: window.__asked.filter((u) => u.includes("teams/alpha")).length }));
  check("dashboard: a team whose member moved on is asked again, in the same card", t.asked === 2 && t.tag === teamTag, t);
  check("dashboard: re-reads made no script errors", errors.length === 0, errors);
  await p.close();
}

// The team console: each snapshot the stream pushes repaints only the chat's changed tail
// (fixtures/team-chat.json). The end result must be what a fresh page would show.
async function teamChatChecks(ctx, thinking) {
  const url = "/team.html?team=alpha";
  const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures/team-chat.json"), "utf8")).answers;
  const snap = (inbox) => ({ show: fixture["GET /teams/alpha"].body, status: fixture["GET /teams/alpha/status"].body,
                             consensus: fixture["GET /teams/alpha/consensus"].body, inbox });
  const open = async (inbox) => {
    await ctx.clearCookies();
    await ctx.addCookies([{ name: "gui-test", value: "team-chat", url: BASE }]);
    const p = await ctx.newPage();
    const errors = [];
    p.on("pageerror", (e) => errors.push(e.message));
    await p.addInitScript((on) => {
      try { localStorage.setItem("agenti-team-thinking", on ? "on" : "off"); } catch (e) { /* default */ }
      // A stream the test drives: emit(name, data) delivers one event.
      window.EventSource = class {
        constructor(u) { this.url = u; this.readyState = 1; this.l = {}; window.__es = this; }
        addEventListener(n, f) { (this.l[n] = this.l[n] || []).push(f); }
        close() { this.readyState = 2; }
        emit(n, d) { (this.l[n] || []).forEach((f) => f({ data: JSON.stringify(d) })); }
      };
    }, thinking);
    if (inbox) await p.route("**/teams/alpha/inbox?n=200", (r) => r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(inbox) }));
    // The first member's work arrives last, as a slow read would: two members'
    // rows at the same moment must still interleave as they do when cached.
    await p.route("**/agents/enum/findings?*", async (r) => { await new Promise((ok) => setTimeout(ok, 300)); await r.continue(); });
    let inFlight = 0;
    p.on("request", () => inFlight++);
    p.on("requestfinished", () => inFlight--);
    p.on("requestfailed", () => inFlight--);
    // A paint may fetch ledgers and finish later on a busy machine: wait until
    // nothing is in flight and the chat reads the same twice, not a fixed time.
    p.settle = async () => {
      let last = null;
      for (let i = 0; i < 100; i++) {
        await p.waitForTimeout(100);
        const now = await p.evaluate(() => document.getElementById("tm-feed").innerHTML);
        if (inFlight === 0 && now === last) return;
        last = now;
      }
      throw new Error("team page never settled");
    };
    await p.goto(BASE + url, { waitUntil: "networkidle" });
    await p.waitForSelector("#tm-feed .chat-msg");
    await p.settle();
    return { p, errors };
  };
  const word = thinking ? " (each agent's work shown)" : "";
  const { p, errors } = await open(null);
  const tagAll = () => p.evaluate(() => [...document.getElementById("tm-feed").children].forEach((c, i) => { c.__tag = `t${i}`; }));
  const feedNow = () => p.evaluate(() => [...document.getElementById("tm-feed").children].map((c) => c.__tag || null));
  const push = async (inbox) => { await p.evaluate((d) => window.__es.emit("team", d), snap(inbox)); await p.settle(); };
  let inbox = fixture["GET /teams/alpha/inbox?n=200"].body.slice();

  await tagAll();
  const start = await feedNow();
  const ledgerReads = [];
  p.on("request", (r) => { if (r.url().includes("/findings?")) ledgerReads.push(r.url()); });
  await push(inbox);
  check(`team chat${word}: a snapshot with nothing new changes nothing`, JSON.stringify(await feedNow()) === JSON.stringify(start), await feedNow());
  check(`team chat${word}: …and reads no member's work again`, ledgerReads.length === 0, ledgerReads);

  inbox = inbox.concat([{ id: 7, ts: 1793004200, kind: "message", author: "agent:enum", to: "", body: "SMB signing is off." }]);
  await push(inbox);
  let now = await feedNow();
  check(`team chat${word}: a new message is added; everything before it stays`,
    now.length === start.length + 1 && now.slice(0, -1).join() === start.join() && now[now.length - 1] === null, now);

  // The research agent votes again: its earlier vote card goes (only the latest is shown), so the
  // chat from that card on is repainted, and what came before it stays.
  inbox = inbox.concat([{ id: 8, ts: 1793004210, kind: "vote_complete", author: "agent:research", to: "", body: "Still done." }]);
  await tagAll();
  const beforeVote = await feedNow();
  await push(inbox);
  now = await feedNow();
  const kept = now.filter(Boolean);
  check(`team chat${word}: a vote said again repaints from the old card on, and keeps what came before`,
    kept.length > 0 && kept.every((t, i) => t === beforeVote[i]) && now.length === beforeVote.length, { beforeVote, now });
  const shown = await p.evaluate(() => document.getElementById("tm-feed").innerHTML);
  check(`team chat${word}: no script errors`, errors.length === 0, errors);
  await p.close();

  const fresh = await open(inbox);
  const fromScratch = await fresh.p.evaluate(() => document.getElementById("tm-feed").innerHTML);
  check(`team chat${word}: after the updates it reads exactly as a fresh page does`, shown === fromScratch);
  await fresh.p.close();
}

// Settings reads each admin tab's data the first time the tab opens: landing on
// Account asks for none of it; opening a tab asks for that tab's, once.
async function settingsPaneChecks(ctx) {
  const tabReads = { engagement: ["/engagement", "/context/org"], users: ["/admin/users", "/admin/bindings"],
                     platform: ["/admin/policy", "/dashboard"], agents: ["/agents"] };
  const all = Object.values(tabReads).flat();
  const { p, errors } = await openPage(ctx, "signed-in", "/settings.html");
  const asked = [];
  p.on("request", (r) => { const u = new URL(r.url()); asked.push(u.pathname); });
  await p.waitForTimeout(500);
  check("settings: landing on Account reads no admin tab's data", !all.some((u) => asked.includes(u)), asked);
  for (const [tab, reads] of Object.entries(tabReads)) {
    asked.length = 0;
    await p.click(`#settings-tabs [data-pane="${tab}"]`);
    await p.waitForLoadState("networkidle");
    check(`settings: opening ${tab} reads its data`, reads.every((u) => asked.includes(u)), asked);
    asked.length = 0;
    await p.click('#settings-tabs [data-pane="account"]');
    await p.click(`#settings-tabs [data-pane="${tab}"]`);
    await p.waitForTimeout(300);
    check(`settings: opening ${tab} again reads nothing again`, !reads.some((u) => asked.includes(u)), asked);
  }
  const summary = await p.evaluate(() => document.getElementById("eng-summary").textContent);
  check("settings: the engagement card is painted", /LAB-01/.test(summary), summary.trim().slice(0, 60));
  check("settings: no script errors", errors.length === 0, errors);
  await p.close();
}

// Settings → Platform → Turn on the vault: someone with an API key passphrase is told the
// vault's replaces it (user, 2026-12-22); nobody else reads about a passphrase they never set.
async function vaultWindowChecks(ctx) {
  for (const seal of ["passphrase", "tpm2"]) {
    const { p, errors } = await openPage(ctx, "signed-in", "/settings.html");
    await p.route("**/dashboard", async (r) => {
      const res = await r.fetch();
      await r.fulfill({ response: res, json: { ...(await res.json()), vault: "off", keys: { state: "unlocked", seal } } });
    });
    await p.click('#settings-tabs [data-pane="platform"]');
    await p.click("#vault-on-btn");
    await p.waitForSelector("#vault-dialog[open]");
    const told = await p.isVisible("#vault-replaces-key");
    check(`vault window: keys sealed by ${seal}: ${seal === "passphrase" ? "says the vault's passphrase replaces the key passphrase" : "says nothing about a key passphrase"}`,
      told === (seal === "passphrase"));
    check(`vault window (${seal}): no script errors`, errors.length === 0, errors);
    await p.close();
  }
}

// A locked vault (user, 2026-12-22): the banner is on every page for everyone who signs in; only an
// admin gets the button. It asks for the passphrase, then who you are; a wrong one asks again.
async function vaultLockedChecks(ctx) {
  const open = async (page, admin) => {
    const { p, errors } = await openPage(ctx, "signed-in", "/docs.html");
    await p.route("**/auth/me", async (r) => {
      const res = await r.fetch(), me = await res.json();
      await r.fulfill({ response: res, json: { ...me, vault_locked: true,
        permissions: admin ? me.permissions : me.permissions.filter((x) => !x.startsWith("iam:")) } });
    });
    await p.route("**/dashboard", async (r) => {
      const res = await r.fetch();
      await r.fulfill({ response: res, json: { ...(await res.json()), vault: "locked", api_key: "unknown", slots: [], teams: [], keys: { state: "locked", seal: "vault" } } });
    });
    await p.goto(new URL(page, p.url()).href);
    await p.waitForSelector("#vault-locked-banner.show");
    return { p, errors };
  };
  for (const page of ["/dashboard.html", "/launch.html", "/settings.html", "/docs.html"]) {
    const { p } = await open(page, false);
    check(`vault locked: an operator on ${page} is told to ask an admin, with no button`,
      /Ask an admin to unlock it/.test(await p.textContent("#vault-locked-banner")) && !(await p.$(".vault-unlock-btn")));
    await p.close();
  }
  const { p, errors } = await open("/dashboard.html", true);
  check("vault locked: one banner, not one per refused call", (await p.$$("#vault-locked-banner")).length === 1);
  check("vault locked: the empty dashboard says why, not that nothing is running",
    /The vault is locked/.test(await p.textContent("#active-empty h3")) && await p.isVisible("#active-empty"));
  check("vault locked: no launch button, since nothing can start", await p.isHidden("#launch-btn") && await p.isHidden("#launch-btn-empty"));
  const sent = [];
  await p.route("**/admin/vault/unlock", async (r) => {
    sent.push(r.request().postDataJSON());
    await r.fulfill(sent.length === 1
      ? { status: 400, headers: { "X-Agenti-Code": "vault-passphrase" }, json: { detail: "That isn't the vault passphrase. Check it and try again." } }
      : { status: 200, json: { ok: true, vault: "unlocked" } });
  });
  if (process.env.SHOT) await p.screenshot({ path: `${process.env.SHOT}-banner.png` });
  await p.click(".vault-unlock-btn");
  await p.waitForSelector("#agenti-ask-dialog[open]");
  check("vault locked: the passphrase is hidden while typed", await p.getAttribute("#ask-input", "type") === "password");
  if (process.env.SHOT) await p.screenshot({ path: `${process.env.SHOT}-ask.png` });
  const approve = async (pass) => {
    await p.fill("#ask-input", pass);
    await p.click("#agenti-ask-dialog .ask-go");
    await p.waitForSelector("#approval-password", { state: "visible" });
    await p.fill("#approval-password", "pw");
    if (await p.isVisible("#approval-code")) await p.fill("#approval-code", "123456");
    await p.click(".approval-confirm");
  };
  await approve("wrong one ");
  await p.waitForSelector("#agenti-ask-dialog[open] .ask-error.show");
  check("vault locked: a wrong passphrase asks again and says why, the field empty",
    /isn't the vault passphrase/.test(await p.textContent(".ask-error")) && await p.inputValue("#ask-input") === "");
  if (process.env.SHOT) await p.screenshot({ path: `${process.env.SHOT}-wrong.png` });
  const reloaded = p.waitForEvent("load");
  await approve("the right one");
  await reloaded;
  check("vault locked: it is sent exactly as typed, with a fresh confirmation each time",
    sent.length === 2 && sent[0].passphrase === "wrong one " && sent[1].passphrase === "the right one" && sent.every((b) => b.password === "pw"), sent.length);
  check("vault locked: no script errors", errors.length === 0, errors);
  await p.close();
}

// The launch page's model menu (models.js): reads like the Claude and ChatGPT
// apps' model chip, chooses the recommended model first, keeps older ones
// under More models, offers the effort levels the chosen model takes, and
// sends both with the start.
async function modelMenuChecks(ctx) {
  const { p, errors } = await openPage(ctx, "signed-in", "/launch.html");
  await p.evaluate(() => { localStorage.removeItem("agenti-last-model"); localStorage.removeItem("agenti-last-effort"); });
  await p.click("[data-agent=enum]");
  const btn = "#run-model-picker .model-button";
  await p.waitForSelector(`${btn}:not(:disabled)`);
  check("model menu: the recommended model is chosen first, by its readable name",
    (await p.textContent(`${btn} .mb-name`)).trim() === "Opus 5.5", await p.textContent(`${btn} .mb-name`));
  await p.click(btn);
  const main = await p.$$eval("#run-model-picker [data-main] .mm-name", (els) => els.map((e) => e.textContent));
  check("model menu: the main list is the newest of each family", JSON.stringify(main) === JSON.stringify(["Fable 5.2", "Opus 5.5", "Sonnet 5.5", "Haiku 5.5"]), main);
  const more = await p.$$eval("#run-model-picker [data-more] .mm-name", (els) => els.map((e) => e.textContent));
  check("model menu: older models wait under More models", more.length === 3 && more.includes("Haiku 4.5"), more);
  const levels = await p.$$eval("#run-model-picker .mm-level", (els) => els.map((e) => e.textContent.trim()));
  check("model menu: the effort levels this model takes, Auto first", JSON.stringify(levels) === JSON.stringify(["Auto", "Low", "Medium", "High", "Extra", "Max"]), levels);
  await p.click("#run-model-picker .mm-level:has(input[value=high])");
  check("model menu: choosing an effort closes the menu and shows it on the button",
    await p.isHidden("#run-model-picker .model-menu") && (await p.textContent(`${btn} .mb-effort`)).trim() === "High");
  await p.click(btn);
  await p.click("#run-model-picker .mm-more summary");
  await p.click("#run-model-picker .mm-row:has(input[value='claude-haiku-4-5-20251001'])");
  check("model menu: a model with no effort setting closes the menu and drops the effort",
    await p.isHidden("#run-model-picker .model-menu") && await p.isHidden(`${btn} .mb-effort`));
  await p.click(btn);
  await p.keyboard.press("Escape");
  check("model menu: Escape closes it and puts focus back on the button",
    await p.isHidden("#run-model-picker .model-menu") && await p.evaluate((b) => document.activeElement === document.querySelector(b), btn));
  // Picking a model with effort levels repaints the menu: focus must stay in it,
  // or arrow keys and Escape went to the page (live test, 2026-12-17).
  await p.click(btn);
  await p.click("#run-model-picker [data-main] .mm-row:has(input[value='claude-sonnet-5-5'])");
  check("model menu: after a pick, focus stays on the chosen model",
    await p.evaluate(() => document.activeElement && document.activeElement.value === "claude-sonnet-5-5"));
  await p.keyboard.press("Escape");
  check("model menu: ...so Escape still closes it", await p.isHidden("#run-model-picker .model-menu"));
  // The launch panel names the agent as people read it, with an example that fits it.
  check("launch: the run panel is titled with the agent's readable name",
    (await p.textContent("#run-title")).trim() === "Run Network enumeration", await p.textContent("#run-title"));
  check("launch: the instructions example fits a network agent",
    /web servers/.test(await p.getAttribute("#run-instructions", "placeholder")));
  check("model menu: no script errors", errors.length === 0, errors);
  await p.close();
}

// Settings → Engagement: the models operators can use are ticked, not typed. What is ticked is
// exactly what is saved (an old alias becomes the models it covered).
async function engagementModelChecks(ctx) {
  const { p, errors } = await openPage(ctx, "signed-in", "/settings.html#engagement");
  await p.click("#eng-edit-btn");
  await p.waitForSelector("#eng2-models .eng-model");
  // Saving opens the sign-in popup; catch the body it would send instead.
  await p.evaluate(() => { Agenti.approvePost = async (path, body) => { window.__saved = body; throw new Error("caught"); }; });
  const saved = async () => {
    await p.evaluate(() => { window.__saved = null; });
    await p.click("#engagement-save");
    return p.evaluate(() => window.__saved);
  };
  const ticked = await p.$$eval('#eng2-models [data-provider=anthropic] input[data-model]:checked', (els) => els.map((e) => e.dataset.model));
  check("engagement models: the record's short names tick every model they cover",
    ticked.includes("claude-opus-5-5") && ticked.includes("claude-haiku-4-5-20251001") && !ticked.includes("claude-fable-5-2"), ticked);
  check("engagement models: a model the key no longer lists stays visible, ticked",
    await p.isChecked('#eng2-models input[data-model="openai:gpt-5.6-terra"]'));
  await p.uncheck('#eng2-models input[data-model="claude-opus-5"]');
  let body = await saved();
  const models = (body && body.allowed_models) || [];
  check("engagement models: unticking one model saves the others, by name",
    models.includes("claude-opus-5-5") && !models.includes("claude-opus-5") && !models.includes("opus") && models.includes("openai:gpt-5.6-terra"), models);
  await p.check("#eng2-all-openai");
  body = await saved();
  check("engagement models: All ChatGPT models saves openai:* in place of the single models",
    body && body.allowed_models.includes("openai:*") && !body.allowed_models.includes("openai:gpt-5.6-terra"), body && body.allowed_models);
  check("engagement models: a save sends no prices, so rates set at a terminal stay as they are",
    body && !("model_prices" in body), body && body.model_prices);
  check("engagement models: no script errors", errors.length === 0, errors);
  await p.close();
}

// The setup page's last step (user's notes, 2026-12-17): the dashboard one click away, a provider
// logo opens its key field, the key passphrase appears only once a key is typed.
async function setupFinishChecks(ctx) {
  const { p, errors } = await openPage(ctx, "setup-finish", "/setup.html");
  await p.waitForSelector("#finish-key-provider .provider-logo svg");
  const goPrimary = () => p.$eval("#finish-go", (b) => b.classList.contains("btn-primary"));
  check("setup finish: Skip for now is the one primary action, and no key field shows yet",
    (await p.textContent("#finish-go")).trim() === "Skip for now" && await goPrimary() && await p.isHidden("#finish-key-form"));
  check("setup finish: the logos name their providers for screen readers and on hover",
    JSON.stringify(await p.$$eval("#finish-key-provider .provider-logo", (els) => els.map((e) => e.getAttribute("aria-label") === e.dataset.tip && !!e.dataset.tip))) === "[true,true,true]");
  await p.click("#finish-key-provider [data-provider=openai]");
  check("setup finish: a logo opens its key field, named and focused, and Skip steps back",
    (await p.textContent("#finish-key-label")).trim() === "ChatGPT API key" && !(await goPrimary())
    && await p.evaluate(() => document.activeElement && document.activeElement.id === "finish-key-input"));
  check("setup finish: no passphrase is asked for before a key is typed", await p.isHidden("#finish-pass-wrap"));
  await p.fill("#finish-key-input", "sk-test");
  check("setup finish: once a key is typed, a machine with no TPM asks for the key passphrase", await p.isVisible("#finish-pass-wrap"));
  await p.focus("#finish-key-provider [data-provider=openai]");
  await p.keyboard.press("ArrowRight");
  check("setup finish: the arrow keys move between the logos like radio buttons",
    (await p.textContent("#finish-key-label")).trim() === "Claude API key"
    && await p.getAttribute("#finish-key-provider [data-provider=anthropic]", "aria-checked") === "true");
  check("setup finish: no script errors", errors.length === 0, errors);
  await p.close();
}

// The agent builder's program search (user's notes, 2026-12-17: "type nma and find nmap"): one
// ranked list, a match of the other kind offers to switch, Enter ticks the top result.
async function builderSearchChecks(ctx) {
  const { p, errors } = await openPage(ctx, "signed-in", "/settings.html#agents");
  await p.click("#build-agent-btn");
  await p.waitForSelector("#wiz-kinds input[data-kind=analysis]");
  await p.check("#wiz-kinds input[data-kind=analysis]");
  await p.fill("#wiz-title-in", "Search check");
  await p.fill("#wiz-desc", "Checks the program search.");
  await p.click("[data-wiz-next]");
  await p.waitForSelector("#wiz-prog-search", { state: "visible" });
  await p.fill("#wiz-prog-search", "nma");
  check("builder search: a file-analysis agent searching nma is told nmap is a recon program, with a switch",
    /nmap/.test(await p.textContent("#wiz-programs .wiz-elsewhere")) && await p.isVisible("[data-switch-kind=recon]"),
    await p.textContent("#wiz-programs"));
  await p.click("[data-switch-kind=recon]");
  const names = await p.$$eval("#wiz-programs input[data-program]", (els) => els.map((e) => e.dataset.program));
  check("builder search: after the switch, nmap is the top result", names[0] === "nmap", names);
  check("builder search: the kind really switched", await p.isChecked("#wiz-kinds input[data-kind=recon]"));
  await p.press("#wiz-prog-search", "Enter");
  check("builder search: Enter ticks the top result", await p.isChecked("#wiz-programs input[data-program=nmap]"));
  await p.fill("#wiz-prog-search", "smb");
  const smb = await p.$$eval("#wiz-programs input[data-program]", (els) => els.map((e) => e.dataset.program));
  check("builder search: names that start with the text come before names that only contain it",
    smb.indexOf("smbclient") < smb.indexOf("enum4linux-ng") || !smb.includes("enum4linux-ng"), smb);
  await p.fill("#wiz-prog-search", "nm");
  const nm = await p.$$eval("#wiz-programs input[data-program]", (els) => els.map((e) => e.dataset.program));
  check("builder search: reviewed programs come first (nm finds nmap before nm and nm-applet)",
    nm[0] === "nmap" && nm.includes("nm") && nm.includes("nm-applet"), nm);
  check("builder search: a short search matches other installed programs by the start of their name only",
    !nm.includes("a2enmod"), nm);
  check("builder search: no script errors", errors.length === 0, errors);
  await p.close();
}

// Option checks per program (user's decision, 2026-12-17): a ticked reviewed program offers a
// "Check options" switch, any other installed program is found by name and marked, and the
// review step says the agent is not recon-only.
async function builderUnlockChecks(ctx) {
  const { p, errors } = await openPage(ctx, "signed-in", "/settings.html#agents");
  await p.click("#build-agent-btn");
  await p.waitForSelector("#wiz-kinds input[data-kind=recon]");
  await p.fill("#wiz-title-in", "Web deep check");
  await p.fill("#wiz-desc", "Runs nmap scripts against web servers.");
  await p.click("[data-wiz-next]");
  await p.waitForSelector("#wiz-programs input[data-program=nmap]");
  check("builder unlock: no option switch before a program is ticked", (await p.$$("[data-check-options]")).length === 0);
  await p.check("#wiz-programs input[data-program=nmap]");
  check("builder unlock: a ticked reviewed program offers Check options, on",
    await p.isChecked("[data-check-options=nmap]"));
  await p.uncheck("[data-check-options=nmap]");
  check("builder unlock: switching it off marks the program 'Options not checked'",
    /Options not checked/.test(await p.textContent("#wiz-programs input[data-program=nmap] ~ .wiz-tool-body")));
  const why = await p.getAttribute("#wiz-programs input[data-program=nmap] ~ .wiz-tool-body .info-tip", "data-tip");
  check("builder unlock: ...with an (i) that says what that means, in plain words",
    /any option/.test(why || "") && /Intrusive testing allowed/.test(why || ""), why);
  await p.fill("#wiz-prog-search", "massc");
  const found = await p.$$eval("#wiz-programs input[data-program]", (els) => els.map((e) => e.dataset.program));
  check("builder unlock: searching finds an installed program with no reviewed rules", found[0] === "masscan", found);
  check("builder unlock: ...marked as an installed program whose options aren't checked",
    /Installed program/.test(await p.textContent("#wiz-programs")) && /Options not checked/.test(await p.textContent("#wiz-programs")));
  await p.fill("#wiz-prog-search", "");
  check("builder unlock: an unsearched installed program is not listed", !(await p.$("#wiz-programs input[data-program=masscan]")));
  await p.click("[data-wiz-next]");                     // instructions
  await p.fill("#wiz-prompt", "You are Web deep check. Run nmap's http scripts against the target and report what you find.");
  await p.click("[data-wiz-next]");                     // review
  await p.waitForSelector("#wiz-review dd");
  const access = await p.textContent("#wiz-access");
  check("builder unlock: the review says it is not recon-only and needs intrusive testing",
    /Not recon-only/.test(access) && /Intrusive testing allowed/.test(access), access);
  check("builder unlock: the review marks nmap", /nmap · options not checked/.test(await p.textContent("#wiz-review")));
  // Building repaints the review from the server's own reading of the spec, which leaves an empty list out.
  await p.route("**/agent-builder/check", (r) => {
    const { unchecked, ...spec } = r.request().postDataJSON();
    return r.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ ok: true, sha256: "0".repeat(64), spec }) });
  });
  await p.evaluate(() => { Agenti.approvePost = async () => { window.__asked = true; return null; }; });
  await p.click("[data-wiz-next]");
  await p.waitForFunction(() => window.__asked);
  check("builder unlock: a spec without an unchecked list is reviewed as fully checked",
    /nmap/.test(await p.textContent("#wiz-review")) && !/not checked/.test(await p.textContent("#wiz-review"))
    && !/Not recon-only/.test(await p.textContent("#wiz-access")), await p.textContent("#wiz-review"));
  check("builder unlock: no script errors", errors.length === 0, errors);
  await p.close();
}

async function launchUnlockedChecks(ctx) {
  const { p, errors } = await openPage(ctx, "unlocked-agent", "/launch.html");
  await p.waitForSelector("[data-agent=web-unlocked]");
  check("launch: a built agent with unchecked programs is labelled Not recon-only",
    /Not recon-only/.test(await p.textContent("[data-agent=web-unlocked]")));
  check("launch: enum is not labelled", !/Not recon-only/.test(await p.textContent("[data-agent=enum]")));
  await p.click("[data-agent=web-unlocked]");
  check("launch: the run panel says so too", /Not recon-only/.test(await p.textContent("#run-panel")));
  check("launch: ...with the (i) that explains unchecked options", !!(await p.$("#run-via .info-tip")));
  check("launch unlocked: no script errors", errors.length === 0, errors);
  await p.close();
}

// A refusal's stable code (the server's X-Agenti-Code header) is on the error, so a page reacts
// to the code and never to the words.
async function errorCodeChecks(p) {
  const got = await p.evaluate(async () => {
    const real = window.fetch;
    const reply = (status, headers) => () => Promise.resolve(new Response(JSON.stringify({ detail: "some words" }), { status, headers }));
    const out = {};
    try {
      window.fetch = reply(400, { "Content-Type": "application/json", "X-Agenti-Code": "grant-invalid" });
      try { await Agenti.post("anything", {}); } catch (e) { out.withCode = [e.status, e.code, e.message]; }
      window.fetch = reply(400, { "Content-Type": "application/json" });
      try { await Agenti.post("anything", {}); } catch (e) { out.without = [e.status, e.code]; }
    } finally { window.fetch = real; }
    return out;
  });
  check("an error carries the server's code, status and words", JSON.stringify(got.withCode) === JSON.stringify([400, "grant-invalid", "some words"]), got.withCode);
  check("an error with no code has an empty one", JSON.stringify(got.without) === JSON.stringify([400, ""]), got.without);
}

// The Docs page search: typing in the bar searches in place, a help page offers
// "This page | All docs", and the list page shows its answers where the list is.
async function docsSearchChecks(ctx) {
  const { p, errors } = await openPage(ctx, "signed-in", "/docs.html?page=installing");
  await p.evaluate(() => { try { localStorage.setItem("agenti.docs.scope", "page"); } catch (_) { /* none */ } });
  await p.reload({ waitUntil: "networkidle" });
  await p.waitForSelector("#docs-article h1");
  const live = (sel) => p.evaluate((s) => [...document.querySelectorAll(s)].filter((e) => e.getBoundingClientRect().width > 0).length, sel);
  const popText = () => p.evaluate(() => [...document.querySelectorAll(".docs-pop:not([hidden]) .docs-pop-status")].map((e) => e.textContent).join("|"));
  const marks = () => p.evaluate(() => document.querySelectorAll("#docs-article mark.docs-mark").length);
  const onMark = () => p.evaluate(() => [...document.querySelectorAll("#docs-article mark.docs-mark")].findIndex((m) => m.classList.contains("docs-mark-on")));

  // The real field: focusing it offers the choice, typing marks the page.
  await p.focus("#docs-q");
  check("docs search: focusing the field offers This page / All docs", (await live(".docs-pop:not([hidden]) .docs-scope")) === 1);
  check("docs search: This page is the default", await p.evaluate(() => document.querySelector(".docs-pop:not([hidden]) [data-scope=page]").classList.contains("active")));
  await p.keyboard.type("apt");
  await p.waitForTimeout(100);
  const n = await marks();
  check("docs search: the matches on the page are highlighted", n > 3, n);
  check("docs search: it says which match you are on", /^\d+ of \d+ matches$/.test(await popText()), await popText());
  const first = await onMark();
  await p.keyboard.press("Enter");
  check("docs search: Enter steps to the next match", (await onMark()) === (first + 1) % n, [first, await onMark()]);
  await p.keyboard.press("Shift+Enter");
  check("docs search: Shift+Enter steps back", (await onMark()) === first);
  await p.fill("#docs-q", "zzzz");
  await p.waitForTimeout(100);
  check("docs search: no matches says so and marks nothing", (await popText()) === "No matches on this page" && (await marks()) === 0, await popText());
  await p.fill("#docs-q", "");
  await p.keyboard.press("Escape");

  // Scrolled away: the docked field searches in place, it never throws you to the top.
  await p.evaluate(() => window.scrollTo(0, 1800));
  await p.waitForSelector(".topnav.has-search");
  await p.click(".nav-search-input");
  await p.keyboard.type("apt");
  await p.waitForTimeout(150);
  const y1 = await p.evaluate(() => window.scrollY);
  check("docs search: typing in the bar keeps you where you are", y1 > 300, y1);
  check("docs search: the bar's panel offers the choice and counts matches",
    (await live(".docs-pop-fixed:not([hidden]) .docs-scope")) === 1 && /^\d+ of \d+ matches$/.test(await popText()), await popText());
  check("docs search: the real field shows the same words", (await p.inputValue("#docs-q")) === "apt");
  await p.fill(".nav-search-input", "passkey");
  await p.click(".docs-pop-fixed [data-scope=all]");
  await p.waitForSelector(".docs-pop-fixed .docs-hit");
  const y2 = await p.evaluate(() => window.scrollY);
  check("docs search: All docs lists the sections in the panel", (await live(".docs-pop-fixed .docs-hit")) >= 1 && /results? for/.test(await popText()), await popText());
  check("docs search: the page did not move, its highlights are gone", y2 > 300 && (await marks()) === 0, [y2, await marks()]);
  check("docs search: the panel scrolls (a window, not the page)", await p.evaluate(() => getComputedStyle(document.querySelector(".docs-pop-fixed .docs-pop-results")).overflowY === "auto"));
  check("docs search: a result links to its page with the words to highlight", await p.evaluate(() => /docs\.html\?page=[a-z0-9-]+&hl=passkey/.test(document.querySelector(".docs-pop-fixed .docs-hit").getAttribute("href"))));
  await p.keyboard.press("Escape");
  check("docs search: Escape clears the words and the answers", (await p.inputValue(".nav-search-input")) === "" && (await live(".docs-pop-fixed .docs-hit")) === 0);
  await p.keyboard.press("Escape");
  await p.waitForTimeout(100);
  check("docs search: a second Escape closes the panel", (await live(".docs-pop-fixed:not([hidden])")) === 0);
  check("docs search: the choice is remembered", await p.evaluate(() => localStorage.getItem("agenti.docs.scope") === "all"));
  check("docs search: no script errors on a help page", errors.length === 0, errors);
  await p.close();

  // The list page has no "this page": its field shows the answers where the list is.
  const list = await openPage(ctx, "signed-in", "/docs.html");
  await list.p.waitForSelector(".docs-row");
  await list.p.fill("#docs-q", "passkey");
  await list.p.waitForSelector("#docs-results .docs-hit");
  check("docs search: the list page answers where the list is", await list.p.evaluate(() => document.getElementById("docs-list").hidden && !document.getElementById("docs-results").hidden));
  check("docs search: the list page has no This page switch", (await list.p.$$(".docs-scope")).length === 0);
  await list.p.fill("#docs-q", "");
  await list.p.setViewportSize({ width: 1440, height: 320 });
  await list.p.evaluate(() => window.scrollTo(0, 600));
  await list.p.waitForSelector(".topnav.has-search");
  await list.p.click(".nav-search-input");
  await list.p.keyboard.type("passkey");
  await list.p.waitForSelector(".docs-pop-fixed .docs-hit");
  const y = await list.p.evaluate(() => window.scrollY);
  check("docs search: from the bar, the list page answers in the panel without moving", y > 100 && await list.p.evaluate(() => !document.getElementById("docs-list").hidden), y);
  check("docs search: no script errors on the list page", list.errors.length === 0, list.errors);
  await list.p.close();
}

async function launchOptionChecks(ctx) {
  const { p, errors } = await openPage(ctx, "signed-in", "/launch.html");
  let sent = null;
  await p.route("**/agents/enum/start", (r) => { sent = r.request().postDataJSON(); r.fulfill({ status: 200, contentType: "application/json", body: '{"name":"x"}' }); });
  await p.route("**/agent.html*", (r) => r.abort());
  await p.route("**/agents/research/files*", (r) => r.fulfill({ status: 200, contentType: "application/json", body: '{"run":[],"pending":[]}' }));
  const hidden = (sel) => p.evaluate((q) => document.querySelector(q).closest("[hidden]") !== null, sel);
  await p.click("[data-agent=enum]");
  await p.waitForSelector("#run-model-picker .model-button:not(:disabled)");
  check("launch options: every port is offered, unticked", !(await hidden("#run-all-ports")) && !(await p.isChecked("#run-all-ports")));
  await p.fill("#run-target", "192.0.2.50");
  check("launch options: no subagents for one address", await hidden("#run-subagents"));
  for (const many of ["192.0.2.50, 192.0.2.51", "192.0.2.48/29"]) {
    await p.fill("#run-target", many);
    check(`launch options: subagents offered, ticked, for ${many}`, !(await hidden("#run-subagents")) && await p.isChecked("#run-subagents"));
  }
  await p.fill("#run-target", "192.0.2.50/32");
  check("launch options: a /32 is one address", await hidden("#run-subagents"));
  await p.fill("#run-target", "192.0.2.48/29");
  await p.click("#subagent-model-btn");
  await p.waitForSelector("#subagent-model-picker .model-button:not(:disabled)");
  await p.click("#subagent-model-btn");
  check("launch options: back to the same model", await hidden("#subagent-model-picker") && /same model/.test(await p.textContent("#subagent-model-same")));
  await p.check("#run-all-ports");
  await p.uncheck("#run-subagents");
  await p.click("#run-btn");
  await p.waitForTimeout(300);
  check("launch options: the start carries both choices", sent && sent.all_ports === true && sent.subagents === false && !("subagent_model" in sent), sent);
  await p.click("[data-agent=research]");
  check("launch options: neither for an agent that doesn't scan", await hidden("#run-all-ports") && await hidden("#run-subagents"));
  check("launch options: no script errors", errors.length === 0, errors);
  await p.close();
}

async function subagentChecks(ctx) {
  const { p, errors } = await openPage(ctx, "subagents", "/agent.html?agent=enum&copy=run-5c1a7e20");
  await p.waitForSelector("#ag-sub-btn .sub-count");
  const words = (sel) => p.evaluate((q) => [...document.querySelectorAll(q)].map((b) => b.innerText.replace(/\s+/g, " ").trim()), sel);
  check("subagents: one button says how many, and how many are at work", (await words("#ag-sub-btn")).join() === "Subagents 3 1 working" && await p.evaluate(() => document.getElementById("ag-sub-menu").hidden), await words("#ag-sub-btn"));
  await p.click("#ag-sub-btn");
  const list = await words("#ag-sub-menu > *");
  check("subagents: the list, by what they are, working first", JSON.stringify(list) === JSON.stringify(["Working now", "Linux server sub-1 · 192.0.2.50 2 findings",
    "Waiting", "Apple devices sub-2 · 192.0.2.51, .53, .54", "Finished", "Printer sub-3 · 192.0.2.52 1 finding"]), list);
  await p.waitForFunction(() => document.querySelectorAll("#ag-feed .sub-card").length === 2);
  const cards = await words("#ag-feed .sub-card");
  check("subagents: the main console says who started and who finished, in rows", /^3 subagents started Linux server sub-1/.test(cards[0]) && /^Subagent finished Printer sub-3 · 192\.0\.2\.52 1 finding$/.test(cards[1])
    && !/Start subagent/.test(await p.textContent("#ag-feed")) && (await p.$$("#ag-feed .act-finding .sev-critical")).length === 1, cards);
  await p.setViewportSize({ width: 390, height: 844 });
  const wide = await p.evaluate(() => { const f = document.getElementById("ag-feed"); f.scrollLeft = 200; return [f.scrollLeft, f.scrollWidth - f.clientWidth, document.documentElement.scrollWidth - innerWidth]; });
  check("console: nothing in it is wider than a phone, and it can't scroll sideways", wide.every((n) => n <= 0), wide);
  await p.setViewportSize({ width: 1440, height: 900 });
  await p.click("#ag-sub-menu [data-sub=sub-1]");
  await p.waitForSelector("#ag-sub-feed .act-finding");
  await p.waitForFunction(() => document.querySelectorAll("#ag-sub-feed .act-finding").length === 2);
  check("subagents: its own console takes the main one's place", await p.evaluate(() => document.getElementById("ag-feed").hidden && !document.getElementById("ag-sub-feed").hidden && document.getElementById("ag-sub-menu").hidden
    && !/Record finding/.test(document.getElementById("ag-sub-feed").textContent) && /Linux server/.test(document.getElementById("ag-subagent-bar").textContent)
    && /What it was asked to do/.test(document.getElementById("ag-subagent-bar").textContent)));
  await p.click("[data-stop-sub=sub-1]");
  await p.waitForSelector(`${DLG}[open]`);
  await p.click(`${DLG} .ask-go`);
  await p.waitForFunction(() => /Stopping sub-1/.test(document.getElementById("ag-msg").textContent));
  check("subagents: stopping one asks first, then stops that one", true);
  const streams = [];
  p.on("request", (r) => { if (r.url().includes("/stream")) streams.push(r.url()); });
  await p.click("#ag-sub-btn");
  await p.click("#ag-sub-menu [data-sub=sub-3]");
  await p.waitForFunction(() => /Old web server/.test(document.getElementById("ag-sub-feed").textContent));
  check("subagents: a finished one is read once, with no live feed", streams.length === 0, streams);
  await p.click("#ag-sub-back");
  check("subagents: back to the main console", await p.evaluate(() => !document.getElementById("ag-feed").hidden && document.getElementById("ag-sub-feed").hidden && document.getElementById("ag-subagent-bar").hidden && document.getElementById("ag-sub-back").hidden));
  await p.click("#ag-feed .sub-card [data-sub=sub-3]");
  await p.waitForFunction(() => /Old web server/.test(document.getElementById("ag-sub-feed").textContent));
  check("subagents: a row in the console opens it too", true);
  check("subagents: no script errors", errors.length === 0, errors);
  await p.close();

  const r = await openPage(ctx, "subagents", "/report.html?agent=enum&copy=run-0d5e55a1");
  await r.p.waitForSelector("#report-body .finding");
  const seen = await r.p.evaluate(() => ({
    counts: [...document.querySelectorAll(".sev-counts > div")].map((d) => d.querySelector("dt").textContent + d.querySelector("dd").textContent).join(" "),
    cards: [...document.querySelectorAll(".finding")].map((c) => [...c.classList].find((x) => x.startsWith("sev-"))).join(" "),
    nested: !!document.querySelector(".finding .finding, .finding h2"),
    words: AgentiMarkdown.render("**High** and **Highly** and **Critical 9.8 now**"),
    docs: AgentiMarkdown.render("**High**", { docLink: () => "" }),
  }));
  check("report: the row of counts", seen.counts === "Critical2 High0 Medium1 Low1 Info0", seen.counts);
  check("report: a coloured card per finding, none inside another", seen.cards === "sev-critical sev-critical sev-medium sev-low" && !seen.nested, seen);
  check("report: only a severity by itself is a label, and never in the help pages", (seen.words.match(/class="sev /g) || []).length === 1 && !/class="sev/.test(seen.docs), seen);
  await r.p.close();
}

// A report on several devices: a list of its pages beside the page (report-pages.js).
async function reportPagesChecks(ctx) {
  const { p, errors } = await openPage(ctx, "subagents", "/report.html?agent=enum&copy=run-0d5e55a2");
  await p.waitForSelector(".rp-list");
  const now = () => p.evaluate(() => ({
    shown: [...document.querySelectorAll(".rp-page:not(.rp-off)")].map((x) => x.querySelector("h1").textContent.split(" · ")[0]).join("|"),
    marked: [...document.querySelectorAll(".rp-list [aria-current]")].map((x) => x.querySelector(".sub-name").textContent).join("|"),
    button: document.querySelector(".rp-now").textContent, hash: location.hash }));
  const list = await p.$$eval(".rp-list > *", (els) => els.map((e) => (e.classList.contains("sub-group") ? e.textContent : e.dataset.page || "main")).join(" "));
  check("report pages: the list, the worst devices first, the run's record last",
    list === "main Needs attention 192.0.2.50 Other devices 192.0.2.1 192.0.2.52 192.0.2.10 192.0.2.51 192.0.2.60 More Run record", list);
  const paths = await p.$$eval(".attack-path", (c) => c.map((x) => x.querySelector("h3").textContent.slice(0, 14) + x.querySelectorAll("ol").length).join("|"));
  check("report: each attack path in its own box, numbered", paths === "Attack path 1:1|Attack path 2:1", paths);
  let s = await now();
  check("report pages: the main report first, alone", s.shown === "Assessment Report — Example" && s.marked === "Main report" && s.hash === "", s);
  await p.click(".rp-list [data-page='192.0.2.50']");
  await p.waitForFunction(() => location.hash === "#page=192.0.2.50" && document.querySelector(".rp-list [aria-current]").dataset.page === "192.0.2.50");
  s = await now();
  const heads = await p.$$eval(".rp-page:not(.rp-off) h2", (h) => h.map((x) => x.textContent).join("|"));
  check("report pages: a device's page, its weaknesses before its ports", s.shown === "Device 192.0.2.50" && s.button === "192.0.2.50"
    && heads === "Weaknesses on this device|Attack paths through this device|Open ports", [s, heads]);
  await p.goBack();
  await p.waitForFunction(() => document.querySelector(".rp-list [aria-current]").dataset.page === "");
  check("report pages: the browser's Back returns to the main report", (await now()).shown === "Assessment Report — Example");
  await p.click(".rp-page:first-child tbody .rp-row");               // the first finding's
  await p.waitForFunction(() => location.hash === "#page=192.0.2.50");
  await p.goBack();
  await p.waitForFunction(() => document.querySelector(".rp-list [aria-current]").dataset.page === "");
  await p.click(".rp-row:nth-child(2) td:nth-child(2)");             // the second device's
  await p.waitForFunction(() => location.hash !== "");
  check("report pages: a row of the findings or of the devices opens the device's page", (await now()).shown === "Device 192.0.2.10", await now());
  await p.reload();
  await p.waitForSelector(".rp-list");
  check("report pages: a link to a page opens that page", (await now()).shown === "Device 192.0.2.10", await now());
  await windowChecks(p, false);
  await p.emulateMedia({ media: "print" });
  const print = await p.evaluate(() => ({ pages: [...document.querySelectorAll(".rp-page")].filter((x) => x.offsetHeight > 0).length, list: document.querySelector(".rp-nav").offsetHeight,
    hidden: document.querySelector(".rp-body").scrollHeight - document.querySelector(".rp-body").offsetHeight, main: document.querySelector(".report-main").offsetHeight > 2000 }));
  check("report pages: on paper every page, nothing cut off, and no list", print.pages === 8 && print.list === 0 && print.hidden <= 0 && print.main, print);
  await p.emulateMedia({ media: "screen" });

  await p.setViewportSize({ width: 390, height: 844 });
  const open = () => p.evaluate(() => [document.querySelector(".rp-list").offsetHeight > 0, document.querySelector(".rp-pick").getAttribute("aria-expanded")].join());
  const before = await open();
  await p.click(".rp-pick");
  const after = await open();
  const wide = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  await p.keyboard.press("Escape");
  check("report pages: on a phone the list is one button that opens it", before === "false,false" && after === "true,true" && (await open()) === "false,false" && wide <= 0, [before, after, wide]);
  await p.click(".rp-pick");
  await p.click(".rp-list [data-page='Run record']");
  await p.waitForFunction(() => document.querySelector(".rp-now").textContent === "Run record");
  check("report pages: choosing a page closes the list", (await open()) === "false,false" && (await now()).shown === "Run record", await now());
  check("report pages: no script errors", errors.length === 0, errors);
  await p.setViewportSize({ width: 1440, height: 900 });
  await p.close();

  // The same report under "Show report here", on the page of a run that ended.
  const several = Object.entries(JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "subagents.json"), "utf8")).answers)
    .find(([k]) => k.startsWith("GET /agents/enum/report?copy=run-0d5e55a2"))[1];
  const run = await openPage(ctx, "run-ends", "/agent.html?agent=enum&copy=run-5c1a7e20");
  await run.p.route("**/agents/enum/report?*", (r) => r.fulfill({ json: several.body || several }));
  await run.p.waitForSelector("#ag-report-toggle", { state: "visible" });
  await run.p.click("#ag-report-toggle");
  await run.p.waitForSelector("#ag-report-body .rp-list");
  await windowChecks(run.p, true);
  const tall = (q) => q.evaluate(() => document.querySelector(".rp-body").getBoundingClientRect().height);
  const full = await openPage(ctx, "subagents", "/report.html?agent=enum&copy=run-0d5e55a2");
  await full.p.waitForSelector(".rp-list");
  const heights = [await tall(run.p), await tall(full.p)];
  await full.p.close();
  check("report on the run's page: its window is as tall as the full page's", Math.abs(heights[0] - heights[1]) <= 4, heights);
  check("report on the run's page: no script errors", run.errors.length === 0, run.errors);
  await run.p.close();
}

// The list and the report's page are windows: the mouse wheel moves the one it is
// over, and the page itself only when it is over neither.
async function windowChecks(p, inPage) {
  const where = inPage ? "report on the run's page" : "report pages";
  await p.setViewportSize({ width: 1440, height: 620 });
  await p.click(".rp-list [data-page='']");
  await p.waitForTimeout(100);
  const at = () => p.evaluate(() => ({ page: Math.round(scrollY), body: document.querySelector(".rp-body").scrollTop, list: document.querySelector(".rp-list").scrollTop }));
  const box = await p.evaluate(() => { const r = (s) => { const b = document.querySelector(s).getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, b: b.bottom }; };
    return { body: r(".rp-body"), list: r(".rp-list"), fits: document.querySelector(".rp-list").scrollHeight <= document.querySelector(".rp-list").clientHeight, h: innerHeight }; });
  check(`${where}: both windows are whole on the screen`, box.body.y >= 0 && box.body.b <= box.h && box.list.b <= box.h, box);
  const wheel = async (x, y, dy) => { const a = await at(); await p.mouse.move(x, y); await p.mouse.wheel(0, dy); await p.waitForTimeout(250); const b = await at(); return { page: b.page - a.page, body: b.body - a.body, list: b.list - a.list }; };
  let m = await wheel(box.body.x + box.body.w / 2, box.body.y + 200, 150);
  check(`${where}: over the report, only the report scrolls`, m.body > 0 && m.page === 0 && m.list === 0, m);
  m = await wheel(box.body.x + box.body.w / 2, box.body.y + 200, 20000);
  m = await wheel(box.body.x + box.body.w / 2, box.body.y + 200, 300);
  check(`${where}: at the report's end the page stays put`, m.body === 0 && m.page === 0, m);
  m = await wheel(box.list.x + 40, box.list.y + 100, 100);
  check(`${where}: over the list, only the list scrolls`, m.page === 0 && m.body === 0 && (m.list > 0 || box.fits), m);
  m = await wheel(8, box.body.y + 200, inPage ? -200 : 40);
  check(`${where}: over the margin, only the page scrolls`, m.page !== 0 && m.body === 0 && m.list === 0, m);
  await p.click(".rp-list [data-page='192.0.2.50']");
  await p.waitForTimeout(100);
  const top = await p.evaluate(() => [document.querySelector(".rp-body").scrollTop, document.querySelector(".rp-body").getBoundingClientRect().bottom <= innerHeight]);
  check(`${where}: another page opens at its top, whole on the screen`, top[0] === 0 && top[1], top);
  await p.setViewportSize({ width: 1440, height: 900 });
}

(async () => {
  if (!CHROME) { console.error("no Chrome or Chromium found: set CHROME=<path>"); process.exit(2); }
  const srv = await startServer();
  const browser = await chromium.launch({ executablePath: CHROME });
  try {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const { p, errors } = await openPage(ctx, "signed-in", "/dashboard.html");
    await p.waitForSelector("#topnav");
    await askChecks(p);
    await sharedPieceChecks(p);
    await errorCodeChecks(p);
    await hiddenTabChecks(p);       // last on this page: it replaces EventSource
    check("dashboard: no script errors", errors.length === 0, errors);
    await p.close();
    await runEndsChecks(ctx);
    await approvalChecks(ctx);
    await dashboardCardChecks(ctx);
    await settingsPaneChecks(ctx);
    await vaultWindowChecks(ctx);
    await vaultLockedChecks(ctx);
    await teamChatChecks(ctx, false);
    await teamChatChecks(ctx, true);
    await docsSearchChecks(ctx);
    await modelMenuChecks(ctx);
    await engagementModelChecks(ctx);
    await setupFinishChecks(ctx);
    await builderSearchChecks(ctx);
    await builderUnlockChecks(ctx);
    await launchUnlockedChecks(ctx);
    await launchOptionChecks(ctx);
    await subagentChecks(ctx);
    await reportPagesChecks(ctx);
    const missed = await (await fetch(`${BASE}/__misses`)).json();
    check("every API call was recorded", missed.length === 0, missed);
    await ctx.close();
  } finally {
    await browser.close();
    srv.kill();
  }
  console.log(`\n${failures.length ? `FAILED: ${failures.length}` : "All behaviour checks passed."}`);
  process.exit(failures.length ? 1 : 0);
})().catch((e) => { console.error(e.stack || e.message); process.exit(1); });

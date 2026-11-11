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
//     (fixtures/run-ends.json), never by reloading.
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

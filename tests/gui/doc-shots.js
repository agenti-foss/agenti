// doc-shots.js — take the pictures on the help pages (docs/help/images/).
//
//   node tests/gui/doc-shots.js [name ...]      (CHROME=<path>; needs python3 with Pillow)
//   node tests/gui/doc-shots.js --site <website>/static/shots [name ...]
//                                               the website's own, each in light and dark
//
// From serve.py: the real pages with recorded example answers, so a picture can
// never hold a real address, name or report. Each is one PART of a page, the one
// the help is talking about, drawn at three times the pixels (the browser zooms;
// nothing is enlarged afterwards) and shown at its natural size: sizes.json holds
// that size, so a page can keep the room. Run it again when a part it shows has
// changed, and look at what it made. Buttons are not pictures: doc-buttons.py.
const { chromium } = require("playwright-core");
const { spawn, execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const args = process.argv.slice(2);
const SITE_DIR = args[0] === "--site" ? args.splice(0, 2)[1] : "";
const OUT = SITE_DIR ? path.resolve(SITE_DIR) : path.join(__dirname, "..", "..", "docs", "help", "images");
const PORT = 8432;
const BASE = `http://127.0.0.1:${PORT}`;
const CHROME = process.env.CHROME || ["/usr/bin/chromium", "/usr/bin/google-chrome", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));
const RUN = "/agent.html?agent=enum&copy=run-5c1a7e20";
const DONE = "/agent.html?agent=enum&copy=run-0d5e55a2";
const REPORT = "/report.html?agent=enum&copy=run-0d5e55a2";
const ENUM = "[data-agent=enum]";
const LAUNCH = { path: "/launch.html", click: [ENUM, "#target-bank .target-chip"], ready: "#run-model-picker .model-button:not(:disabled)" };
// name; as = whose answers; path; click = what to press first; ready = what must show;
// el = the parts to frame (one box around all); pad = room around them; w = window width;
// h = at most this high, from the top.
const SHOTS = [
  // starting a run
  { name: "launch-agents", path: "/launch.html", ready: ENUM, el: ["#grid-heading", "#agent-grid"], w: 720 },
  { name: "launch-target", ...LAUNCH, el: "#target-field" },
  { name: "launch-model", ...LAUNCH, el: "#run-model-picker" },
  { name: "launch-options", ...LAUNCH, el: ["#all-ports-field", "#subagents-field"] },
  { name: "launch-extras", ...LAUNCH, el: ["#files-field", "#run-instructions"] },
  { name: "launch-advanced", ...LAUNCH, click: [...LAUNCH.click, "#run-caps-disclosure summary"], el: "#run-caps-disclosure" },
  { name: "launch-switch", path: "/launch.html", ready: ENUM, el: "#launch-switch", pad: 0 },
  { name: "model-menu", path: "/launch.html", click: [ENUM, "#run-model-picker .model-button:not(:disabled)"], ready: "#run-model-picker .model-menu:not([hidden]) .mm-level", el: "#run-model-picker .model-menu", pad: 0 },
  // the dashboard
  { name: "card-running", path: "/dashboard.html", ready: "text=server-room", el: ".card-grid > *:has-text('public-website')", w: 1000, pad: 0 },
  { name: "card-finished", path: "/dashboard.html", ready: "text=server-room", el: ".card-grid > *:has-text('server-room')", w: 1000, pad: 0 },
  // a run's page
  { name: "run-console", path: RUN, ready: "#ag-sub-btn .sub-count", el: "#ag-feed", h: 402, top: true, pad: 0 },
  { name: "run-message", path: RUN, ready: "#ag-controls button", el: "#ag-chat-form", pad: 0 },
  { name: "model-chip", path: RUN, ready: ".model-chip-select", el: "#ag-model-chip", pad: 0 },
  { name: "run-subagents", path: RUN, click: "#ag-sub-btn", ready: "#ag-sub-menu [data-sub=sub-3]", el: "#ag-sub-menu", pad: 0 },
  { name: "btn-subagents", path: RUN, ready: "#ag-sub-btn .sub-count", el: "#ag-sub-btn", pad: 0 },
  // the report
  { name: "report-counts", path: REPORT, ready: ".sev-counts", el: ".rp-page:not(.rp-off) .sev-counts", w: 1000 },
  { name: "report-list", path: REPORT, ready: ".sev-counts", el: ".rp-list", w: 1100, h: 400 },
  { name: "report-finding", path: `${REPORT}#page=192.0.2.50`, ready: ".rp-page:not(.rp-off) .finding", el: ".rp-page:not(.rp-off) .finding", w: 1000, pad: 0 },
  { name: "report-path", path: REPORT, ready: ".sev-counts", el: ".rp-page:not(.rp-off) .attack-path", w: 1000, pad: 0 },
  // teams
  { name: "team-chat", as: "team-chat", path: "/team.html?team=alpha", ready: "text=nginx 1.18", el: "#tm-feed", pad: 0 },
  // setting up
  { name: "setup-provider", as: "setup-finish", path: "/setup.html", ready: "#finish-key-provider .provider-logo svg", el: "#finish-key" },
  { name: "provider-card", path: "/settings.html#providers", ready: "#pane-providers .provider-card", el: "#pane-providers .provider-card", pad: 0 },
  { name: "engagement-scope", path: "/settings.html#engagement", click: ["#eng-edit-btn"], ready: "#engagement-save", el: ["label:has-text('In-scope networks')", "label:has-text('In-scope domains')", "#eng2-cidr-in", "#eng2-domain-in"], pad: 14 },
  { name: "builder-kind", path: "/settings.html#agents", click: "#build-agent-btn", ready: "#wiz-kinds label", el: "#wiz-kinds", pad: 3 },
  { name: "sign-in", as: "signed-out", path: "/login.html", ready: "#login-form", el: "#login-form", w: 460 },
];

// The website's: one large view for its opening, and closer ones beside the text.
const SITE = [
  { name: "report", path: REPORT, ready: ".sev-counts", w: 1180, whole: 740 },
  { name: "report-phone", path: REPORT, ready: ".sev-counts", el: ".rp-page:not(.rp-off) .sev-counts", w: 390, whole: 620, from: 268 },
  { name: "launch", ...LAUNCH, el: ["#target-field", "#subagents-field"], pad: 16, w: 640 },
  { name: "console", path: RUN, ready: "#ag-sub-btn .sub-count", el: "#ag-feed", h: 402, top: true, pad: 0 },
  { name: "finding", path: `${REPORT}#page=192.0.2.50`, ready: ".rp-page:not(.rp-off) .finding", el: ".rp-page:not(.rp-off) .finding", w: 940, pad: 0 },
  { name: "path", path: REPORT, ready: ".sev-counts", el: ".rp-page:not(.rp-off) .attack-path", w: 940, pad: 0 },
  { name: "team", as: "team-chat", path: "/team.html?team=alpha", ready: "text=nginx 1.18", el: "#tm-feed", pad: 0 },
  { name: "setup", as: "setup-finish", path: "/setup.html", ready: "#finish-key-provider .provider-logo svg", el: "#finish-key", pad: 14 },
  { name: "scope", path: "/settings.html#engagement", click: ["#eng-edit-btn"], ready: "#engagement-save", el: ["label:has-text('In-scope networks')", "#eng2-cidr-in", "#eng2-domain-in"], pad: 14 },
];

(async () => {
  if (!CHROME) { console.error("no Chrome or Chromium found: set CHROME=<path>"); process.exit(2); }
  const only = args;
  const shots = SITE_DIR ? ["light", "dark"].flatMap((mode) => SITE.map((s) => ({ ...s, mode, file: `${s.name}-${mode}` }))) : SHOTS.map((s) => ({ ...s, file: s.name }));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "doc-shots-"));
  fs.mkdirSync(OUT, { recursive: true });
  const sizesFile = path.join(OUT, "sizes.json");
  let sizes = {};
  try { sizes = JSON.parse(fs.readFileSync(sizesFile, "utf8")); } catch (e) { /* the first time: none yet */ }
  const srv = spawn("python3", [path.join(__dirname, "serve.py"), "--port", String(PORT)], { stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((resolve, reject) => {
    srv.stdout.on("data", (d) => { if (String(d).includes("serving")) resolve(); });
    srv.on("exit", (c) => reject(new Error(`serve.py exited (${c})`)));
  });
  const browser = await chromium.launch({ executablePath: CHROME });
  let failed = 0;
  try {
    for (const s of shots.filter((x) => !only.length || only.includes(x.name))) {
      const ctx = await browser.newContext({ viewport: { width: s.w || 640, height: 2600 }, deviceScaleFactor: 3, colorScheme: s.mode || "light", reducedMotion: "reduce" });
      await ctx.addCookies([{ name: "gui-test", value: s.as || "doc-shots", url: BASE }]);
      const page = await ctx.newPage();
      await page.clock.setFixedTime(new Date(1793004120 * 1000));      // the moment the examples are from
      try {
        await page.goto(BASE + s.path);
        for (const c of [].concat(s.click || [])) await page.locator(c).first().click({ timeout: 6000 });
        await page.locator(s.ready).first().waitFor({ timeout: 6000 });
        await page.evaluate(() => document.fonts.ready);
        await page.waitForTimeout(500);
        const parts = [].concat(s.whole ? "body" : s.el).map((x) => page.locator(x).first());
        await parts[0].scrollIntoViewIfNeeded({ timeout: 6000 });
        if (s.top) await parts[0].evaluate((el) => { el.scrollTop = 0; });
        const b = [];
        for (const p of parts) { const r = await p.boundingBox({ timeout: 6000 }); if (r) b.push(r); }
        const pad = s.pad ?? 10;
        const x = Math.max(0, Math.floor(Math.min(...b.map((r) => r.x)) - pad)), y = Math.max(0, Math.floor(Math.min(...b.map((r) => r.y)) - pad));
        const width = Math.ceil(Math.max(...b.map((r) => r.x + r.width)) + pad) - x;
        const height = Math.min(Math.ceil(Math.max(...b.map((r) => r.y + r.height)) + pad) - y, s.h || 1e4);
        await page.mouse.move(0, 0);
        const clip = s.whole ? { x: 0, y: s.from || 0, width: s.w, height: s.whole } : { x, y, width, height };
        const png = await page.screenshot({ path: path.join(tmp, `${s.file}.png`), clip });
        const size = [png.readUInt32BE(16), png.readUInt32BE(20)].map((n) => Math.round(n / 3));      // what was really drawn
        sizes[`${s.file}.webp`] = size;
        console.log("ok  ", s.file, size.join(" x "));
      } catch (e) { failed++; console.error("FAIL", s.name, String(e.message).split("\n")[0]); }
      await ctx.close();
    }
  } finally { await browser.close(); srv.removeAllListeners("exit"); srv.kill(); }
  execFileSync(process.env.PYTHON || "/usr/bin/python3", ["-c", `
import sys, pathlib
from PIL import Image
for f in sorted(pathlib.Path(sys.argv[1]).glob("*.png")):
    Image.open(f).convert("RGB").save(pathlib.Path(sys.argv[2]) / (f.stem + ".webp"), "WEBP", quality=90, method=6)
`, tmp, OUT], { stdio: "inherit" });
  fs.rmSync(tmp, { recursive: true, force: true });
  const names = shots.map((s) => `${s.file}.webp`);
  for (const f of fs.readdirSync(OUT)) if (f.endsWith(".webp") && !names.includes(f)) fs.rmSync(path.join(OUT, f));
  fs.writeFileSync(sizesFile, JSON.stringify(Object.fromEntries(names.filter((n) => sizes[n]).map((n) => [n, sizes[n]])), null, 1) + "\n");
  process.exit(failed ? 1 : 0);
})();

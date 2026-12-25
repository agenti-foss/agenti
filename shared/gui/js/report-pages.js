// report-pages.js — a report on several devices, one page at a time.
//
// A report is one document (shared/run_report.py): the main report, a page for
// each device, and the record of the run. Each page after the first starts at a
// level-1 heading. On screen one page shows at a time, beside a list of them all,
// the devices with the worst weaknesses first; the PDF (the browser's print) has
// every page, each on a new sheet, and so does the Word file. Used by report.html
// and by "Show report here" on a run's page. With room for the list beside it, the
// two are windows of their own, a little less tall than the screen: each scrolls under the
// mouse, and the page around them scrolls everywhere else (theme.css, `.rp-body`).
//
//   AgentiReport.paginate(el, { hash: true })   el holds the rendered report
//
// `hash` keeps the page in the address (#page=192.0.2.5), so the browser's Back
// works and a page can be linked. Only text the report itself holds is used, and
// always escaped.
const AgentiReport = (() => {
  const DEVICE = "Device ", RECORD = "Run record", RECORD_HINT = "Commands, files and run details";
  const RANK = ["critical", "high", "medium", "low", "info"], NEEDS_ATTENTION = 3;     // the first three
  const esc = (s) => Agenti.esc(s);
  // "Device 192.0.2.5 · printer" -> its address; any other page by its title.
  const keyOf = (title) => (title.startsWith(DEVICE) ? title.slice(DEVICE.length).split(" · ")[0] : title);

  document.addEventListener("click", (e) => closeLists(e.target));
  function closeLists(except) {
    document.querySelectorAll(".rp-nav.open").forEach((nav) => {
      if (except && nav.contains(except)) return;
      nav.classList.remove("open");
      nav.querySelector(".rp-pick").setAttribute("aria-expanded", "false");
    });
  }

  function split(el) {
    const pages = [];
    for (const node of [...el.children]) {
      if (!pages.length || node.tagName === "H1") {
        const title = pages.length ? node.textContent.trim() : "";
        const box = document.createElement("section");
        box.className = "rp-page";
        pages.push({ key: title ? keyOf(title) : "", title, box });
      }
      pages[pages.length - 1].box.appendChild(node);
    }
    return pages;
  }

  // What the main report's table of devices says of each: page key -> its facts.
  function readDevices(main, devices) {
    const facts = new Map(devices.map((p) => [p.key, { page: p, what: "", found: 0, rank: RANK.length }]));
    main.querySelectorAll("tbody tr").forEach((tr) => {
      const cells = [...tr.cells].map((c) => c.textContent.trim()), d = facts.get(cells[0]);
      if (!d || cells.length !== 5) return;
      d.what = cells[1] === "—" ? "" : cells[1];
      d.found = Number(cells[3]) || 0;
      const rank = RANK.indexOf(cells[4].split(" ")[0].toLowerCase());
      if (rank >= 0) d.rank = rank;
    });
    return [...facts.values()].sort((a, b) => a.rank - b.rank || b.found - a.found);
  }

  const row = (key, name, hint, side, cls) => `<button type="button" class="sub-row ${cls}" data-page="${esc(key)}">
    <span class="sub-dot" aria-hidden="true"></span>
    <span class="sub-text"><span class="sub-name">${esc(name)}</span>${hint ? `<span class="sub-where" title="${esc(hint)}">${esc(hint)}</span>` : ""}</span>
    <span class="sub-side">${esc(side)}</span></button>`;
  const deviceRow = (d) => row(d.page.key, d.page.key, d.what, d.found ? `${d.found} finding${d.found === 1 ? "" : "s"}` : "",
    d.rank < RANK.length ? `sev-${RANK[d.rank]}` : "");
  const group = (title, rows) => (rows.length ? `<div class="sub-group">${title}</div>${rows.join("")}` : "");

  function listHtml(pages, devices) {
    const urgent = devices.filter((d) => d.rank < NEEDS_ATTENTION), rest = devices.filter((d) => d.rank >= NEEDS_ATTENTION);
    const others = pages.slice(1).filter((p) => !p.title.startsWith(DEVICE));
    return row("", "Main report", "", "", "rp-plain")
      + group("Needs attention", urgent.map(deviceRow))
      + group(urgent.length ? "Other devices" : "Devices", rest.map(deviceRow))
      + group("More", others.map((p) => row(p.key, p.title, p.key === RECORD ? RECORD_HINT : "", "", "rp-plain")));
  }

  function paginate(el, { hash = false } = {}) {
    el.classList.remove("rp-paged");
    const pages = split(el);
    if (pages.length < 2) { if (pages[0]) el.replaceChildren(...pages[0].box.childNodes); return; }
    const devices = readDevices(pages[0].box, pages.filter((p) => p.title.startsWith(DEVICE)));
    const boxes = pages.map((p) => p.box);
    let layout = el, nav = null, back = null, body = null, current = null;

    if (devices.length) {
      el.classList.add("rp-paged");
      layout = document.createElement("div");
      layout.className = "rp-layout";
      nav = document.createElement("nav");
      nav.className = "rp-nav no-print";
      nav.setAttribute("aria-label", "Pages of this report");
      nav.innerHTML = `<button type="button" class="btn rp-pick" aria-expanded="false"><span class="sub-dot" aria-hidden="true"></span><span class="rp-now"></span><span class="rp-count">${pages.length} pages</span>${Agenti.icon("chevron-down", 14)}</button>
        <div class="rp-list">${listHtml(pages, devices)}</div>`;
      body = document.createElement("div");
      body.className = "rp-body";
      body.tabIndex = 0;                          // so the keyboard can scroll it
      body.setAttribute("role", "region");
      body.setAttribute("aria-label", "The report's page");
      body.append(...boxes);
      layout.append(nav, body);
      el.replaceChildren(layout);
      const pick = nav.querySelector(".rp-pick");
      pick.addEventListener("click", () => pick.setAttribute("aria-expanded", String(nav.classList.toggle("open"))));
      nav.addEventListener("keydown", (e) => { if (e.key === "Escape" && nav.classList.contains("open")) { closeLists(); pick.focus(); } });
      nav.querySelector(".rp-list").addEventListener("click", (e) => {
        const b = e.target.closest("[data-page]");
        if (b) { closeLists(); go(b.dataset.page); }
      });
      // A row of the main report's tables opens its device's page too: the
      // devices' by its first cell, the findings' by where each one is.
      const keys = new Set(devices.map((d) => d.page.key));
      pages[0].box.querySelectorAll("tbody tr").forEach((tr) => {
        const cell = [tr.cells[0], tr.cells[tr.cells.length - 1]].find((c) => keys.has(c.textContent.trim().split(" ")[0]));
        if (!cell) return;
        const text = cell.textContent.trim(), key = text.split(" ")[0];
        const b = document.createElement("button");
        b.type = "button";
        b.className = "link-btn";
        b.textContent = key;
        cell.replaceChildren(b, text.slice(key.length));
        tr.classList.add("rp-row");
        tr.addEventListener("click", () => go(key));
      });
    } else {                       // one device or none: only the run's record waits
      back = document.createElement("button");
      back.type = "button";
      back.className = "btn btn-sm rp-back no-print";
      back.innerHTML = `${Agenti.icon("back", 14)}<span>Main report</span>`;
      back.addEventListener("click", () => go(""));
      el.replaceChildren(back, ...boxes);
      pages.slice(1).forEach((p) => {
        const more = document.createElement("button");
        more.type = "button";
        more.className = "btn btn-sm no-print";
        more.textContent = p.key === RECORD ? RECORD_HINT : p.title;
        more.addEventListener("click", () => go(p.key));
        pages[0].box.appendChild(more);
      });
    }

    // Whether the report's page scrolls in a window of its own (theme.css decides).
    const windowed = () => body !== null && getComputedStyle(body).overflowY === "auto";

    const navHeight = () => parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--nav-h")) || 0;

    // `back`: the browser's Back or Forward, which returns to where the page was left.
    function show(key, { scroll = true, back: returning = false } = {}) {
      const page = [...pages].reverse().find((p) => p.key === key) || pages[0];      // Agenti's own page comes last
      if (current && body) current.top = body.scrollTop;
      current = page;
      pages.forEach((p) => p.box.classList.toggle("rp-off", p !== page));
      if (back) back.hidden = page === pages[0];
      if (nav) {
        nav.querySelectorAll("[data-page]").forEach((b) => {
          if (b.dataset.page !== page.key) return b.removeAttribute("aria-current");
          b.setAttribute("aria-current", "true");
          const pick = nav.querySelector(".rp-pick");
          pick.className = `btn rp-pick ${b.className.replace("sub-row", "").trim()}`;
          pick.querySelector(".rp-now").textContent = b.querySelector(".sub-name").textContent;
        });
      }
      if (windowed()) {
        body.scrollTop = returning ? page.top || 0 : 0;
        const at = layout.getBoundingClientRect();                           // all of the window on screen
        if (scroll && (at.top < navHeight() || at.bottom > innerHeight)) layout.scrollIntoView({ block: "center" });
      } else if (scroll && layout.getBoundingClientRect().top < 0) layout.scrollIntoView({ block: "start" });
    }
    function go(key) {
      if (!hash) return show(key);
      if (key) location.hash = `page=${encodeURIComponent(key)}`;
      else { history.pushState(null, "", location.pathname + location.search); show(""); }
    }
    const fromHash = () => { const m = /^#page=(.+)$/.exec(location.hash); try { return m ? decodeURIComponent(m[1]) : ""; } catch (e) { return ""; } };
    if (hash) {
      if (el.rpPages) window.removeEventListener("popstate", el.rpPages);      // another report in the same place
      el.rpPages = () => show(fromHash(), { back: true });
      window.addEventListener("popstate", el.rpPages);
    }
    show(hash ? fromHash() : "", { scroll: !hash && windowed() });
  }

  return { paginate };
})();

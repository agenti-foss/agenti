// docs.js — the Docs page: every help page listed as on agenti-foss.org/docs,
// one page at a time, and a search as you type: across every page, or (on a
// help page) just the words on the page you are reading.
//
// GET /docs, /docs/{page} and /docs/search all shell to `agenti docs`, so the
// list, the page and the ranking are exactly what the host's CLI prints.
// URL: ?page=<slug> opens a page, &hl=<words> highlights them, #<anchor> is a
// section, ?search=<words> restores the search box (kept current while
// typing, so Back from a result returns to the results).
document.addEventListener("DOMContentLoaded", () => {
  const esc = Agenti.esc;
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const slug = params.get("page") || "";
  const input = $("docs-q");
  const list = $("docs-list");
  const results = $("docs-results");
  const status = $("docs-status");
  const view = $("docs-view");
  const article = $("docs-article");
  const banner = $("docs-banner");
  const hlBar = $("docs-hl");
  const MIN_CHARS = 2;
  let hlTerms = []; // the words a result link asked to highlight (?hl=)

  // The back link must exist before renderNav, which mirrors it into the bar.
  if (slug) {
    $("docs-head").hidden = true;
    list.hidden = true;
    document.querySelector("main").insertAdjacentHTML("afterbegin",
      `<a class="back-link" href="docs.html"><svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 3 5 8l5 5"/></svg>All docs</a>`);
  }
  renderNav("docs");

  const icon = (name, size) => Agenti.icon(name, size) || Agenti.icon("book", size);
  const pageHref = (page, terms, anchor) =>
    `docs.html?page=${encodeURIComponent(page)}${terms ? `&hl=${encodeURIComponent(terms)}` : ""}${anchor ? `#${encodeURIComponent(anchor)}` : ""}`;
  const showError = (e) => Agenti.banner(banner, "err", Agenti.errorText(e));
  const clearError = () => { banner.hidden = true; banner.className = "banner err"; };

  // ---- highlighting: text nodes only, so nothing typed becomes markup ----
  const escRx = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  function termsOf(text) {
    const out = [];
    for (const w of String(text || "").toLowerCase().split(/\s+/)) {
      const t = w.replace(/^[.,;:!?"'()[\]{}<>]+|[.,;:!?"'()[\]{}<>]+$/g, "");
      if (t && !out.includes(t)) out.push(t);
    }
    return out.slice(0, 8).sort((a, b) => b.length - a.length);
  }
  function markTerms(root, terms) {
    if (!terms.length) return 0;
    const rx = new RegExp(terms.map(escRx).join("|"), "gi");
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    let count = 0;
    for (const node of nodes) {
      const s = node.nodeValue;
      rx.lastIndex = 0;
      if (!rx.test(s)) continue;
      rx.lastIndex = 0;
      const frag = document.createDocumentFragment();
      let pos = 0; let m;
      while ((m = rx.exec(s)) !== null) {
        if (m.index > pos) frag.append(s.slice(pos, m.index));
        const mark = document.createElement("mark");
        mark.className = "docs-mark";
        mark.textContent = m[0];
        frag.append(mark);
        count++;
        pos = m.index + m[0].length;
      }
      if (pos < s.length) frag.append(s.slice(pos));
      node.replaceWith(frag);
    }
    return count;
  }
  function unmark(root) {
    root.querySelectorAll("mark.docs-mark").forEach((m) => m.replaceWith(m.textContent));
    root.normalize();
  }

  // ---- the list -----------------------------------------------------------
  async function loadList() {
    try {
      const d = await Agenti.get("docs");
      list.innerHTML = d.pages.length ? d.pages.map((p) => `
        <a class="list-row docs-row" href="${pageHref(p.page)}">
          <span class="list-icon">${icon(p.icon, 16)}</span>
          <div class="list-main">
            <div class="list-title">${esc(p.title)}</div>
            ${p.summary ? `<div class="list-sub">${esc(p.summary)}</div>` : ""}
          </div>
          <span class="docs-chev">${Agenti.icon("chevron-right", 14)}</span>
        </a>`).join("") : `<p class="list-empty">No help pages are installed. On the host: sudo apt install --reinstall agenti</p>`;
    } catch (e) {
      list.innerHTML = "";
      showError(e);
    }
  }

  // ---- one page -------------------------------------------------------------
  async function loadPage(name) {
    try {
      const d = await Agenti.get(`docs/${encodeURIComponent(name)}`);
      document.title = `${d.title} — Agenti`;
      // Anchors come from the CLI (one slug rule, shared with search results),
      // matched to the rendered headings by their text, in order.
      const queue = (d.headings || []).slice();
      const headingId = (text) => {
        const i = queue.findIndex((h) => h.text === text);
        return i < 0 ? "" : (queue.splice(i, 1)[0].anchor || "");
      };
      const docLink = (href) => {
        const m = /^([a-z0-9][a-z0-9-]{0,63})\.md(#[a-z0-9-]+)?$/.exec(href);
        return m ? `docs.html?page=${m[1]}${m[2] || ""}` : "";
      };
      // The app's own button, from its own markup (buttons.json, shipped beside the pages): to look at, not to press.
      const docButton = (key, label) => {
        const b = (d.buttons || {})[key];
        return b ? `<span class="${esc(b.class)} doc-btn"${b.icon_only ? ` role="img" aria-label="${esc(label)}"` : ""}>${b.svg}${b.icon_only ? "" : `<span>${esc(b.label)}</span>`}</span>` : "";
      };
      const docImage = (src) => {
        const m = /^images\/([a-z0-9-]{1,40}\.webp)$/.exec(src);
        const [w, h] = (m && (d.pictures || {})[m[1]]) || [];
        return m ? { src: `help-${src}`, w, h } : null;
      };
      article.innerHTML = AgentiMarkdown.render(d.markdown, { docLink, headingId, docImage, docButton });
      view.hidden = false;
      hlTerms = termsOf(params.get("hl"));
      highlight(hlTerms);
      scrollToTarget();
    } catch (e) {
      showError(e);
    }
  }

  function highlight(terms) {
    const n = markTerms(article, terms);
    if (!n) { hlBar.hidden = true; return; }
    $("docs-hl-text").innerHTML = `Highlighting <strong>${esc(terms.join(" "))}</strong> · ${n} ${n === 1 ? "match" : "matches"}`;
    hlBar.hidden = false;
  }
  $("docs-hl-clear").addEventListener("click", () => {
    unmark(article);
    hlTerms = [];
    hlBar.hidden = true;
    const u = new URL(location.href);
    u.searchParams.delete("hl");
    history.replaceState(null, "", u.pathname + u.search + u.hash);
  });

  function scrollToTarget() {
    const id = decodeURIComponent(location.hash.slice(1));
    const target = id ? document.getElementById(id) : null;
    const el = target || article.querySelector("mark.docs-mark");
    if (!el) return;
    requestAnimationFrame(() => {
      el.scrollIntoView({ block: target ? "start" : "center" });
      if (target) {
        target.classList.add("docs-target");
        setTimeout(() => target.classList.remove("docs-target"), 1800);
      }
    });
  }


  // ---- search ---------------------------------------------------------------
  // One query, two fields: the real one at the top and a copy docked in the
  // bar once the page scrolls the real one away. Typing in the bar searches in
  // place; nothing scrolls you to the top.
  //  * On a help page a toggle appears when a field is focused: "This page"
  //    marks the words in the text (Enter steps through them), "All docs" lists
  //    every matching section in a small scrollable panel under the field.
  //  * On the list of pages there is no "this page": the real field shows the
  //    results where the list is, the docked field shows them in the panel.
  const form = $("docs-search");
  const clearBtn = $("docs-clear");
  const bar = $("topnav");
  const barBottom = () => (bar ? bar.getBoundingClientRect().bottom : 0);
  const SCOPE_KEY = "agenti.docs.scope";
  const readScope = () => { try { return localStorage.getItem(SCOPE_KEY) === "all" ? "all" : "page"; } catch (_) { return "page"; } };

  let scope = slug ? readScope() : "all"; // "page" | "all"
  let query = "";                          // what is typed, trimmed
  let seq = 0;
  let timer = 0;
  let pending = null;
  let matches = [];                        // the marks of an in-page search
  let cur = -1;
  const fields = [];                       // { input, pop }: pop is null for the real field on the list page
  let active = null;                       // the field being typed in

  // ---- answer panels (under the field in use) ----
  function makePop(fixed) {
    const el = document.createElement("div");
    el.className = `docs-pop${fixed ? " docs-pop-fixed" : ""}`;
    el.hidden = true;
    const step = Agenti.icon("chevron-right", 12);
    el.innerHTML = `${slug ? `<div class="docs-scope segmented" role="group" aria-label="Where to search">
        <button type="button" data-scope="page">This page</button>
        <button type="button" data-scope="all">All docs</button>
      </div>` : ""}
      <div class="docs-pop-row" hidden>
        <span class="docs-pop-status" role="status" aria-live="polite"></span>
        <span class="docs-steps" hidden>
          <button type="button" class="docs-step docs-step-prev" data-step="-1" aria-label="Previous match" title="Previous match (Shift+Enter)">${step}</button>
          <button type="button" class="docs-step docs-step-next" data-step="1" aria-label="Next match" title="Next match (Enter)">${step}</button>
        </span>
      </div>
      <div class="list docs-pop-results" hidden></div>`;
    return {
      el, fixed, wanted: false,
      row: el.querySelector(".docs-pop-row"), status: el.querySelector(".docs-pop-status"),
      steps: el.querySelector(".docs-steps"), results: el.querySelector(".docs-pop-results"),
    };
  }
  const pops = () => fields.map((f) => f.pop).filter(Boolean);

  function placePop(f) {
    const r = f.input.getBoundingClientRect();
    const w = Math.min(440, innerWidth - 24);
    f.pop.el.style.width = `${w}px`;
    f.pop.el.style.left = `${Math.max(12, Math.min(r.left, innerWidth - w - 12))}px`;
    f.pop.el.style.top = `${r.bottom + 8}px`;
  }
  function showPop(f) {
    const p = f.pop;
    if (!p) return;
    // On a help page the panel always has the toggle; elsewhere it exists only to hold an answer.
    p.el.hidden = !(p.wanted && (slug || !p.row.hidden || !p.results.hidden));
    if (!p.el.hidden && p.fixed) placePop(f);
  }
  const openPop = (f) => { if (f.pop) { f.pop.wanted = true; showPop(f); } };
  const closePop = (f) => { if (f.pop) { f.pop.wanted = false; showPop(f); } };
  const showPops = () => fields.forEach(showPop);

  function setStatus(text, withSteps) {
    for (const p of pops()) { p.status.textContent = text; p.steps.hidden = !withSteps; p.row.hidden = !text; }
    showPops();
  }
  function setResults(d) {
    for (const p of pops()) {
      p.results.hidden = !d;
      if (d) fillHits(p.results, d); else p.results.innerHTML = "";
    }
    showPops();
  }
  function paintScope() {
    for (const p of pops()) {
      p.el.querySelectorAll("[data-scope]").forEach((b) => {
        const on = b.dataset.scope === scope;
        b.classList.toggle("active", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      });
    }
  }

  // ---- search results (rows shared by the page and the panels) ----
  function fillHits(box, d) {
    const terms = d.terms.join(" ");
    box.innerHTML = d.results.map((r) => `
      <a class="list-row docs-hit" href="${pageHref(r.page, terms, r.anchor)}">
        <span class="list-icon">${icon(r.icon, 16)}</span>
        <div class="list-main">
          <div class="list-title">${esc(r.title)}${r.heading ? `<span class="docs-crumb">${Agenti.icon("chevron-right", 12)}${esc(r.heading)}</span>` : ""}</div>
          <div class="list-sub docs-snippet"></div>
        </div>
      </a>`).join("");
    const hl = termsOf(terms);
    box.querySelectorAll(".docs-snippet").forEach((el, i) => {
      el.textContent = d.results[i].snippet;
      markTerms(el, hl);
    });
  }

  // The list page's own results, where the list was.
  function setSearching(on) {
    results.hidden = !on;
    list.hidden = on;
    if (!on) { status.textContent = ""; status.classList.remove("sr-only"); results.innerHTML = ""; }
  }
  function showResults(d) {
    setSearching(true);
    const quoted = `“${d.query}”`;
    if (!d.results.length) {
      status.textContent = `No matches for ${quoted}`;
      status.classList.add("sr-only");
      results.className = "docs-results";
      results.innerHTML = `<div class="empty-state docs-empty">
          <div class="empty-icon">${Agenti.icon("search", 20)}</div>
          <h3>No matches for ${esc(quoted)}</h3>
          <p>A section has to contain every word you typed. Try fewer or different words.</p>
        </div>`;
      return;
    }
    status.classList.remove("sr-only");
    status.textContent = `${d.count} ${d.count === 1 ? "result" : "results"} for ${quoted}`;
    results.className = "list docs-results";
    fillHits(results, d);
  }
  function showPopResults(d) {
    const quoted = `“${d.query}”`;
    if (!d.results.length) { setResults(null); setStatus(`No matches for ${quoted}`); return; }
    setResults(d);
    setStatus(`${d.count} ${d.count === 1 ? "result" : "results"} for ${quoted}`);
  }

  function runSearch() {
    timer = 0;
    const my = ++seq;
    const f = active;
    const slow = setTimeout(() => {
      if (my !== seq) return;
      if (f.pop) setStatus("Searching…"); else status.textContent = "Searching…";
    }, 300);
    pending = Agenti.get(`docs/search?q=${encodeURIComponent(query)}`).then((d) => {
      if (my !== seq) return;
      clearError();
      if (f.pop) showPopResults(d); else showResults(d);
    }).catch((e) => {
      if (my !== seq) return;
      if (f.pop) { setResults(null); setStatus(""); } else { setSearching(true); status.textContent = ""; }
      showError(e);
    }).finally(() => { clearTimeout(slow); if (my === seq) pending = null; });
    return pending;
  }

  // ---- "this page": mark the words in the text, step through them ----
  function unmarkFind() { unmark(article); matches = []; cur = -1; }
  function restoreHl() { highlight(hlTerms); }
  // Typing may scroll to a match only where the bar holds a field to carry on typing in (not on a phone).
  const canAutoScroll = () => !bar || dockField();

  // The top of the page you can actually read: below the bar, and below the
  // panel when it hangs over the text from the real field.
  function coverBottom() {
    const p = active && active.pop;
    const panel = p && !p.fixed && !p.el.hidden ? p.el.getBoundingClientRect().bottom : 0;
    return Math.max(barBottom(), panel) + 8;
  }
  function showCurrent(scrollTo) {
    matches.forEach((m, i) => m.classList.toggle("docs-mark-on", i === cur));
    const n = matches.length;
    setStatus(`${cur + 1} of ${n} ${n === 1 ? "match" : "matches"}`, n > 1);
    if (!scrollTo) return;
    const r = matches[cur].getBoundingClientRect();
    if (r.top < coverBottom() || r.bottom > innerHeight - 8) matches[cur].scrollIntoView({ block: "center" });
  }
  function findInPage() {
    unmarkFind();
    hlBar.hidden = true;
    const terms = termsOf(query).filter((t) => t.length >= MIN_CHARS);
    if (!terms.length || !markTerms(article, terms)) { setStatus("No matches on this page"); return; }
    matches = [...article.querySelectorAll("mark.docs-mark")];
    // Start at the first match you can already see, else the first one.
    cur = 0;
    showCurrent(false); // puts the status line up, so the panel has its full height
    cur = Math.max(0, matches.findIndex((m) => m.getBoundingClientRect().top >= coverBottom()));
    showCurrent(canAutoScroll());
  }
  function stepMatch(d) {
    if (!matches.length) return;
    cur = (cur + d + matches.length) % matches.length;
    showCurrent(true);
  }

  // ---- the query changed (typed, cleared, or the scope switched) ----
  const searchesPage = () => !!slug && scope === "page";
  function syncUrl() {
    const u = new URL(location.href);
    // A page-only search is not worth restoring with Back; an all-docs one is.
    if (query.length >= MIN_CHARS && !searchesPage()) u.searchParams.set("search", query); else u.searchParams.delete("search");
    history.replaceState(null, "", u.pathname + u.search + u.hash);
  }
  function refresh() {
    clearTimeout(timer); timer = 0;
    seq++; pending = null;
    clearError();
    syncUrl();
    const f = active;
    if (!f.pop) {                                    // the list page's own field
      if (query.length < MIN_CHARS) setSearching(false);
      else timer = setTimeout(runSearch, 160);
      return;
    }
    if (!slug) setSearching(false);                  // the list shows again; the answer is in the panel
    if (query.length < MIN_CHARS) { unmarkFind(); restoreHl(); setResults(null); setStatus(""); return; }
    if (searchesPage()) { setResults(null); findInPage(); return; }
    unmarkFind(); restoreHl();
    timer = setTimeout(runSearch, 160);
  }
  function setQuery(raw, from) {
    active = from;
    query = raw.trim();
    for (const f of fields) if (f.input.value !== raw) f.input.value = raw; // one query, both fields
    clearBtn.hidden = !raw;
    if (from.pop) openPop(from);
    refresh();
  }
  function setScope(next) {
    if (next === scope) return;
    scope = next;
    try { localStorage.setItem(SCOPE_KEY, next); } catch (_) { /* a convenience only */ }
    paintScope();
    refresh();
  }

  async function submit(f, backwards) {
    if (query.length < MIN_CHARS) return;
    if (searchesPage()) { stepMatch(backwards ? -1 : 1); return; }
    if (timer) { clearTimeout(timer); await runSearch(); }
    else if (pending) await pending;
    const box = f.pop ? f.pop.results : results;
    const first = box.hidden ? null : box.querySelector("a.docs-hit");
    if (first) location.href = first.href;
  }

  // ---- wiring one field ----
  function wireHits(box, input) {
    box.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      const hits = [...box.querySelectorAll("a.docs-hit")];
      const i = hits.indexOf(document.activeElement);
      if (i < 0) return;
      e.preventDefault();
      if (e.key === "ArrowDown") (hits[i + 1] || hits[i]).focus();
      else (i === 0 ? input : hits[i - 1]).focus();
    });
  }
  function addField(input, pop) {
    const f = { input, pop };
    fields.push(f);
    input.addEventListener("input", () => setQuery(input.value, f));
    input.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (input.value) {
          e.preventDefault();
          input.value = "";
          setQuery("", f);
        } else input.blur();
      } else if (e.key === "Enter") {
        e.preventDefault();
        submit(f, e.shiftKey);
      } else if (e.key === "ArrowDown") {
        const box = pop ? pop.results : results;
        const first = box.hidden ? null : box.querySelector("a.docs-hit");
        if (first) { e.preventDefault(); first.focus(); }
      }
    });
    if (pop) {
      if (pop.fixed) document.body.append(pop.el);
      input.setAttribute("aria-controls", pop.el.id);
      input.addEventListener("focus", () => { active = f; openPop(f); });
      input.addEventListener("click", () => openPop(f));
      const leave = () => setTimeout(() => {
        const a = document.activeElement;
        if (a !== input && !pop.el.contains(a)) closePop(f);
      }, 0);
      input.addEventListener("blur", leave);
      pop.el.addEventListener("focusout", leave);
      // Keep the typing focus while its panel is used, and let the keyboard leave it.
      pop.el.addEventListener("mousedown", (e) => e.preventDefault());
      pop.el.addEventListener("click", (e) => {
        const sc = e.target.closest("[data-scope]");
        if (sc) { active = f; setScope(sc.dataset.scope); return; }
        const st = e.target.closest("[data-step]");
        if (st) stepMatch(Number(st.dataset.step));
      });
      pop.el.addEventListener("keydown", (e) => { if (e.key === "Escape") { input.focus(); closePop(f); } });
      wireHits(pop.results, input);
    } else {
      input.addEventListener("focus", () => { active = f; });
      wireHits(results, input);
    }
    return f;
  }

  const mainPop = slug ? makePop(false) : null;
  if (mainPop) { mainPop.el.id = "docs-pop"; form.append(mainPop.el); }
  const main = addField(input, mainPop);
  active = main;
  clearBtn.addEventListener("click", () => {
    input.value = "";
    setQuery("", main);
    input.focus();
  });
  form.addEventListener("submit", (e) => { e.preventDefault(); submit(main, false); });
  // A click anywhere else closes a panel the keyboard did not.
  document.addEventListener("mousedown", (e) => {
    for (const f of fields) {
      if (f.pop && f.pop.wanted && e.target !== f.input && !f.pop.el.contains(e.target)) closePop(f);
    }
  });

  // ---- the search docks into the top bar ---------------------------------------
  // Like the back pill (nav.js): once the page scrolls the search field away, a
  // copy slides into the bar and works exactly like the real one, in place.
  // On a phone the docked search is a round button that takes you up to the real field.
  // agenti-foss.org's docs.js does the same.
  let readingAt = null; // what you were reading when the button took you up to search
  let dock = null, dockInput = null, dockF = null;
  if (bar) {
    dock = document.createElement("div");
    dock.className = "nav-search";
    dock.setAttribute("aria-hidden", "true");
    dock.innerHTML = `<button type="button" class="nav-search-btn" tabindex="-1" aria-label="Search the docs" title="Search the docs (/)">${Agenti.icon("search", 16)}</button>
      <input type="search" class="nav-search-input" tabindex="-1" placeholder="Search the docs" aria-label="Search the docs" maxlength="200" spellcheck="false" enterkeyhint="search">`;
    dockInput = dock.querySelector("input");
    $("nav-back").after(dock);
    const dockPop = makePop(true);
    dockPop.el.id = "docs-pop-bar";
    dockF = addField(dockInput, dockPop);
  }
  paintScope();
  const dockField = () => !!dockInput && getComputedStyle(dockInput).display !== "none";
  let docked = null;
  function placeDock() {
    if (!bar) return;
    const gone = form.getBoundingClientRect().bottom < barBottom();
    // While the docked field (or its panel) is in use it stays, even if the page moves.
    const busy = document.activeElement === dockInput || dockF.pop.el.contains(document.activeElement);
    const on = gone || busy;
    if (on === docked) { if (on && !dockF.pop.el.hidden) placePop(dockF); return; }
    // Only when it changes: writing attributes on every scroll frame made the
    // browser restyle the bar each frame, and scrolling felt slow.
    docked = on;
    bar.classList.toggle("has-search", on);
    dock.setAttribute("aria-hidden", on ? "false" : "true");
    dock.querySelectorAll("button, input").forEach((c) => { c.tabIndex = on ? 0 : -1; });
    if (!on) closePop(dockF);
    // Searching this page scrolled the real field away while you were typing in it: carry on in the bar.
    else if (slug && document.activeElement === input && dockField()) {
      dockInput.focus({ preventScroll: true });
      dockInput.setSelectionRange(dockInput.value.length, dockInput.value.length);
    }
    // The bar slides its field in: put the panel where the field ends up.
    if (on) setTimeout(() => { if (!dockF.pop.el.hidden) placePop(dockF); }, 280);
  }
  let ticking = false;
  window.addEventListener("scroll", () => { if (!ticking) { ticking = true; requestAnimationFrame(() => { ticking = false; placeDock(); }); } }, { passive: true });
  window.addEventListener("resize", placeDock, { passive: true });
  placeDock();

  // Phone: up to the real field, remembering where you were reading.
  function toSearch() {
    if (readingAt === null && slug) {
      // The block at the top of the screen, not a scroll offset: the bar
      // un-compacts at the top and compacts again, which moves the page.
      const under = barBottom();
      const el = [...article.children].find((c) => c.getBoundingClientRect().bottom > under);
      readingAt = { y: window.scrollY, el, top: el ? el.getBoundingClientRect().top : 0 };
    }
    window.scrollTo(0, 0);
    input.focus({ preventScroll: true });
    input.select();
    placeDock();
  }
  function backToReading() {
    if (readingAt === null) return;
    const { y, el, top } = readingAt;
    readingAt = null;
    requestAnimationFrame(() => {
      if (el && el.isConnected) window.scrollBy(0, el.getBoundingClientRect().top - top);
      else window.scrollTo(0, y);
      placeDock();
    });
  }
  if (dock) {
    dock.querySelector("button").addEventListener("click", () => {
      if (dockField()) dockInput.focus(); else toSearch();
    });
    dockInput.addEventListener("blur", () => setTimeout(placeDock, 0));
  }
  // The search ended (field emptied, or left empty): back to the page as it was.
  input.addEventListener("input", () => { if (!input.value) backToReading(); });
  input.addEventListener("blur", () => { if (!input.value) backToReading(); });

  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target.closest && e.target.closest("input, textarea, select, [contenteditable]")) return;
    e.preventDefault();
    if (bar && bar.classList.contains("has-search") && dockField()) { dockInput.focus(); return; }
    input.focus();
    input.select();
  });

  // ---- start ----------------------------------------------------------------
  if (slug) loadPage(slug); else loadList();
  const initial = (params.get("search") || "").trim();
  if (initial.length >= MIN_CHARS) {
    // Back from a result: the words and the answers you came from.
    for (const f of fields) f.input.value = initial;
    query = initial;
    clearBtn.hidden = false;
    if (slug) { scope = "all"; paintScope(); openPop(main); }
    runSearch();
  }
});

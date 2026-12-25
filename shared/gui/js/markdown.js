// markdown.js — render a run report (Markdown) as HTML.
//
// This mirrors shared/api/docx.py's parse_blocks()/inline_runs() — the SAME
// grammar, so what the browser shows and what the .docx export contains are
// the same document. Keep the two in step: a construct added here must be
// added there, or the Word file silently differs from the page.
//
// Output is built from escaped text only; the input is a document the
// agent wrote and the model's own prose is in it, so nothing from it is
// ever inserted as markup. Links are rendered only for http(s) URLs and
// open in a new tab with rel=noopener.
//
// render(md, opts) — opts is only for trusted pages (the help docs), never
// reports: opts.docLink(href) turns a relative link into a same-tab URL (or
// returns "" to leave it as text), opts.headingId(text) names a heading's id,
// opts.docImage(src) gives the {src, dark, w, h} of a picture on a line of its own (or
// null; dark = the same one for the dark mode), opts.docButton(name, label) gives the
// markup of one of the app's own buttons for [label](button:name) (or "").
// A report never shows a picture: its text is the model's, and one would load.
const AgentiMarkdown = (() => {
  // Its own copy (this file stands alone, like docx.py), the map built once.
  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC[c]);

  // Linear patterns only, the same grammar as shared/api/docx.py (audit run 3,
  // F01: the old heading and unbounded link patterns froze on one crafted line).
  const HEADING = /^(#{1,6})[ \t]+(.*)$/;
  const UL = /^\s{0,3}[-*+]\s+(.*)$/;
  const OL = /^\s{0,3}\d+[.)]\s+(.*)$/;
  const SEP_CELL = /^:?-{2,}:?$/;
  const MAX_LINE_CHARS = 10000;
  const MAX_COLUMNS = 50;              // every row is as wide as the widest: 6,000 characters made 38 MB of cells (run 4)
  function headingText(raw) {          // 'Title ##  ' -> 'Title', no regex (a /#+$/ backtracks)
    let s = raw.trimEnd(); let e = s.length;
    while (e > 0 && s[e - 1] === "#") e--;
    return s.slice(0, e).trimEnd();
  }
  function isTableSep(line) {
    let s = line.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|")) s = s.slice(0, -1);
    return s.split("|").every((c) => SEP_CELL.test(c.trim()));
  }
  const HR = /^\s*(-{3,}|\*{3,}|_{3,})\s*$/;
  const KV = /^\*\*[^*\n]{1,40}:\*\*\s/;

  function splitRow(line) {
    let s = line.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
    const cells = []; let cur = "";
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === "\\" && s[i + 1] === "|") { cur += "|"; i++; continue; }
      if (c === "|") { cells.push(cur.trim()); cur = ""; } else cur += c;
    }
    cells.push(cur.trim());
    return cells;
  }

  function parseBlocks(md) {
    const lines = String(md ?? "").replace(/\r\n/g, "\n").split("\n").map((l) => l.slice(0, MAX_LINE_CHARS));
    const blocks = []; let para = []; let i = 0;
    const flush = () => { if (para.length) { blocks.push({ kind: "para", text: para.map((x) => x.trim()).join(" ") }); para = []; } };
    while (i < lines.length) {
      const line = lines[i]; const st = line.trim();
      if (st.startsWith("```")) {
        flush(); let j = i + 1; const body = [];
        while (j < lines.length && !lines[j].trim().startsWith("```")) { body.push(lines[j]); j++; }
        blocks.push({ kind: "code", text: body.join("\n") }); i = j + 1; continue;
      }
      if (!st) { flush(); i++; continue; }
      let m = HEADING.exec(line);
      if (m) { flush(); blocks.push({ kind: "heading", level: m[1].length, text: headingText(m[2]) }); i++; continue; }
      if (HR.test(line)) { flush(); blocks.push({ kind: "hr" }); i++; continue; }
      if (st.startsWith(">")) {
        flush(); const q = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) { q.push(lines[i].trim().slice(1).trim()); i++; }
        blocks.push({ kind: "quote", text: q.filter(Boolean).join(" ") }); continue;
      }
      if (UL.test(line) || OL.test(line)) {
        flush(); const kind = UL.test(line) ? "ul" : "ol"; const rx = kind === "ul" ? UL : OL; const items = [];
        while (i < lines.length && rx.test(lines[i])) {
          items.push(rx.exec(lines[i])[1].trim()); i++;
          while (i < lines.length && lines[i].startsWith("  ") && lines[i].trim() && !UL.test(lines[i]) && !OL.test(lines[i])) {
            items[items.length - 1] += " " + lines[i].trim(); i++;
          }
        }
        blocks.push({ kind, items }); continue;
      }
      if (st.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1]) && splitRow(line).length <= MAX_COLUMNS) {
        flush(); const rows = [splitRow(line)]; i += 2;
        while (i < lines.length && lines[i].includes("|") && lines[i].trim()) { rows.push(splitRow(lines[i])); i++; }
        blocks.push({ kind: "table", rows }); continue;
      }
      if (KV.test(line) && para.length) flush();
      para.push(line); i++;
    }
    flush();
    return blocks;
  }

  const PICTURE = /^!\[([^\]\n]{1,300})\]\(([^)\s]{1,200})\)$/;
  const INLINE = /(`[^`\n]+`)|(\*\*[^*\n]+?\*\*)|(\[[^\]\n]{1,300}\]\((?:https?:\/\/)[^)\s]{1,2000}\))|((?<![\w*])[*_][^*_\n]+?[*_](?![\w*]))/g;
  const INLINE_DOCS = /(`[^`\n]+`)|(\*\*[^*\n]+?\*\*)|(\[[^\]\n]{1,300}\]\([^)\s]{1,2000}\))|((?<![\w*])[*_][^*_\n]+?[*_](?![\w*]))/g;

  // Severities (run_report.py): "**Critical 9.8**" is a coloured label, a
  // level-3 heading that starts with one opens a coloured card (so does each
  // attack path, in a plain one), and a table
  // whose header is the five of them is the row of counts. Reports and chat
  // only: in the help docs "**High**" is a word.
  const SEV_NAMES = ["Critical", "High", "Medium", "Low", "Info"];
  const SEV_LABEL = `(${SEV_NAMES.join("|")})( \\d{1,2}\\.\\d)?`;
  const SEV = new RegExp(`^${SEV_LABEL}$`);
  const SEV_HEAD = new RegExp(`^\\*\\*${SEV_LABEL}\\*\\* `);
  const PATHS_SECTION = "Possible attack paths";
  const isSevTable = (head) => head.length === SEV_NAMES.length && head.every((c, i) => c === SEV_NAMES[i]);

  function inline(text, opts) {
    const o = opts || {};
    const rx = o.docLink ? INLINE_DOCS : INLINE;
    // matchAll works on its own copy of the regex: the bold/italic branches
    // call inline() again, which must not move this loop's position.
    let out = ""; let pos = 0;
    for (const m of text.matchAll(rx)) {
      if (m.index > pos) out += esc(text.slice(pos, m.index));
      const [, code, bold, link, italic] = m;
      const sev = bold && !o.docLink && SEV.exec(bold.slice(2, -2));
      if (code) out += `<code>${esc(code.slice(1, -1))}</code>`;
      else if (sev) out += `<span class="sev sev-${sev[1].toLowerCase()}">${esc(sev[0])}</span>`;
      // Code inside bold or italic ("**`10.0.0.5` answered**", as models
      // write): the same rules again, on text that holds no * of its own.
      else if (bold) out += `<strong>${inline(bold.slice(2, -2), o)}</strong>`;
      else if (link) {
        const lm = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(link);
        if (/^https?:\/\//.test(lm[2])) {
          out += `<a href="${esc(lm[2])}" target="_blank" rel="noopener noreferrer">${esc(lm[1])}</a>`;
        } else {
          const button = lm[2].startsWith("button:") && o.docButton ? o.docButton(lm[2].slice(7), lm[1]) : "";
          const local = button ? "" : o.docLink(lm[2]);
          out += button || (local ? `<a href="${esc(local)}">${esc(lm[1])}</a>` : esc(lm[1]));
        }
      } else if (italic) out += `<em>${inline(italic.slice(1, -1), o)}</em>`;
      pos = m.index + m[0].length;
    }
    if (pos < text.length) out += esc(text.slice(pos));
    return out;
  }

  function figure(text, o) {                 // "" when it is no picture of ours
    const m = o.docImage && PICTURE.exec(text);
    const p = m && o.docImage(m[2]);
    if (!p) return "";
    const img = (src, cls) => `<img class="doc-pic ${cls}" src="${esc(src)}" alt="${esc(m[1])}"${p.w ? ` width="${p.w}" height="${p.h}"` : ""} loading="lazy">`;
    return `<figure class="doc-shot">${img(p.src, "only-light")}${img(p.dark, "only-dark")}<figcaption>${esc(m[1])}</figcaption></figure>`;
  }

  function render(md, opts) {
    const o = opts || {};
    const il = (s) => inline(s, o);
    const parts = [];
    let card = false, section = "";            // the level-2 heading it is under
    const endCard = () => { if (card) { parts.push("</section>"); card = false; } };
    for (const b of parseBlocks(md)) {
      if (b.kind === "heading" || b.kind === "hr") endCard();
      switch (b.kind) {
        case "heading": {
          if (b.level < 3) section = b.text;
          const sev = !o.docLink && b.level === 3 && SEV_HEAD.exec(b.text);
          if (sev) { parts.push(`<section class="finding sev-${sev[1].toLowerCase()}">`); card = true; }
          else if (!o.docLink && b.level === 3 && section === PATHS_SECTION) { parts.push('<section class="attack-path">'); card = true; }
          const lv = Math.min(b.level, 4);
          const id = o.headingId ? o.headingId(b.text) : "";
          parts.push(`<h${lv}${id ? ` id="${esc(id)}"` : ""}>${il(b.text)}</h${lv}>`);
          break;
        }
        case "para": parts.push(figure(b.text, o) || (KV.test(b.text) ? `<p class="kv-line">${il(b.text)}</p>` : `<p>${il(b.text)}</p>`)); break;
        case "quote": parts.push(`<blockquote>${il(b.text)}</blockquote>`); break;
        case "ul": parts.push(`<ul>${b.items.map((it) => `<li>${il(it)}</li>`).join("")}</ul>`); break;
        case "ol": parts.push(`<ol>${b.items.map((it) => `<li>${il(it)}</li>`).join("")}</ol>`); break;
        case "code": parts.push(`<pre><code>${esc(b.text)}</code></pre>`); break;
        case "hr": parts.push("<hr>"); break;
        case "table": {
          const [head, ...rows] = b.rows;
          if (!o.docLink && rows.length === 1 && isSevTable(head)) {
            parts.push(`<dl class="sev-counts">${head.map((name, k) => `<div class="sev-${name.toLowerCase()}${rows[0][k] === "0" ? " none" : ""}"><dt>${name}</dt><dd>${il(rows[0][k] ?? "")}</dd></div>`).join("")}</dl>`);
            break;
          }
          const n = Math.min(Math.max(...b.rows.map((r) => r.length)), MAX_COLUMNS);
          const cells = (r, tag) => Array.from({ length: n }, (_, k) => `<${tag}>${il(r[k] ?? "")}</${tag}>`).join("");
          parts.push(`<div class="table-scroll"><table><thead><tr>${cells(head, "th")}</tr></thead><tbody>${rows.map((r) => `<tr>${cells(r, "td")}</tr>`).join("")}</tbody></table></div>`);
          break;
        }
        default: break;
      }
    }
    endCard();
    return parts.join("\n");
  }

  return { render, SEVERITIES: SEV_NAMES.map((n) => n.toLowerCase()) };
})();

#!/usr/bin/env python3
"""doc-buttons.py — the buttons the help pages show, taken from the app's own pages.

    python3 tests/gui/doc-buttons.py        # writes docs/help/buttons.json

A help page writes `[Send](button:send)`; the app's Docs page and the website then
draw the real button (its classes, its icon) instead of a picture of it, so it is
sharp and follows the reader's theme. GitHub and a terminal show its name.
test_help_docs.py fails when a button here no longer matches the app: run this again.
"""
import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
GUI = ROOT / "shared" / "gui"
OUT = ROOT / "docs" / "help" / "buttons.json"
# name -> the page it is on, and what its tag says there
BUTTONS = {
    "launch": ("dashboard.html", 'id="launch-btn"'), "run": ("launch.html", 'id="run-btn"'),
    "send": ("agent.html", 'id="ag-send-btn"'), "note": ("agent.html", 'id="ag-note-btn"'), "attach": ("agent.html", 'id="ag-attach-btn"'),
    "pause": ("agent.html", 'data-action="pause"'), "resume": ("agent.html", 'data-action="resume"'),
    "interrupt": ("agent.html", 'data-action="interrupt"'), "stop": ("agent.html", 'data-action="stop"'),
    "complete": ("agent.html", 'id="ag-mark-complete"'), "show-report": ("agent.html", 'id="ag-report-toggle"'),
    "open-report": ("agent.html", 'id="ag-report-page"'), "save-pdf": ("agent.html", 'id="ag-report-pdf"'),
    "docx": ("agent.html", 'id="ag-report-docx"'), "send-output": ("agent.html", 'id="ag-send"'),
    "keep": ("report.html", 'id="rp-keep"'), "build-agent": ("settings.html", 'id="build-agent-btn"'),
    "edit-engagement": ("settings.html", 'id="eng-edit-btn"'),
}


def extract() -> dict:
    api, agent, dash = ((GUI / "js" / f).read_text() for f in ("api.js", "agent.js", "dashboard.js"))
    icons = dict(re.findall(r"^\s+'?([a-z-]+)'?: '(<.*>)',?$", api, re.M))
    boxes = dict(re.findall(r"([a-z]+): \"([\d ]+)\"", re.search(r"ICON_VIEWBOX = \{(.*?)\}", api, re.S).group(1)))

    def icon(name: str) -> str:
        return (f'<svg class="ico" viewBox="{boxes.get(name, "0 0 20 20")}" width="16" height="16" fill="none" stroke="currentColor" '
                f'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{icons[name]}</svg>')

    def text(markup: str) -> str:
        return html.unescape(re.sub(r"\s+", " ", re.sub(r"<svg.*?</svg>|<[^>]+>", " ", markup, flags=re.S)).strip())

    out = {}
    for name, (page, mark) in BUTTONS.items():
        m = re.search(r"<(button|a)\b([^>]*%s[^>]*)>(.*?)</\1>" % re.escape(mark), (GUI / page).read_text(), re.S)
        if m is None:
            raise SystemExit(f"doc-buttons: {page} has no button with {mark} any more; fix BUTTONS")
        tag, inside = m.group(2), m.group(3)
        named, svg = re.search(r'data-icon="([a-z-]+)"', tag), re.search(r'<svg viewBox="([\d ]+)"[^>]*>(.*?)</svg>', inside, re.S)
        drawn = f'<svg viewBox="{svg.group(1)}" width="16" height="16" aria-hidden="true">{svg.group(2)}</svg>' if svg else icon(named.group(1)) if named else ""
        alone = "icon-btn" in tag
        # "compact" drops the words on a phone: the help keeps them
        out[name] = {"class": " ".join(c for c in re.search(r'class="([^"]+)"', tag).group(1).split() if c != "compact"), "label": text(inside),
                     "image": alone, "html": drawn if alone else f"{drawn}<span>{html.escape(text(inside))}</span>"}

    # The small ones the pages put together themselves, with an example in them.
    switch = re.search(r'<div class="segmented" id="launch-switch"[^>]*>(.*?)</div>', (GUI / "launch.html").read_text(), re.S)
    sides = [('class="active"' if 'class="active"' in tag else "", re.search(r'data-icon="([a-z-]+)"', tag).group(1), inside)
             for tag, inside in re.findall(r"<button ([^>]*)>(.*?)</button>", switch.group(1) if switch else "", re.S)]
    for what, where in (("the single / team switch", len(sides) == 2 and sides[0][0]),
                        ("the model chip", 'class="cat-icon"' in agent and 'class="chev"' in agent and 'class="model-chip"' in (GUI / "agent.html").read_text()),
                        ("the Subagents button", "<span>Subagents</span><span class=\"sub-count\">" in agent and "sub-busy" in agent),
                        ("a finished card's Open", 'Agenti.icon("open", 14)}<span>Open</span>' in dash),
                        ("a finished card's Send output", 'AgentiSend.link(' in dash and 'label: "Send output"' in dash)):
        if not where:
            raise SystemExit(f"doc-buttons: {what} is built another way now; fix extract()")
    out["team-switch"] = {"class": "segmented", "label": " / ".join(text(s) for _, _, s in sides), "image": True, "html": "".join(
        f'<button type="button" tabindex="-1"{" " + on if on else ""}>{icon(i)}<span>{html.escape(text(s))}</span></button>' for on, i, s in sides)}
    out["model"] = {"class": "model-chip", "label": "Claude · Sonnet 5.5", "image": True, "html":
                    f'<span class="cat-icon">{icon("claude")}</span><span>Claude · Sonnet 5.5</span><span class="chev"></span>'}
    for name, label, drawn in (("card-open", "Open", "open"), ("card-send", "Send output", "send")):
        out[name] = {"class": "btn", "label": label, "image": False, "html": f"{icon(drawn)}<span>{label}</span>"}
    out["subagents"] = {"class": "btn btn-sm", "label": "Subagents", "image": True, "html":
                        f'{icon("team")}<span>Subagents</span><span class="sub-count">3</span><span class="sub-busy"><span class="sub-dot"></span>2 working</span>{icon("chevron-down")}'}
    return out


if __name__ == "__main__":
    OUT.write_text(json.dumps(extract(), indent=1, ensure_ascii=False) + "\n")
    print(f"{len(extract())} buttons written to {OUT.relative_to(ROOT)}")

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
    icons = dict(re.findall(r"^\s+'?([a-z-]+)'?: '(<.*>)',?$", (GUI / "js" / "api.js").read_text(), re.M))
    out = {}
    for name, (page, mark) in BUTTONS.items():
        m = re.search(r"<(button|a)\b([^>]*%s[^>]*)>(.*?)</\1>" % re.escape(mark), (GUI / page).read_text(), re.S)
        if m is None:
            raise SystemExit(f"doc-buttons: {page} has no button with {mark} any more; fix BUTTONS")
        tag, inside = m.group(2), m.group(3)
        icon = re.search(r'data-icon="([a-z-]+)"', tag)
        svg = re.search(r'<svg viewBox="([\d ]+)"[^>]*>(.*?)</svg>', inside, re.S)
        label = html.unescape(re.sub(r"\s+", " ", re.sub(r"<svg.*?</svg>|<[^>]+>", " ", inside, flags=re.S)).strip())
        # "compact" drops the words on a phone: the help keeps them
        out[name] = {"class": " ".join(c for c in re.search(r'class="([^"]+)"', tag).group(1).split() if c != "compact"), "label": label,
                     "icon_only": "icon-btn" in tag,
                     "svg": f'<svg viewBox="{svg.group(1)}" width="16" height="16" aria-hidden="true">{svg.group(2)}</svg>' if svg else
                     f'<svg class="ico" viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.7" '
                     f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{icons[icon.group(1)]}</svg>' if icon else ""}
    return out


if __name__ == "__main__":
    OUT.write_text(json.dumps(extract(), indent=1, ensure_ascii=False) + "\n")
    print(f"{len(BUTTONS)} buttons written to {OUT.relative_to(ROOT)}")

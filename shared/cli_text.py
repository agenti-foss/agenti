"""cli_text.py — the CLI's text conventions, for the Python verbs it runs.

shared/agenti prints its results with a few helpers; the modules that took
over verbs from it (run_views.py, run_records.py) print through these, so the
output stays the same byte for byte:
  - colours only when stdout is a terminal (the CLI's `[[ -t 1 ]]`), decided
    by stdout even for lines that go to stderr, as the CLI does;
  - ok / warn: an indented ✓ or ! line;
  - note: chatter that is not the result (a --dry-run plan line): stdout, or
    stderr under --json, where stdout carries exactly one JSON document.
"""
from __future__ import annotations

import argparse
import json
import sys

_TTY = sys.stdout.isatty()
C_R, C_G, C_Y, C_D, C_B, C_0 = (("\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[2m", "\x1b[1m", "\x1b[0m")
                                if _TTY else ("", "", "", "", "", ""))


def ok(text: str) -> None:
    print(f"  {C_G}✓{C_0} {text}")


def warn(text: str) -> None:
    print(f"  {C_Y}!{C_0} {text}")


def note(text: str, *, as_json: bool) -> None:
    (sys.stderr if as_json else sys.stdout).write(text)


class JsonAwareArgumentParser(argparse.ArgumentParser):
    """A parse error is raised by argparse before a verb's own handling runs, so
    it would print usage to stderr and exit 2 with NOTHING on stdout, breaking
    the one-JSON-document contract every caller (the API bridge appends --json
    to every call) relies on. Here a parse error is one JSON object on stdout
    when `--json` was asked for. There is no parsed namespace yet, so it looks at
    sys.argv. Subparsers inherit it. A store whose output is ALWAYS JSON sets
    `always_json` (and the `ok` field and message `prefix` its callers expect)."""
    always_json = False
    ok_field = False
    prefix = ""

    def error(self, message):
        if self.always_json or "--json" in sys.argv:
            doc = {"ok": False} if self.ok_field else {}
            print(json.dumps({**doc, "error": f"{self.prefix}{message}"}))
            self.exit(2)
        super().error(message)


# --------------------------------------------------------------------------- inert text
# Text a run, a model or a target wrote reaches root's terminal in the CLI's
# text views. Raw, an escape sequence could move the cursor, erase or recolour
# lines, and a newline or bidi control could forge a row (audit run 3, F61).
# Every such field is printed through one of these.
# Also written out: C1 controls, the Unicode line and paragraph separators, and
# the bidi controls that reorder what a reader sees (audit run 3, F15/F61).
INVISIBLE_CONTROLS = (*range(0x80, 0xa0), 0x2028, 0x2029, 0x061c, 0x200e, 0x200f,
                      *range(0x202a, 0x202f), *range(0x2066, 0x206a))
_INERT = {c: f"\\x{c:02x}" for c in (*range(0x20), 0x7f)}
_INERT.update({c: f"\\u{c:04x}" for c in INVISIBLE_CONTROLS})
_INERT.update({c: f"\\u{c:04x}" for c in range(0xd800, 0xe000)})      # half a character: no terminal can print it
_INERT.update({0x0a: "\\n", 0x0d: "\\r", 0x09: "\\t"})


def inert(value) -> str:
    """`value` as one line with every control, line separator and bidi
    control written out visibly."""
    return str(value).translate(_INERT)


_INERT_DOC = {c: v for c, v in _INERT.items() if c not in (0x0a, 0x09)}


def inert_doc(value) -> str:
    """A run-written document for a terminal: its line breaks and tabs kept,
    every other control written out visibly."""
    return str(value).translate(_INERT_DOC)


# Marks and letters Unicode says not to draw (Default_Ignorable_Code_Point), which
# the categories below miss: 256 variation selectors can hide any text byte by
# byte (audit run 4, N01). And the braille blank, which draws nothing either.
_DRAWS_NOTHING = frozenset((0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, *range(0x180b, 0x1810), 0x2800, 0x3164,
                            *range(0xfe00, 0xfe10), 0xffa0, *range(0xe0000, 0xe1000)))


def has_invisible(text: str) -> bool:
    """True when `text` holds a character a person reading it cannot see or
    that changes how the rest reads: Unicode format characters (zero-width,
    bidi, tag characters), private-use or unassigned code points, or a
    control. An approval of such text approves something nobody saw (run 3,
    N11)."""
    import unicodedata
    return any(unicodedata.category(c) in ("Cc", "Cf", "Co", "Cn", "Cs") or ord(c) in _DRAWS_NOTHING for c in str(text))

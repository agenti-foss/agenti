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

"""
redaction.py — the engagement's "redact before storing" terms, enforced.

The engagement lets an admin name words or strings that must never be stored
or sent to the model: a client's internal project name, a person, a host
name. Until audit run 3 (F14) the list was shown to the model and the admin,
and applied by nothing. Owner decisions 3 and 5 (2026-11-15): exact matching,
never a heuristic, of each term

  * as written,
  * in any letter case,
  * and URL-encoded (percent-encoding with and without '/' kept, and with
    '+' for spaces), in any hex case.

Other encodings (base64, HTML entities, a term split across lines) are not
caught, and the help says so. Every match becomes MARK.

One active list per process: a run loads it at start from the engagement
record (and a change waiting for approval: both versions' terms apply), and
every place that stores text or sends it to the model passes it through
redact(): tool answers (agent_tools.tool), saved scan, page and evidence
files, reports, the audit log, state ledgers, team chat, operator messages,
the OpenAI engine's saved conversation. Stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from urllib.parse import quote, quote_plus

import fsutil

MARK = "[redacted]"
ENGAGEMENT_FILE = "engagement.json"
PENDING_FILE = "engagement-pending.json"


class RedactionError(Exception):
    """The terms could not be read: a run must not go on without them."""


class Redactor:
    """`keep`: the engagement's scope entries. The run's instructions show them
    as they are even when a term is part of one, or the model could not be told
    its target (for_prompt)."""

    def __init__(self, terms=(), keep=()):
        names = sorted({w for k in keep if (w := str(k).split("(")[0].strip().split(" ")[0])}, key=len, reverse=True)
        self._keep = re.compile("(" + "|".join(re.escape(n) for n in names) + ")", re.IGNORECASE) if names else None
        forms: set[str] = set()
        clean = []
        for t in terms:
            t = str(t).strip()
            if not t:
                continue
            clean.append(t)
            forms |= {t, quote(t, safe=""), quote(t), quote_plus(t, safe=""), quote_plus(t)}
        self.terms = clean
        ordered = sorted((f for f in forms if f), key=len, reverse=True)   # longest first
        self._rx = re.compile("|".join(re.escape(f) for f in ordered), re.IGNORECASE) if ordered else None

    def __call__(self, text):
        if self._rx is None or not isinstance(text, str) or not text:
            return text
        return self._rx.sub(MARK, text)

    def for_prompt(self, text: str) -> str:
        if self._keep is None or self._rx is None:
            return self(text)
        return "".join(part if n % 2 else self(part) for n, part in enumerate(self._keep.split(text)))

    def obj(self, value):
        """Every string inside a JSON-like value (dict keys too), redacted."""
        if self._rx is None:
            return value
        if isinstance(value, str):
            return self(value)
        if isinstance(value, list):
            return [self.obj(v) for v in value]
        if isinstance(value, tuple):
            return tuple(self.obj(v) for v in value)
        if isinstance(value, dict):
            return {self(k) if isinstance(k, str) else k: self.obj(v) for k, v in value.items()}
        return value


_ACTIVE = Redactor()


def configure(terms, keep=()) -> Redactor:
    global _ACTIVE
    _ACTIVE = Redactor(terms, keep)
    return _ACTIVE


def redact(text):
    return _ACTIVE(text)


def redact_prompt(text: str) -> str:
    """A run's instructions: every term out, the scope's own entries left."""
    return _ACTIVE.for_prompt(text)


def redact_obj(value):
    return _ACTIVE.obj(value)


def _redact_line(r: Redactor, line: str, json_lines: bool) -> str:
    if json_lines and "\\" not in line and not r._rx.search(line):
        return line          # no escape can hide a term in it, and none is there as written
    if json_lines:
        body = line.rstrip("\r\n")
        try:
            value = json.loads(body)
        except ValueError:
            value = None
        if isinstance(value, (dict, list)):
            # Parsed, so a term written as JSON escapes (\u0042luebird) is caught too.
            clean = r.obj(value)
            out = json.dumps(clean, ensure_ascii=False, separators=(",", ":"))
            try:
                out.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:       # an escaped lone surrogate: keep it escaped
                out = json.dumps(clean, separators=(",", ":"))
            return out + line[len(body):]
    return r(line)


def redact_file(path, *, json_lines: bool = False) -> None:
    """Rewrite a saved file with every term replaced, for output a program
    wrote straight to disk (a sandboxed analysis's stdout, Suricata's logs,
    a copied log) rather than through redact(). Line by line, so a large
    file streams; bytes that are not UTF-8 pass through unchanged. With
    json_lines, each line that is JSON is parsed and every string in it
    redacted (escaped forms included). No terms: the file is not touched.

    Never through a link, and never a pipe, which a program taken over could
    leave there to keep the run from ending: a plain file only. The new one is
    created O_EXCL beside it, then renamed over it (same mode). If the
    rewrite fails the file is DELETED and the error raised: output the terms
    could not be taken out of is never kept."""
    r = _ACTIVE
    if r._rx is None:
        return
    p = Path(path)
    tmp = p.with_name(p.name + ".redacting")
    try:
        with os.fdopen(fsutil.open_regular(p), encoding="utf-8",
                       errors="surrogateescape", newline="") as fin:
            mode = os.fstat(fin.fileno()).st_mode & 0o777
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            dst = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
            with os.fdopen(dst, "w", encoding="utf-8", errors="surrogateescape", newline="") as fout:
                for line in fin:
                    fout.write(_redact_line(r, line, json_lines))
        os.chmod(tmp, mode)
        os.replace(tmp, p)
    except BaseException:
        for leftover in (tmp, p):
            try:
                os.unlink(leftover)
            except OSError:
                pass
        raise


def digests(org_dir) -> set[str]:
    """The terms in force, each as a digest: root's run-terms marker, which
    tells a live run that lacks one added since from the others."""
    return {hashlib.sha256(t.strip().casefold().encode("utf-8", "surrogatepass")).hexdigest() for t in terms_from_org(org_dir)}


def terms_from_org(org_dir, scope: list | None = None) -> list[str]:
    """The terms of the engagement record and of a change waiting for
    approval. No record: none. A record that exists but cannot be read
    raises: an unreadable list is never treated as an empty one. `scope`
    collects both versions' scope entries."""
    org = Path(org_dir)
    out: list[str] = []
    for name, inner in ((ENGAGEMENT_FILE, None), (PENDING_FILE, "record")):
        p = org / name
        try:
            raw = p.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except OSError as e:
            raise RedactionError(f"the engagement's redaction terms cannot be read ({p}: {e})")
        try:
            data = json.loads(raw)
            if inner:
                data = data.get(inner) or {}
            terms = data.get("redact") or []
            for kind in (data.get("scope") or {}).values() if scope is not None else ():
                scope += [*(kind.get("in_scope") or []), *(kind.get("out_of_scope") or [])]
        except (ValueError, AttributeError) as e:
            raise RedactionError(f"the engagement's redaction terms cannot be read ({p}: {e})")
        if not isinstance(terms, list):
            raise RedactionError(f"the engagement's redaction terms in {p} are not a list")
        out += [str(t) for t in terms if str(t).strip() and str(t) not in out]
    return out


def load_for_run(org_dir) -> Redactor:
    scope: list = []
    return configure(terms_from_org(org_dir, scope), scope)

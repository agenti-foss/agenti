#!/usr/bin/env python3
"""scope_kinds.py — the one table of scope kinds.

An agent's capabilities.json names its scope boundary by class name
("CIDRScope"); everything root decides (the fence, run coverage, preflight, the
Settings panels) works with the kind ("cidr"). That map was written out six
times. It is here once:

    python3 scope_kinds.py <capabilities.json>      prints the kind ("" if unknown)

tests pin it against the classes themselves (scope_cidr, scope_domain, scope_files).
Stdlib only.
"""
from __future__ import annotations

import json
import sys

# class name in capabilities.json -> kind
LABELS = {"CIDRScope": "cidr", "DomainScope": "domain", "FilesScope": "files"}
# kind -> class name
CLASS_OF_KIND = {kind: label for label, kind in LABELS.items()}


def kind_of_label(label) -> str:
    """The kind for a capabilities.json `scope_kind` value; "" when it is empty or unknown."""
    return LABELS.get(str(label or "").strip(), "")


def kind_of_capabilities(path) -> str:
    """The kind an agent's capabilities.json names; "" when unreadable or unknown."""
    try:
        with open(path, encoding="utf-8") as fh:
            return kind_of_label(json.load(fh).get("scope_kind"))
    except Exception:
        return ""


if __name__ == "__main__":
    print(kind_of_capabilities(sys.argv[1]) if len(sys.argv) == 2 else "")

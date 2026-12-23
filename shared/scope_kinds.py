#!/usr/bin/env python3
"""scope_kinds.py — the one table of scope kinds.

An agent's capabilities.json names its scope boundary by class name
("CIDRScope"); everything root decides (the fence, run coverage, preflight, the
Settings panels) works with the kind ("cidr"). That map was written out six
times. It is here once:

    python3 scope_kinds.py <capabilities.json>             prints the kind ("" if unknown)
    python3 scope_kinds.py --options <capabilities.json>   prints its launch options (launch_options)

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


def _read(path) -> dict:
    """An agent's capabilities.json; {} when it cannot be read."""
    try:
        with open(path, encoding="utf-8") as fh:
            caps = json.load(fh)
        return caps if isinstance(caps, dict) else {}
    except Exception:
        return {}


def kind_of_capabilities(path) -> str:
    """The kind an agent's capabilities.json names; "" when unreadable or unknown."""
    return kind_of_label(_read(path).get("scope_kind"))


def launch_options(caps: dict) -> list[str]:
    """The launch choices an agent takes, from its own programs and tools (as
    built or shipped; an admin's later change to its list is the harness's to
    check). The CLI's start and the launch page both ask here:
      all_ports   it scans addresses with nmap
      subagents   a recon agent: its main agent may start subagents"""
    if kind_of_label(caps.get("scope_kind")) != "cidr":
        return []
    programs = {i.get("name") for i in (caps.get("command_line_tools") or {}).get("items") or []}
    tools = {t.get("name") for t in caps.get("mcp_tools") or []}
    return [*(["all_ports"] if "nmap" in programs else []), *(["subagents"] if "run_scan" in tools else [])]


if __name__ == "__main__":
    if sys.argv[1:2] == ["--options"]:
        print(" ".join(launch_options(_read(sys.argv[2]))) if len(sys.argv) == 3 else "")
    else:
        print(kind_of_capabilities(sys.argv[1]) if len(sys.argv) == 2 else "")

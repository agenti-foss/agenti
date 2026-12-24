# Open core and paid agents

What is open, what is not, and the seam between them.

## What is open

The CLI, API, web interface, identity and authd, vault, engagement and approval records, the harness
(scope enforcement, validation, runners, sandbox, tool registry and catalog, agent builder), and the
`enum`, `research`, `trafficmon` and `pcap-analyser` agents, under AGPL-3.0. The safety-critical code
stays open, so it can be audited: **never move scope or validation logic into a closed package.**

## What is closed

`agenti-exploit` and `agenti-cracker`: each in its own private repository, sold and packaged on its own.
A package adds an agent folder, its harness files and its help page. It replaces nothing: a file
with a core file's path is refused.

Contributors sign a CLA so the project can license its own code both ways (`CONTRIBUTING.md`).

## CI/CD and distribution

| What | How |
|---|---|
| Source | Developed in the private twin `agenti-foss/agenti-dev`; each release fast-forwards the public `agenti-foss/agenti`. Each paid agent pins a core release by tag (`CORE_VERSION`). |
| Signing | The apt key's signing subkey lives on a hardware token, and the operator signs each release by hand (`docs/release-signing.md`). CI never holds it. |
| Paid packages | Not hosted yet. The plan: a private apt service with one token per customer. |
| Entitlement | Download gate only, no license check in the code. If one is ever added, it must never gate scope or validation. |

- **The core's CI** must pass with no closed code present (`test_plugin_isolation.py`).
- **A paid agent's CI** checks out the core at the pinned tag, adds its files, runs `shared/ci.sh all`
  and builds its package with `packaging/build-deb.sh --edition <agent>`. A nightly run does the same
  against the core's `main`, so a changed extension point shows up before a release.
- **Release:** `docs/ci.md`, "Release workflow".

### The plugin API version

`shared/PLUGIN_API_VERSION` (now `2`; `agenti --version` prints it) is what the
open .deb `Provides` and the pro .deb `Depends` on. Version 2 is everything a
closed package relies on:

- the files it adds: `<agent>-agent/` folders (agent code, `manifest.json`,
  `<agent>.capabilities`, `<agent>.deps`, `context/`), harness modules beside
  the open ones, help pages in the help folder;
- the manifest fields: `module_catalog` (exploit's Metasploit allow-list),
  `programs_module` (a file-analysis agent's own programs: the module, installed
  beside the core, calls `analysis_programs.register(program, by=__name__)` for
  each and `tool_registry.register_tool` for its tools, and names its `AGENTS`
  and `TOOLS`; the runner loads it from that one file, and an agent may list only
  the core's programs and its own module's), `slot_dirs` (extra run-slot
  folders, plain names: exploit's `loot`, `msf-logs`);
- the extension points: `enabled_capabilities` in the engagement, the
  action-approval flow (`pending-actions.jsonl`, `action-pending|approve|reject`,
  the API routes and the agent page's banner), authd's generic approval grants,
  `Program.run` (a program's own run step);
- the harness functions the closed modules import (`session_runner`,
  `agent_runtime` with `Profile.placeholder`, `agent_contract`, `tool_registry`
  and the helpers a program's run step uses: `reply`, `_refuse`,
  `_analysis_filename`, `_fresh_output`, `_bounded`, `_count_lines_and_head_fd`,
  `_plain_size`; `analysis_programs`' `Flag`, `Program`, `_both`; `scope_cidr`).

What 2 changed from 1: `AgentContract` no longer takes `profiles`,
`operational_notes` or `task` (nothing read them; a run starts from
`Profile.placeholder(data_root)`); `tool_registry.summarize_text` lost its unused
`index_markers`; `analysis_programs.load_plugin_programs` (a `programs.py` in an
agent folder) is gone, replaced by `programs_module` and `register()`; john,
hashcat and `extract_hashes` moved into agenti-cracker; a slot no longer gets
exploit's folders unless its manifest asks (`slot_dirs`).

Bump it, in the same change, whenever one of these changes in a way a package
built against the previous release would not survive. The private CI's run
against the pinned tag is what catches a missed bump.

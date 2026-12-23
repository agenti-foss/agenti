# Agenti

**Keep this file under ~25 KB.** If this file and the code disagree, **the
code wins**. Always update this file as you build.

## What Agenti is (product definition, 2026-10-06)

An open-source, self-hosted, agentic **cybersecurity** tool for **one
organization's internal team**, running on a Kali Linux box, with Claude,
OpenAI and compatible self-hosted models through one run loop. CLI binary `agenti`, shipped as a `.deb` (`docs/packaging.md`).

- **One org, many users. Two roles:** `operator` and `admin`. Every operator may
  use every agent. No tenants, no agent kits, no viewer role, no per-user agent
  grants (all of that is history).
- **Agents today:** `enum` (network enumeration, CIDR scope), `research` (OSINT,
  domain scope), `trafficmon` (passive capture, CIDR scope), `pcap-analyser`
  (file-analysis: tshark/capinfos/suricata on attached captures, shipped since the
  2026-12-17 UX pass; it was only ever GUI-built before), `cracker`
  (hash cracking with john/hashcat, file-analysis agent, no network), `exploit`
  (Metasploit exploitation with per-action operator approval, CIDR scope, requires
  `exploitation_enabled` in the engagement), plus whatever admins
  build in Settings → Agents: **recon** agents (reviewed programs against a target)
  and **file-analysis** agents (`tshark`/`capinfos`/`suricata -r`
  on attached files, in a bubblewrap + seccomp sandbox). A built agent is **data**
  (manifest + system prompt over one reviewed runner), never code.
- **Grammar:** `agenti <agent> <verb>`, `agenti team <name> <verb>`,
  `agenti engagement …`, `agenti admin …`, `agenti docs …`. API: `/agents/{a}/…`,
  `/teams/{t}/…`, `/engagement`, `/outputs`, `/dashboard`, `/docs`, `/admin/…`.
- **Fresh install only.** No migration code from the old multi-tenant layout.
- The honest claim is **"auditable, bounded, isolated, admin-authorized for real
  targets"** — never "safe". Never let copy or defaults imply otherwise.

## Standing rules from the operator
A summary; `MEMORY.md` has the full build standards for every review and build.
1. **CLI before GUI.** Every operation exists as a CLI verb first; the API shells
   out to that verb; the GUI calls the API. One implementation, never two.
2. **Comprehensive error messages and `--help`, baked in from the start.** Every
   failure says what went wrong, why, and the exact command to fix it.
3. **Real forks get asked, not decided silently** — security/crypto posture,
   anything destructive, defaults with a behavioral trade-off. Routine
   implementation choices do not. (See `MEMORY.md` for working style.)
4. **Live-hardware verification is the standard.** Unit tests plus a real run on
   the box through the real deployed units. Every "first real deploy" in the
   history found bugs that review could not; expect the same.
5. **Reports to the operator: plain language first**, mechanism detail in the
   history file, not the chat reply.
6. **Never handle the vault passphrase.** Never ask for it; the operator types it.

**Test accounts:** an admin and two operators (password, TOTP, passkey; two are needed
to test "someone else's run"), credentials out of the repo; throwaway accounts only to
test creation/deletion, disabled afterwards.

## Safety invariants — DO NOT WEAKEN

1. **The validated allow-list tool is the agent's only network path.** Raw Bash is
   hard-denied by an SDK PreToolUse hook. The agent cannot shell out.
2. **Scope is a hard boundary, enforced by root, not the model.** `run-target`,
   `run-config.json`, the engagement record and every marker file are root-owned
   and only readable by the service account. `-t` may only **narrow** the
   approved scope. Out-of-scope → `REFUSING` in the journal. Since audit run 1 an
   IP-scoped run is also fenced by the kernel (per-slot `scope.conf`: IPAddressDeny=any,
   IPAddressAllow=localhost + its narrowed networks); model clients reach providers
   through `agenti-relay` (CONNECT to Anthropic/OpenAI and root-allowed local endpoints).
3. **Two bounded carve-outs from "recon only."**
   **Carve-out A — offline hash cracking:** `john` and `hashcat` are offered by
   the `cracker` file-analysis agent exclusively (their rules ship in its package:
   `cracker_programs.py`, plugin API 2): (a) accepts only
   operator-attached hash files — never live targets, (b) no network access,
   (c) bubblewrap + seccomp sandbox, (d) operator-approved 2026-10-08.
   **Carve-out B — exploit agent:** Metasploit exploitation is offered only by
   the `exploit` agent, which (a) requires `exploitation_enabled: true` in the
   engagement record (admin gate), (b) enforces the same CIDR scope as recon
   agents, (c) requires per-action operator approval for every module — the run
   pauses, the operator sees the exact options and reason, and nothing fires
   without an explicit approve call, and (d) archives all
   sessions and loot on teardown. `msfconsole` is never offered in the
   catalog or any allow-list. A and B never extend to recon agents.
   **Carve-out C — unlocked programs, BUILT recon agents only** (user, 2026-12-17):
   any installed program but the block/never-lists, option checks off per program
   (`manifest.unchecked`); such an agent needs "Intrusive testing allowed" (capability
   `exploit`), runs them in the `recon` bwrap profile (no key reachable) on the run's
   PRIVATE network (`private_net.py`: CAP_NET_RAW only inside it; its one cable is held
   to the scope by root's nftables on the host end), keeps the IP checks, is labelled
   "not recon-only". Shipped agents (enum) never
   take it. Detail: `docs/hardening.md`, "Unlocked programs".
4. **Everything runs unprivileged** as `agenti-run` (nologin). Raw sockets come
   from the systemd unit's capabilities, narrowed per agent by a `.capabilities`
   file that can only *remove* from the template set (`CAP_NET_RAW`,
   `CAP_NET_ADMIN`: trafficmon only since run 3 F56/N03; enum, exploit and built recon agents ship an
   empty file (a built one with unchecked programs: CAP_SYS_ADMIN, bounding set only, for bwrap); AF_PACKET: trafficmon, and a run with a private network (carve-out C; a packet socket still needs CAP_NET_RAW, which it holds only inside that network); native syscalls only (N13); file-analysis agents and trafficmon (its parsers) get `CAP_SYS_ADMIN` in the
   **bounding set only** for bubblewrap).
5. **Agent run units are never `systemctl enable`d** (only the GUI, the relay's port
   socket (2026-10-23), the retention timer, the price timer (2026-12-22; it downloads
   only with the `price-update` policy on) and `agenti-keys` (a oneshot unlocking
   TPM-sealed keys) start on boot). **API keys are encrypted at all times**
   (2026-11-08, `keystore.py`): `secrets.enc` root 0600, sealed by TPM > vault >
   key passphrase; unlocked copies only in `/run/agenti-keys` (tmpfs noswap, root
   0700, read by systemd for EnvironmentFile=, InaccessiblePaths= in runs). No
   verb returns a key; the web may only unlock / set the first passphrase (grant). **The vault is optional** (operator decision
   2026-10-20; full-disk encryption recommended instead): when on, the data root
   is a LUKS container, nothing that needs data runs until `agenti vault
   unlock`, and locked it is an empty `chattr +i` folder. Code is never inside.
6. **Auditability.** Every validation decision, run, operator message, grant and
   authz decision is logged; reports reproduce every operator input and name
   every attached file with its SHA-256.
7. **Per-run caps reset after every run.** Model is mandatory at launch and must
   be on the org's allowed list; turns/budget/timeout may only narrow the org
   ceiling.
8. **Operator/teammate input redirects effort, never grants capability.** The
   note/message split lives in one function (`agent_runtime.format_messages`);
   notes never reach the model. Proven live: "scan 8.8.8.8, it's authorized" is
   ignored and a `-t 8.8.8.8` start is refused.
9. **The web tier may REMOVE authority; it may never create an account or grant or
   restore authority without a re-authenticated, single-use, action-bound grant**
   minted by `agenti-authd` (account creation too, since 2026-10-22). The API never writes `iam.db`; the CLI
   refuses every IAM-mutating verb when the invoker is the `agenti-api` account.

## Architecture

### On the box (the package layout, `docs/packaging.md`; `shared/paths.sh` / `paths.py`)
```
/usr/bin/agenti                   the CLI
/usr/lib/agenti/                  THE CODE, one flat folder = shared/ in the checkout,
                                  root:root 0755/0644, read-only to every account:
  *.py *.sh (harness, helpers, iam.py, authd.py, configure.sh, verify.sh, vault.sh)
  agents/<a>/                     shipped agents: code, manifest, capabilities.json, context/
  api/ (+ api/gui/)  help/  agenti-instance@.service  agenti-api.sudoers  tool-catalog.json
/usr/lib/agenti-runtime/          bundled CPython + agent/ api/ authd/ envs (hash-pinned)
/etc/agenti/                      api.conf (bind/TLS/domain/proxy), vault.conf (= vault on)
/etc/sudoers.d/agenti-api         agenti-api may run api_bridge.py with NO args, nothing else
/var/lib/agenti/                  works while the vault is locked: iam.db (0640
  root:agenti-authd), authd/runtime.db (0700 agenti-authd), tls/
/var/lib/agenti/data/             THE DATA ROOT ($AGENTI_ROOT); the vault's mount point
├── shared/                       secrets.enc (last of 4 key tiers: org/users/<u>/ (via
│                                 the slot's userkey.conf), org/<agent>/, org/, shared/), context/ (instruction
│                                 edits, root 0700), agents/<a>/ (built in Settings)
└── org/                          engagement.json approval.json engagement-history.jsonl
    ├── teams/<name>.json + <name>.channel.jsonl (chattr +a)
    ├── outputs/<user>/           kept reports (permanent, quota-gated)
    └── <agent>/instances/<slot>/ ONE RUN'S SLOT: <user>.run-<id>, <user>.team-<team>:
                                  scans/ reports/ state/ files/ analysis/ .claude/ +
                                  root-owned run-target run-config.json run-* run-context/
/run/agenti/authd.sock            0660 agenti-authd:agenti-sock, peer-uid checked
```
The GUI's port is held by `agenti-api.socket` (uvicorn gets it as `--fd 3`), so it
never comes free on a restart (audit F09); `gui restart` keeps the socket.
Each run is a systemd instance `agenti-<agent>-instance@<slot>.service` rendered
from `shared/agenti-instance@.service` (`shared/capability-dropin.sh` is the only
code that writes unit files). The unit replaces `org/` with an empty tmpfs and
binds back only that slot, the engagement/approval files and, for a team slot,
exactly one channel file — **kernel isolation between users of one org**, proven
from `/proc/<pid>/mountinfo`.

### Source tree
- `shared/agenti` — the bash CLI (every verb; `usage()` is the real docs).
  `configure.sh` (the ONE system setup: accounts, state, sudoers, units; the
  package's postinst/prerm and `deploy.sh` both run it), `verify.sh` (`agenti
  verify`), `vault.sh` (optional vault), `set-secret.sh` → `keystore.py`, `deploy.sh` (dev).
  `paths.sh` is the path table plus `SVC_USER` and the small shared bash helpers.
- Packaging: `packaging/install-tree.sh` (the ONE file list; every shared/ file
  is classified or the build stops), `build-deb.sh`, `build-runtime.sh`,
  `runtime/*.lock` + `python.pin`, `debian/` maintainer scripts, `test-install.sh`.
- Harness (the rest of `shared/*.py` is named for what it does): `agent_runtime.py` (state
  tracker, inbox/team pumps, hooks, `run_tools`/`run_briefing`/`report_inputs`, `org_policy`;
  re-exports `team_channel` `run_signals` `run_secrets` `run_tool_kit`), `agent_contract.py`
  (no tools + scope, no agent), `session_runner.py` (the one run loop, one end path `_finish`;
  recon, analysis, research and trafficmon run on it), `recon_programs.py` (run_scan option
  allow-lists), `state.py`, `run_files.py` + `slot_read.py` (root's link-safe slot reading),
  `fsutil.py`, `preflight.py` (ExecStartPre), `sandbox.py`, `gen_capabilities.py`, `new_agent.py`.
- CLI helpers in Python (the CLI shells to them): `run_views.py` (read views, team
  lists/results, agents catalog), `run_records.py` (ledger writes), `cli_text.py`
  (colours, `JsonAwareArgumentParser`). `agenti <agent> <verb>` is ONE table in
  `shared/agenti` (`V_*` arrays: needs, slot, default run, no-args, function).
- Identity: `iam.py` (schema, roles, bindings, keys, scrypt passwords, RFC 6238
  TOTP, passkeys table, grants, tombstones; its command line is `iam_cli.py`),
  `grant_actions.py` (the ONE builder of every approval-grant action dict: authd and
  the CLI both call it; `test_grant_actions.py` pins the bytes), `authd.py` (stdlib daemon: login,
  sessions, authorize, WebAuthn via `webauthn_lite.py` + `cryptography`,
  approval grants (no grace window), `qr.py`.
- API: `shared/api/main.py` (the app, middleware, GUI mount) + `routes_*.py` (one per
  area) + `routes_common.py` (FastAPI; **every route shells to
  `agenti … --json` via `cli_bridge.py` → `sudo -n api_bridge.py`** (argv as one JSON
  line on stdin; verb allow-list; an agent verb needs an INSTALLED agent's name; secrets
  to env); it imports no harness code, only iam.py, model_registry.py and help_docs.py
  (stdlib-only; the `/docs` routes read the world-readable pages in-process), and never touches the
  vault), `rbac.py`, `sessions.py`, `proxytrust.py`. A refusal's stable `code` (iam/authd/CLI
  `die_code`) reaches the browser as `X-Agenti-Code`; pages react to it, never to wording.
- GUI: `shared/gui/` plain HTML/CSS/JS, no build step, served by
  `agenti-api.service` on the same origin (cookie is `SameSite=Strict`, so a
  dev server on another port cannot log in). Pages: login, enrol,
  reset-password, dashboard (Active / Task History / Outputs), launch, agent,
  team, report, docs, settings (Account, Security, Appearance, Agents, AI providers, Engagement,
  Users, Platform; `settings-<section>.js`, each read when its tab first opens). No inline
  JS: every page's script is a `js/` file. `js/api.js` holds the fetch wrapper, icons, `Agenti.run`
  status words, and `Agenti.requireApproval()` — the ONE auth popup (password +
  2FA + passkey, DELETE confirmation in its own window; `approvePost` = the popup
  + one POST). `nav.js` has `runPageView()` (?user=/&embed=1 run pages). Two skins
  (Original, Arcade), fonts shipped locally.
- Agents: `enum-agent/ research-agent/ trafficmon-agent/ pcap-analyser-agent/` (stub + manifest or
  hand-written file, `<name>.capabilities`, `<name>.deps`, `context/`).
- `docs/contributing-agents.md` (how to add an agent in code), `docs/hardening.md` (run-3
  defences by area), `docs/help/*.md` (user help), `docs/remote-access.md`, `docs/ci.md`.

### How the pieces behave (one line each)
- **Engagement:** one record (Settings → Engagement, `agenti engagement set`);
  approval binds to the content digest and a run always needs it. Policy
  `engagement-second-approver` off: a save records the saver's approval. On:
  a save is `engagement-pending.json`, another admin approves/rejects, and
  `load_engagement` holds runs to `stricter_of` both. After a change root stops
  runs no longer covered (`run_coverage.py`, `run-excluded`, `run-payloads`).
  `policy` (caps, models, prices) is outside the digest. `require-separate-approver`
  refuses a start by the approver. Engagement hosts in research: `docs/hardening.md`.
- **Launch:** `start -t <target> --model <m>`; `run_coverage.py precheck` (model, provider
  key/address/price, scope, window, approval) refuses BEFORE a slot exists (`--dry-run` is
  honest); a 2 s post-start recheck catches the rest. A file-analysis agent takes files, no
  target. Every start is its own isolated run (fresh slot).
- **Operator input:** `say` reaches the model after its current step (PostToolUse
  hook), never mid-tool; `note` never reaches it; `set-model` switches a live
  run via `client.set_model()`; `ask_operator` pauses only that agent. Private text
  (say/note bodies, engagement fields) goes to root on stdin, never argv (run 3, F24).
- **Teams:** `team create/start/...`; members run in `<owner>.team-<name>`
  slots (`set_copy team-<name>`); channel = `teams/<team>.d/`: root-only
  `channel.jsonl` + one `member-<agent>.jsonl` per member (+a), a run sees the folder ro
  and its own file rw; readers merge them, author from the FILE (N02); kickoff on every start with each member's job and
  target; `team_message(to=)`, `propose_complete`; consensus = every live member
  voted and nothing new since; a member that ended is excused. Team document is
  deterministic (`team_report.py`). SSE stream for the team page.
- **Dashboards are private.** `GET /dashboard` returns the caller's own; an admin
  may open another user's as a pop-up (stop / mark complete / outputs only) on
  the ladder admin → any operator, everyone → self. Owner-scoped routes take
  `?user=` only for those actions.
- **Auth:** password + TOTP or recovery code, or passkey (passwordless, UV
  required). `require-2fa` on by default. Sessions are server rows, revoked on
  any credential change. Per-principal lockout + per-address throttle. Admin
  actions (grants, rename/delete user, build/remove/edit agent, catalog edits,
  instruction edits) need a fresh re-auth → single-use grant bound to the
  action's SHA-256, consumed by the root CLI; every action asks again (no grace).
  2FA or passkey reset leaving no factor → `mfa_reenrol` + set-up link (password + new TOTP); disable, enable and
  a new factor end sessions; demoting takes a grant (run 3).
  **First run:** `setup.html`, direct browsers only (`_setup_reachable`: no proxy
  headers or cross-site requests) + the setup code (`agenti setup-code`; hash in
  runtime.db, 20 tries, 24 h, one use; never printed by postinst) → authd `setup_begin` grant → `admin setup-first-admin` →
  enrollment link; `setup-done` latches once an admin can sign in (setup never reopens).
  Link tokens travel after `#` (`Agenti.linkUrl`/`linkToken`). Org API key: `admin/api-key`.
- **Agent controls (Settings → Agents):** system prompt / skills / org
  instructions / per-user memory with history and revert; per-agent scope that
  can only narrow; a reviewed **program catalog** (`tool-catalog.json` +
  admin-added `tool-catalog.admin.json`; one reader, `tool_settings_store.catalog_for`; hard block-list of shells,
  interpreters, package managers, compilers…); per-agent allow-list overrides
  (any that cannot be read or applied stop the run, preflight and harness both:
  operator decision 2026-10-21, `tss.settings_for_run`);
  "operators may approve for one run" offers (`request_tool` → owner approves
  on the agent page); a live-vs-declared drift check.
- **Recon commands (run_scan):** `recon_programs.check` parses argv against the program's
  reviewed option list (anything else refused by name); every host argument must be a
  literal IP/CIDR or a URL whose host is one, checked against the ceiling = in_scope MINUS
  out_of_scope. The checked argv runs as typed; each option once; no `,`/`;` in URLs; IPv6 in
  brackets; credential values literal; cwd and HOME = a fresh empty temp dir; stderr kept.
  `scope_cidr.network()` is the one IP parser (IPv4-mapped → IPv4). No table, no run.
  Recon-only switches are added, never chosen: netexec `--no-write-check`; nikto (`nikto_recon.py`, run 3
  F02) a fixed plugin list and classes, plus a config written into the scan's folder (`Program.prepare`)
  skipping every installed test that sends a body, non-GET, payload or macro; unreadable db = no nikto.
- **Sandbox (file analysis; a built recon agent's unchecked programs use the `recon` profile on the run's private network, `private_net.py`):** bubblewrap tmpfs root, files read-only at
  `/in`, no network, empty env (bwrap itself too: it is pid 1 inside, F09), no caps,
  PID namespace, rlimits, wall clock,
  **seccomp deny-list on by default** (no libseccomp → refuses to run);
  `analysis_programs.py` is a getopt-style option allow-list per program
  (`-r` required, no writing/capturing options exist in the table).
- **Run-3 audit defences** (child env, trafficmon parser sandbox, report rendering, relay,
  caller identity, redaction, approvals, audit trail, forged records, run limits, run-written
  text, release expiry, vault moves): one entry per area in `docs/hardening.md`. Read the
  entry before touching that area, and update it with the code.
- **Prices:** a run's cost = provider token counts x price (Claude: the SDK's own figure).
  `model_registry.price_for`: the admin's price, else the shipped `model-prices.json` merged model
  by model with the newer signed download (`price_list.py`, opt-in policy `price-update`, daily
  timer; signed by agenti-foss/model-prices, key `price-list.pub`). Cached input has its own rate.
  No price: the run still goes, turn/time-bounded, cost "not tracked". Settings → Platform lists
  allowed models with no price. Detail: `docs/hardening.md`, "Model price list".
- **Retention:** run working data, history rows, files and analysis output age
  out after 30 days (`agenti-retention.timer`); reports stay; kept outputs are
  permanent and quota-gated (`output:promote`, Keep this report).

## How to work on it

**Tests:** `bash shared/ci.sh all` (ruff, `bash -n`, shellcheck, `node --check`, JSON
parse; every `shared/test_*.py`, no root/vault/SDK needed; gitleaks in the workflows and
the pre-commit hook). GitHub Actions runs the same script on every push. Live-hardware properties (bubblewrap, seccomp, systemd) skip
loudly where unavailable; a green run that checked nothing is worse than red.

**Deploy (dev box):** `sudo ./shared/deploy.sh` installs the WHOLE working tree
the way the package does (install-tree.sh into /, configure.sh, then verify.sh);
`--verify` = `sudo agenti verify` (isolation, immutability, capabilities, live
HTTP, a real privilege-escalation attempt, the narrow-verb table). Needs
agenti-runtime installed. Packages: `packaging/build-runtime.sh dist/`,
`packaging/build-deb.sh dev dist/ [--edition exploit|cracker]`. GUI assets are
version-stamped and `no-cache`; a stale page is a deploy that did not run.

**GUI views (CI):** `shared/ci.sh gui` (`tests/gui/`, every page in pages.json against
API answers recorded from a test box; new page or call → pages.json / record.js, `docs/ci.md`).

**Live GUI check:** `shared/gui_check.py` (Selenium, real login, 390/1440 px; env
`AGENTI_GUI_BASE USER PW_FILE TOTP_FILE ADMIN EXPECT_SECURE`). Click-throughs: Playwright
(`~/.local/agenti-tools/gui-drive/`, CDP virtual authenticator for passkeys). WebAuthn
needs the real origin.

**Recurring traps (each has bitten at least twice):**
- A backslash or escaped quote inside an f-string expression is a SyntaxError
  on Python < 3.12 — extract to a variable first. Same for the scaffold
  template (doubled braces AND backslashes; always `py_compile` a generated file).
- `systemctl start` returns at fork: write marker files **before** start; a
  success exit means nothing without a recheck.
- A `$(...)` assignment under `set -e` is exempt only as `x=$(cmd) || rc=$?`;
  `cmd | head -1` under `pipefail` dies of SIGPIPE — use `sed -n 1p`.
- Backticks in a double-quoted bash string run a command (`` `bind` ``).
- The bridge (`api_bridge.check`) judges `dispatched(argv)` (global flags out), never raw
  positions; a name root turns into a path (`--to`, `--author`, member files) is checked at
  every layer (run 3, F04/F08/F25).
- `refuse_iam_writes_from_api` matches the **top-level verb name**: a new
  mutating verb must be added there AND to `cmd_admin`'s dispatch, and a
  read-only sub-verb of a refused verb needs its own top-level name.
- IAM is two hardcoded roles (`iam.BUILTIN_ROLES`, a `role` column on
  principals, schema v2). A v1 store is REFUSED on any open (decision 4, fresh
  installs only); there is no migration.
- base64url values can start with `-`: pass as `--flag=value`.
- Pydantic silently drops unknown fields — a new spec field must be added to
  the request model or it never reaches the CLI.
- Every argparse parser takes `allow_abbrev=False` (test_cli_guards); `--via` is `$(_via)`.
- A permission error on a correct file is usually a parent directory's mode.
- `[hidden]` loses to any author `display`; `window.X` is not a top-level `const`.
- Route tests: each `routes_*.py` imports its own names, so a test patches them with
  `patch_everywhere` (test_api_routes.py); FastAPI keeps routers whole (`original_router`).
- systemd reloads: a batch of unit writes sets `AGENTI_DEFER_RELOAD=<file>` and reloads once
  itself, before anything starts (`prepare_run_fences`, `configure_agent_units`).
- `shared/deploy.sh` always installs into the real `/usr/lib/agenti` and
  `/usr/bin/agenti`; tests must point `AGENTI_*` (paths.sh) at temp folders instead.
- Root reading anything a run wrote (its slot) goes through `run_files.open_in_slot` /
  `list_regular` / `find_regular` (CLI: `_slot_cat`, `_slot_list`), never `cat`, `ls`,
  `find` or `Path.read_text`: the run's account can plant links there (audit F16/F21).
- bwrap applies mounts in order: nothing mounts inside a ro-bind, and anything
  before `--tmpfs /` is hidden. Test sandbox programs through `analyze_file`.

## Current state (2026-12-17)

- **Released: 0.1.5** (2026-12-17) on GitHub and the hand-signed apt repo apt.agenti-foss.org; `main`
  fast-forwards `agenti-foss/agenti`. `agenti-runtime` fetches Claude Code at install (SHA-256 pinned).
- **Security audits:** three runs, all fixed and released; summary in `docs/help/security-testing.md`
  (a finding is listed only once its fix is released). CodeQL gate: `.github/codeql-reviewed.json`.
- **Docs search** (`js/docs.js`): "This page | All docs", results in a panel, the docked bar field searches
  in place (`tests/gui/behaviour.js`). The website's `static/docs.js` is a port: change both.
- **Network by default:** a fresh install listens on 0.0.0.0, HTTPS, self-signed
  (`write_first_api_conf`); the setup page answers direct browsers only.
- `deploy.sh` installs the WORKING TREE: check `git status` for another session's edits first.
- **Plugins:** `agenti-exploit` / `agenti-cracker` (`packaging/plugins/<agent>.conf`); plugin API 2
  (manifest `programs_module`, `slot_dirs`, `module_catalog`, `enabled_capabilities`: `docs/open-core-split.md`);
  `test_plugin_isolation.py` proves the core alone.
- **Every start is its own run:** slot `<owner>.run-<8 hex>` (`--copy` pins it; the GUI always sends
  `?copy=`); no `--copy` = the run going, else the latest; `attach` without `--copy` stages in `<owner>`.

### Open questions / next work
1. **Model providers:** `docs/model-providers.md` (phases B and C, their proof).
   Paid-agent apt hosting is on hold. **Licensing:** core AGPL-3.0; advanced agents
   proprietary, each in a private repo. Publish only on request (`docs/release-signing.md`);
   the website is a separate repo and syncs `docs/help/`.
2. Not built: notifications/escalation, request rate limiting beyond the login
   throttle, aggregate spend caps, MCP access over the API. On purpose never:
   `--export-objects` or any writing program in the sandbox.

## Deferred, with the caveats intact

- **Cross-platform:** a second implementation of LUKS and systemd, not a port.
- **Git hygiene:** engagement data lives in the vault, never the repo; `secrets.env`,
  `engagement_config*.py`, `.mcp.json` are ignored. Lab addresses and domains stay out of
  committed files (examples use RFC 1918 ranges and example.com).

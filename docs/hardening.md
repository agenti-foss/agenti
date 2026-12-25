# Hardening, by area

How each defence added in the run-3 security audit works, one entry per area,
with the finding numbers that led to it. The safety invariants themselves are
in `CLAUDE.md`; the threat model is `docs/threat-model.md`. When you change one
of these mechanisms, update its entry here.

- **Child processes and evidence (run-3 F03/F20/F68/N09):** every program a run starts
  gets `run_secrets.child_env()` (allow-list: no keys, AGENTI_*, PYTHONPATH); run units
  `LimitCORE=0`. trafficmon's suricata/zeek write to a temp dir; only allow-listed eve
  events/fields and zeek logs/columns reach evidence; URIs go through `_scrub_uri`.
  A forbidden pcap is deleted in a `finally`, also from capture_host's worker thread.
- **The capture is a service's (run 4, F27):** `capture_helper.py`. `agenti-capture.socket` (0660 root:agenti-run,
  Accept=yes) starts one `agenti-capture@` per request; who asks is the peer's unit (SO_PEERCRED + cgroup), what it
  may have is `/run/agenti-capture/<unit>.json`, written by `ensure_slot_capture` at every start: networks, packet
  contents or 512 bytes, the engagement's last day. The filter must be the runs' own plain list of hosts and
  networks; never the loopback, never an `agp*` cable. The packets come back over the socket; hanging up ends it.
- **trafficmon parsers sandboxed (run-3 design item 7.1):** only a request for a capture leaves the unit; tshark,
  Suricata (offline yaml, `suricata_offline.binds`) and Zeek read the saved pcap through `_parse` →
  `sandbox.run` (pcap ro at /in); no sandbox → rc 126, not run; trafficmon.capabilities adds
  CAP_SYS_ADMIN (bounding only). bwrap refuses ambient caps: `sandbox.cap_drop_prefix()` (setpriv).
- **Report rendering (run-3 F01):** docx.py and markdown.js share one grammar of LINEAR
  patterns only (heading #s trimmed with str methods, table separator cell by cell, link
  bounded); lines cut at 10,000 chars, docx refuses >4 MB. The API builds .docx in a
  child (`python3 -I docx.py`, own RLIMIT_CPU/AS, 20 s wall, 2 at once). test_docx times
  hostile lines in both.
- **GUI port, relay, models (run-3 F27 F28 F31 F52 N04 N05 N07):** api/serve.py serves every socket systemd
  hands over (loopback binds hold 127.0.0.1 AND ::1); the GUI port let go = everyone signed out; every run
  unit has AGENTI_RELAY + Requires=agenti-relay.socket (engine/preflight refuse without); relay caps
  connections, 5 s header wait, LimitNOFILE, and serves only the run account and root (`peer_uid`, run 4);
  a GUI on 0.0.0.0 holds [::] too, which serve.py answers for ::1 only (`guarded`); an upgrade re-binds a socket
  whose unit changed (`port_held`, read from the kernel); the GUI taking its port back = everyone signed out;
  uploads are spooled in the API unit's own in-memory, unswapped /tmp; `keystore.paired_local_key`; doubly prefixed models refused.
- **Web request deadlines (run-3 N01):** the web tier sends its wait + 5 s as `deadline` (1-1800, default
  300) and api_bridge execs the CLI under `timeout --kill-after=5` (the whole process group); after its
  own timeout cli_bridge waits at most `KILL_GRACE_S` for the pipes; `model_registry.list_models` caps the
  whole exchange (2 x timeout), not one read.
- **What a web command may do (run 4, F21-F24 F82):** `api_bridge` has one row per command: the permission root
  asks iam for about the verified caller, and whose things it may name (own / ladder / anyone). A command
  without a row is refused, one about runs must name somebody. A new route needs a row; `test_api_bridge`
  compares the rows with every recorded route. Changes get at least the default deadline. Free text
  (`TEXT_OPTIONS`) reaches the CLI in the environment and Python on stdin, never on a command line. A record
  that names nobody gets `acting_user`, the signed-in person.
- **Text a run wrote, read back (run 4, F22):** `fsutil.loads`: lone surrogates become U+FFFD, NaN null.
- **Accounts (run 4):** `iam.credential_state` is taken before a credential check and compared after the
  session, grant or challenge it paid for exists (`require_unchanged`), because a reset can finish while a
  password hash is being verified; every credential change also deletes the account's unspent grants and
  passkey ceremonies (`_revoke_sessions`). An account waiting for its set-up link takes no factor any other
  way. The last factor of an account that must have one cannot be removed by its owner. A set-up link from the
  web takes a grant (`enrolment-link`); one made with the setup code dies when setup is done. Link tokens go in
  a request's body, never its path. A rename follows into `approval.json`, the pending change and the record
  (`_rename_in_engagement`), or it is not made: both two-person rules compare names.
- **Caller identity (run-3 7.2 7.3 F57 F58, decision 6):** authd mints a 60 s caller assertion (HMAC,
  `iam.CALLER_KEY_PATH`, authd 0600) with every authenticate; authorize takes it, never a name; the API
  sends it in the bridge line (`cli_bridge.CALLER`, async rbac deps); `api_bridge` verifies it and binds
  --by/--author to the caller and --owner/--user to the caller or the dashboard ladder (CALLERLESS: setup,
  links; verify's probes mint one for `deploy-verify-probe`). iam_cli refuses verbs off `WEB_CALLABLE` as agenti-api. Web widenings need grants:
  agent-scope-set (store --refuse-widening, code grant-required) and tool-approve (owner only; the route
  checks the request is pending in a live run before authd mints the grant).
- **Engagement data terms (run-3 F14):** `redaction.py` replaces each redact term (exact, any case,
  URL-encoded; nothing guessed) with [redacted] at every store/model choke point (tool wrapper, saved
  files, reports, audit formatter, state, team chat, messages, OpenAI save and the model's own replies
  sent back to it); output a program
  writes straight to disk goes through `redaction.redact_file` (link-safe, JSON lines parsed, deleted if
  it cannot be redacted): analyze_file output, Suricata's harvest, trafficmon's eve/fast/Zeek copies; loaded in
  configure_audit_log when AGENTI_INSTANCE is set, unreadable → refuse. Terms ≥3 chars on save only.
  retention-sweep: `retention.engagement_working_days` (N<30 → N; 0 + past end → 0; never a live unit).
- **Approvals (run-3 F22 F23 F29 F30):** dates only canonical YYYY-MM-DD; console approve of what someone
  else saved needs `--expect-digest`; under require-separate-approver root writes `run-approval-digest`
  and preflight/load_engagement refuse another approval; a built agent a package now owns isn't removable.
- **Audit trail (run-3 F13 F34 F37 F40 F59 F60):** anonymous junk-key failures are one authz_log row per
  minute (`attempts`); grant mint/spend/refusal and failed re-proofs are logged (`_log_grant`); delete
  writes+fsyncs the tombstone before commit; rename/delete refuse while the vault is locked; rename moves
  sign-in state in one transaction first; a run's audit.log is `chattr +a` from every start.
- **Forged records (run-3 F15 F18 F19 F61 N11):** model findings pass `agent_runtime.contain_findings`
  (headings demoted to ###, open fence closed) and a report's records `run_report._line` (one inert
  line, no `**` or `](`, always after a label, in a cell or in code; the run's own `**Status:**` stands
  above them); team entries render one line each, member_ended from a
  fixed text; root's text views print run-written fields through `cli_text.inert`; journal text goes
  through session_runner `_j`; memory suggestions with Cf/Co/Cn/Cc characters are refused (`has_invisible`).
- **Run limits (run-3 F12 F17 F32 F53):** caps are per RUN: `_FollowupGuard` (Claude: turns + usage-priced
  spend) and engine_openai `_session_*` hold follow-ups to what is left; an early SIGUSR1 handler makes an
  interrupt before the model a stop recorded "interrupted"; the OpenAI tool batch yields per call;
  root's `run-programs` marker + `_stop_tightened_runs` stop runs a program-list/catalog change tightens.
- **What a run records (run 4, F14 F16 F42 F54 F59 F60 F62):** a command is in the ledger before it starts
  (`tool_registry._started`), so one cut off by a stop is in the report. `contain_findings` turns every white
  space a reader knows into a plain one before it looks for headings and fences; both readers accept only a
  space or tab after `#` and tables of at most 50 columns. A subagent records nothing about another's hosts,
  and no agent lowers what another recorded. A full device table (1,024) gives up silent addresses first and
  counts the rest (`left_out`: told to the agent, said in the report). Known trouble is listed a machine at a
  time (`_trouble_lines`), a cut list says so, and what no finding names is on the device's page.
- **Programs, sites and providers (run 4, F01 F09 F18 F33 F36 F43 F44 F57 F58 F61 F73 F74 F76 F77 N04):** a
  program's output is cut at `MAX_OUTPUT_BYTES`, and it runs in a process group (or a `sandbox.Halt`) that ends with
  the call. A request has its report row before it is sent (`_sent`). Instructions are redacted where a session is
  opened (`redact_prompt`; scope entries stay), text before any cut. `run-terms`, `run-programs` and pnet.conf say
  what a live run started with; a change it lacks stops it. fetch_external takes names only, never into the
  engagement's networks, and an address nobody offered has at most 200 characters. A provider's words are cut
  (`MAX_SAID`) before any pattern sees them.
- **What one run can do to the next, or to its team (run 4, F20 F31 F66 F69-F71):** a fresh start clears how far the
  slot had read; root locks files of its own (`fsutil.root_lock`), never one a run can open; of a member's channel
  file the newest 500 posts are read; ids a person's click names are whole digests; a run's text reaches a terminal
  through `inert` or `inert_doc`.
- **What is kept, and where (run 4, F10 F11 F19 F56 F79 F80):** each run notes its engagement's data terms
  (`run-data-terms`); the sweep holds it to them after another engagement is saved, visits every
  `org/*/instances` on disk, and clears an ended run's conversation, loot and console logs with the rest.
  Removing a run, a built agent or a team archives the audit record first, in `org/archive/<agent>/`
  (`retention.remove_runs`; all or nothing). While data moves into or out of the vault every write waits
  (`_not_while_moving`), whatever vault.conf says, and one that landed meanwhile stops the move.
- **How a run ends (run 4, F12 F13 F17 F63-F65 F67 F68 F84):** signals are ignored once the conversation is over
  (`_no_more_signals`); nothing printed can end a run; an interrupt while subagents work is "interrupted". A
  question to the operator pauses the clock only while no subagent works. A subagent's closing message comes
  back with every line behind `| `, without `NOTES_MARK`; one step limit holds over its closing question too.
- **Subagents (2026-12-22, `subagents.py`):** more model sessions inside the run's own process, so the unit,
  the kernel fence, the account and the engagement are the run's. `recon_runner._equip_subagent` builds each
  one's tools with `scope_ceiling` = the targets the main agent named, after `CIDRScope.narrow` against the
  run's own (never wider); its contract has run_scan, read_scan, record_device and record_finding, nothing
  else. The kernel fence stays the run's: a subagent's narrower scope is held by the command check (a host
  NAME an unchecked program resolves is bounded by the fence alone). One budget for all: `Meter` counts every
  session's spend and stops whoever crosses it (a reply already in flight still bills); an unpriced model is
  held by steps, time and `MAX_TOTAL`. A subagent's closing message reaches the main agent as information,
  headings contained. `stop-subagent` is a root-written marker. Never in a team run.
- **Web search (2026-12-23, `provider_search.py`):** the run's AI provider's own search, one separate request per
  search through the relay with the run's key; the agent never holds the provider's tool, so the allow-list,
  the cap (20), the ledger and the scope marks are Agenti's. The helper that searches has no other tool and
  sees nothing of the run. OpenAI answers from its index only (`external_web_access` off). Exclusions go out as
  blocked domains, `target_only` as allowed ones, and results are filtered again here. The query passes
  `redaction.redact`. The spend goes to the run's one `Meter` (`run_meter.py`).
- **A catalog program's own rules (2026-12-22):** `tool_catalog.ProgramRule` carries its program; the validator
  applies it to that program's commands only. Turned into plain text it applies to all (refuses more).
- **Run-written text and files (run-3 F21 F41 F55 F63-F67):** report/help/team-report patterns are linear,
  report lines cut at 8,000 before the URL pattern; reports/audit lines never fail on a lone surrogate
  (`write_report_text`, `_fallback_report`); ledgers, channel lines and history rows are untrusted
  (`fsutil.safe_number`, `state._display_safe`, per-slot try in dashboard/history); a model regex runs
  only in `fsutil.grep_fd`'s child (fd passed, env empty, killed) off the event loop; `open_regular`.
- **Release expiry + archive (run-3 F45 F49 F50):** apt Release Valid-Until 90 d (`repo.sh refresh`, check
  warns <45 d, refuses expired/none); the per-run archive streams every file in full minus transcripts,
  and an entry it cannot archive exactly (link, FIFO, run-made hard link, changed size) keeps the folder.
- **Vault moves + walkers (run-3 F62 F69 N10 N14):** vault ops flock; `/run/agenti-vault.moving` makes
  agenti_data_ready false while data copies (runs re-checked after); copies re-apply +a, deletes clear
  it and are checked (vault, postrm); runs' TMPDIR = slot/.tmp (emptied each start); `slot_read.walk_fd`
  opens each folder O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK from its parent fd (no os.fwalk).
- **Engagement hosts in research (run-3 F47 F48 F51 F54):** `fetch_external`/`web_search` refuse engagement hosts: every entry of the
  approved record AND a pending change, unnarrowed (`engagement_entries`, run 3 F47); research refuses
  any address in the cidr exclusions (`pin_host(deny_networks=)`, F48); hosts pass
  `scope_domain.canonical_host` (ASCII LDH or IP) everywhere, connection included (F54); root's
  `run-engagement` marker stops a domain run when a new exclusion lies outside what it loaded (F51).
- **Unlocked programs (UX pass, 2026-12-17; CLAUDE.md invariant 3, carve-out C):** a BUILT recon
  agent may list any installed program (`tool_catalog.installed_programs`: never BLOCKED_PROGRAMS or
  `never_in_this_catalog`, by name or resolved path) and `manifest.unchecked` (programs with no
  `recon_programs` table are always in it). `recon_runner._vet_unchecked` refuses the field on a
  shipped manifest (enum stays recon-only). `check_shell_command(unchecked=)` skips the option table
  but keeps the allow-list, the no-shell/denied patterns, no path, a length cap and a scope check of
  every IP in every argument (the kernel fence holds regardless). `_run_unchecked` re-resolves the
  program, refuses a blocked resolved name and runs it via `sandbox.run` with profile `recon` (tmpfs
  root, ro /usr + /etc, `/etc/agenti` tmpfs-hidden, empty env, own PID namespace so the harness's
  /proc/<pid>/environ and its provider key are out of reach, seccomp, rlimits, network on); actions
  are recorded `options_checked: false` and the report lists them. The unit gets CAP_SYS_ADMIN
  (bounding only) via `agent_builder.capabilities_for`. Gate: `run_coverage.required_capability` =
  `exploit` ("Intrusive testing allowed") for such agents: precheck refuses, and turning it off stops
  them. Preflight probes the `recon` sandbox.
- **The private network of unlocked programs (2026-12-17, user's decision):** raw access in the
  host's network would bypass the cgroup IP fence (AF_PACKET writes below it; audit run 2), so
  `_run_unchecked` runs them on the run's own network (`private_net.py`, root, made last in
  `prepare_run_fences`, removed by the unit's `ExecStopPost=+nsenter --mount=/proc/1/ns/mnt -- … teardown` (a `+` hook keeps the unit's mount namespace but not its PID one) and the retention sweep):
  a user namespace OWNED BY agenti-run (made by setpriv+unshare as the run account, maps written by
  root, `setgroups deny`) holding a network namespace, both pinned by bind mounts in
  `/run/agenti-pnet/<sha256(unit)[:10]>/` (root:agenti-run 0750; every run unit's template hides
  `/run/agenti-pnet` with a tmpfs, `pnet.conf` binds back its own folder only); one veth
  `agp<id>` (198.18.x.1/30 host, .2 inside, IPv6 off both ends). Root's nftables table
  `inet agenti_pnet_<id>` on the host end: drop non-IPv4, a source other than .2, a destination
  outside the run's fence networks; nothing from the cable to the host (input); only
  established/related back in; masquerade out. A packet's construction inside is irrelevant: the
  only way out is the cable. Forwarding: switched on only if off, with guard table
  `inet agenti_pnet_guard` dropping every forward not via `agp*`; the last teardown restores it, and the
  settings the kernel moves with it (accept_redirects, each interface's forwarding: kept in `.forwarding`).
  The same scope stands a second time in tc filters on the cable (`cable_filter`): a firewall reload flushes
  nftables, not those (run 4, F49); the next sweep loads the rules again. The cable goes before its rules, and
  a unit systemd says nothing about is running (F50).
  A firewall with a forward drop policy (Docker; iptables-legacy too) is reported by
  `run_coverage` precheck and `setup` before a start. In the run, `sandbox.run(private_net=)`
  prepends `nsenter --preserve-credentials --user= --net=` (user namespace first: the run account
  owns it, so it may then join the network), and bwrap keeps those namespaces (no `--unshare-user`/
  `--unshare-net`), drops every capability but CAP_NET_RAW (meaningful only inside), and loads the
  seccomp variant allowing AF_NETLINK + AF_PACKET only (`sandbox_seccomp.build(raw_net=True)`);
  `/etc/resolv.conf` naming no server (no name service; a refusing 127.0.0.1 made `nmap` without `-n` spin forever). The unit gets `RestrictAddressFamilies=AF_PACKET`
  (no capability: a packet socket in the host network still needs CAP_NET_RAW there) and
  `IPAddressAllow=<inside>/32`: while an unchecked program runs, `tool_registry._keep_awake` sends an
  empty UDP datagram to the inside address's port 9 every 0.5 s, because libpcap (masscan) waits in
  poll() for a packet before noticing its own end, and a silent private network hung masscan until
  the wall clock (found in the first live run; one packet released it). Missing
  network = refusal (tool, preflight probe `ip route` through it). Proven live 2026-12-17:
  masscan and nmap -sS found the lab target's ports; a SYN to 192.0.2.1 and a forged source were
  counted as dropped and never seen on the real NIC (tcpdump). `agenti verify` runs
  `private_net.py selftest` (a pretend run, nothing sent; checks and leaves nothing).
- **Unlocking the vault from the browser (user's decision, 2026-12-22, replacing "never exposed"):**
  the web tier may turn the vault on and unlock it; lock, disable and passphrase changes stay at the
  terminal. `POST /admin/vault/unlock` (iam:manage) spends a fresh `vault-unlock` grant (no grace),
  the passphrase goes request body → stdin of the bridge → stdin of `vault.sh unlock
  --passphrase-stdin` (its own systemd job, so the mount is the host's) → stdin of cryptsetup: never
  an argument, a file or a log line. Wrong ones (cryptsetup exit 2 → exit 3 → code
  `vault-passphrase`) are counted in `/run/agenti-vault.tries`, under the vault's lock: 5 in 15 min
  and this path refuses before asking cryptsetup (code `vault-tries`); the terminal is never limited.
  An open but unmounted container is still checked (`--test-passphrase`). Each attempt is logged:
  `VAULT_UNLOCK | by=… | via=api | rc=…`. What remains: whoever controls the web tier can capture a
  passphrase typed there (already true of enable). `/auth/me` says `vault_locked`, so every page
  shows the banner to everyone signed in; only an admin gets the button, and root re-checks.
- **nmap's scripts** (`recon_programs.NSE_SCRIPTS`): a fixed list of read-only ones (nmap calls all "safe" but
  http-enum and ssl-enum-ciphers, for their many requests, and http-server-header, a version probe). Some ask a
  service whether it has a famous hole (smb-vuln-ms17-010, ssl-poodle, …). http-enum also asks for a few files
  through known holes and says which answered. Never on it: realvnc-auth-bypass (gets in), or anything that
  logs in, guesses, writes, runs or crashes.
- **What enum may do** (owner, 2026-12-25; audit run 4, F08/F46/F51-F53): test whether a known hole is there, also
  when the answer is something the target should not show (sslscan's Heartbleed test, nikto's `springboot` and
  `optionsbleed`, GetNPUsers' and GetUserSPNs' hashes, which stay in the scan file). Never change, delete or run
  anything: `nikto_recon.CHANGES` drops nikto's tests that would, and `recon_programs._content` holds the path,
  query, headers and user agent a model writes to `PAYLOAD` and `CHANGES`; only curl may send a query; gobuster
  takes no list with attack strings (`_lists_attacks`). A plain GET that changes something without saying so in
  its address cannot be recognised.
- **Exploit approvals** (`action_approvals.py`; audit run 4, F15/F34): the run writes the request, so nothing in it is
  taken at its word. Root and the runner compute `options_hash` from the module and options; a request whose hash does
  not fit, whose id appears twice or that nobody waits for any more (`WAIT_S`) cannot be decided. The page and the
  terminal show the module and every option, hidden characters written out (`Agenti.visible`), beside the run's own
  summary; the decision names the hash of what was shown. A failed coverage check approves nothing.
- **A blocked-argument rule** is matched against the command as typed and as the program receives it (F72). With a
  program's option checks off the shipped rules are no barrier: they cannot name every spelling.
  `known-exploited.json` (CISA's list, CC0) is read locally; what it tells an agent never repeats a banner.
  Agenti's own notes on a scan are a separate item of the tool's answer (OpenAI's models get a developer
  message), so text a target sends, even a copy of the mark, stays output.
- **Recon-only switches** (added by `recon_programs`, never chosen by the model): netexec
  `--no-write-check`; nmap `-n --unprivileged`; nikto (`nikto_recon.py`, run 3 F02) a fixed plugin list
  and classes, plus a config written into the scan's folder (`Program.prepare`) skipping every installed
  test that sends a body, non-GET, payload or macro; unreadable db = no nikto.
- **First-run setup:** `setup.html` answers direct browsers only (`_setup_reachable`: no proxy headers
  or cross-site requests) and asks for the setup code (`agenti setup-code`; hash in runtime.db, 20
  tries, 24 h, one use; never printed by postinst) → authd `setup_begin` grant → `admin
  setup-first-admin` → enrollment link; `setup-done` latches once an admin can sign in (setup never
  reopens). Org API key: `admin/api-key`.
- **Team channel:** `teams/<team>.d/`: root-only `channel.jsonl` + one `member-<agent>.jsonl` per member
  (+a). A run sees the folder ro and its own file rw; readers merge them, the author comes from the FILE
  (N02). Kickoff on every start with each member's job and target; `team_message(to=)`,
  `propose_complete`; a member that ended is excused from the vote. SSE stream for the team page.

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
- **trafficmon parsers sandboxed (run-3 design item 7.1):** only tcpdump runs in the unit; tshark,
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
  connections, 5 s header wait, LimitNOFILE; `keystore.paired_local_key`; doubly prefixed models refused.
- **Web request deadlines (run-3 N01):** the web tier sends its wait + 5 s as `deadline` (1-1800, default
  300) and api_bridge execs the CLI under `timeout --kill-after=5` (the whole process group); after its
  own timeout cli_bridge waits at most `KILL_GRACE_S` for the pipes; `model_registry.list_models` caps the
  whole exchange (2 x timeout), not one read.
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
  (headings demoted to ###, open fence closed); team entries render one line each, member_ended from a
  fixed text; root's text views print run-written fields through `cli_text.inert`; journal text goes
  through session_runner `_j`; memory suggestions with Cf/Co/Cn/Cc characters are refused (`has_invisible`).
- **Run limits (run-3 F12 F17 F32 F53):** caps are per RUN: `_FollowupGuard` (Claude: turns + usage-priced
  spend) and engine_openai `_session_*` hold follow-ups to what is left; an early SIGUSR1 handler makes an
  interrupt before the model a stop recorded "interrupted"; the OpenAI tool batch yields per call;
  root's `run-programs` marker + `_stop_tightened_runs` stop runs a program-list/catalog change tightens.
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
  `inet agenti_pnet_guard` dropping every forward not via `agp*`; the last teardown restores it.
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
- **Model price list (2026-12-22, user's decisions: signed daily list, off by default, unpriced models
  still run):** a run's dollar budget is only as good as its prices, so a forged list (prices too low)
  would let runs overspend; it never grants access. `price_list.py` (root, `agenti admin prices
  --update`, `agenti-prices.timer` daily) makes NO request unless root set the platform policy
  `price-update` on (the API reads the state and may ask for a check, never set the policy). It GETs
  `model-prices.signed` from agenti-foss/model-prices' "current" release: HTTPS only, also after
  redirects; at most 1 MB; 20 s. Accepted only if its Ed25519 signature matches the shipped
  `price-list.pub` (`openssl pkeyutl -verify -rawin`), it follows the list rules
  (`model_registry.price_list_problems`, the same as the publisher's `tools/prices.py`: known
  providers, model-id shape, prices 0-10000, cached <= input), and its `serial` is not below the kept
  one (no replay of an old signed list). Kept in `/var/lib/agenti/prices/` (root 0755, files 0644:
  runs and the API read it); readers (`model_registry._read_list`) take it only as a regular file,
  O_NOFOLLOW, owned by root (or the reading account, in tests) and writable by nobody else, and
  merge it with the shipped list model by model, the newer `as_of` winning. A failed or refused
  download changes nothing. The signing key's private half is the publisher repo's Actions secret
  (+ an offline copy); the publisher signs only `main`, and a person merges every price change.

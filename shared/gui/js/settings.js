// settings.js — the Settings page: Account, Security (password, 2FA,
// passkeys), Appearance (theme + mode), and — for an admin — Agents,
// AI providers, Engagement, Users and Platform (policies, the vault, API key
// encryption, the passkey domain wizard).
//
// Self-service: POST /auth/password, POST /auth/mfa/enrol/start,
// POST /auth/mfa/enrol/confirm, the /auth/webauthn/* routes.
//
// Admin routes: GET/POST /admin/users…, GET /admin/bindings,
// GET /admin/policy, GET/POST /engagement (+ /approve), GET/POST
// /context/org, the /admin/agent-* control-center routes and the
// /admin/agent-builder/* ones. One organization, one list of users, two
// roles (operator, admin).
//
// Granting a role, renaming, deleting or re-enabling a user all go through
// the SAME re-authenticated, single-use action grant (Agenti.requireApproval
// — password and a 2FA code, or a passkey), never a bare permission check.
// Granting admin only succeeds when the approver already holds it.
//
// THE DASHBOARD COLUMN. Runs are private to the user
// who launched them; an admin's only way to see someone else's is their
// "Dashboard" button here, which opens an exact copy of their landing page
// (dashboard.html?user=…&embed=1) in a pop-up. Who may open whose is the
// server's ladder (iam.dashboard_access): an admin -> any non-admin;
// everyone -> themselves.
//
// SECTIONS AND WHO SEES THEM. One list of sections shown as tabs (phone) or
// a sidebar (desktop). A tab is shown only when the caller holds what the
// routes behind it require, so an operator gets Account / Security /
// Appearance and nothing that would only 403. The active section lives in
// the URL fragment (#security …); ?mfa=required lands on Security.
//
// FILES. This file holds the tabs, Account, Security and Appearance. Each admin
// section is its own file, loaded before this one: settings-agents.js,
// settings-engagement.js, settings-platform.js (also AI providers) and
// settings-users.js. Each sets AgentiSettings.<name>, a function this file
// calls once with what the sections share (`ctx`, at the end).

document.addEventListener("DOMContentLoaded", async function () {
  renderNav("settings");   // also adds the glyphs to the page's labeled buttons (applyIcons)
  const esc = Agenti.esc;
  // A textarea's non-empty lines, trimmed (scope lists, model lists, …).
  const linesOf = (id) => document.getElementById(id).value.split("\n").map((x) => x.trim()).filter(Boolean);

  // ---------- sections ----------
  const TABS = [
    { id: "account", label: "Account", icon: "user" },
    { id: "security", label: "Security", icon: "shield" },
    { id: "appearance", label: "Appearance", icon: "palette" },
    { id: "agents", label: "Agents", icon: "tools", note: "admin" },
    { id: "providers", label: "AI providers", icon: "cpu", note: "admin" },
    { id: "engagement", label: "Engagement", icon: "shield", note: "admin" },
    { id: "users", label: "Users", icon: "users", note: "admin" },
    { id: "platform", label: "Platform", icon: "sliders", note: "admin" },
  ];
  const tabs = document.getElementById("settings-tabs");
  TABS.forEach((t) => {
    const b = tabs.querySelector(`[data-pane="${t.id}"]`);
    if (!b) return;
    b.innerHTML = `${Agenti.icon(t.icon)}<span>${esc(t.label)}</span>${t.note ? `<span class="tab-note">${esc(t.note)}</span>` : ""}`;
    b.id = `tab-${t.id}`;
    b.setAttribute("aria-controls", `pane-${t.id}`);
  });
  const paneOf = (id) => document.getElementById(`pane-${id}`);
  // Each admin section reads its data the first time its tab is shown
  // (ctx.onPane, below), so landing on Account asks for nothing it won't show.
  const paneLoaders = new Map();
  let shownPane = "";
  const paneLoads = [];
  function loadPane(id) {
    const fns = paneLoaders.get(id) || [];
    paneLoaders.delete(id);
    fns.forEach((fn) => paneLoads.push(Promise.resolve(fn())));
  }
  function visibleTab(id) {
    const b = tabs.querySelector(`[data-pane="${id}"]`);
    return b && !b.hidden;
  }
  function showPane(id, { push } = {}) {
    if (!visibleTab(id)) id = "account";
    TABS.forEach((t) => {
      const b = tabs.querySelector(`[data-pane="${t.id}"]`);
      const on = t.id === id;
      if (b) { b.classList.toggle("active", on); b.setAttribute("aria-selected", on ? "true" : "false"); }
      const p = paneOf(t.id);
      if (p) p.hidden = !on;
    });
    shownPane = id;
    loadPane(id);
    if (push !== false) {
      const want = id === "account" ? "" : `#${id}`;
      if (location.hash !== want) {
        history.replaceState(null, "", location.pathname + location.search + want);
      }
    }
    const b = tabs.querySelector(`[data-pane="${id}"]`);
    if (b && b.scrollIntoView) b.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
  function paneFromHash() {
    const h = location.hash.replace(/^#/, "");
    return TABS.some((t) => t.id === h) ? h : "account";
  }
  tabs.addEventListener("click", (e) => {
    const b = e.target.closest("[data-pane]");
    if (b) showPane(b.dataset.pane);
  });
  window.addEventListener("hashchange", () => showPane(paneFromHash(), { push: false }));
  // Arrow keys move between tabs, the way a native tab strip does.
  tabs.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const visible = TABS.filter((t) => visibleTab(t.id)).map((t) => t.id);
    const cur = visible.indexOf(paneFromHash());
    const next = visible[(cur + (e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : visible.length - 1)) % visible.length];
    showPane(next);
    tabs.querySelector(`[data-pane="${next}"]`).focus();
    e.preventDefault();
  });

  const mfaParam = new URLSearchParams(location.search).get("mfa") === "required";
  showPane(mfaParam && !location.hash ? "security" : paneFromHash(), { push: false });

  // ---------- Hidden messages ("Don't show again", api.js) ----------
  (async () => {
    const panel = document.getElementById("hidden-messages-panel");
    const n = await Agenti.hiddenBannerCount();
    if (!n) return;
    panel.hidden = false;
    document.getElementById("hidden-messages-count").textContent =
      `${n} message${n === 1 ? "" : "s"} hidden with “Don't show again”.`;
    document.getElementById("hidden-messages-btn").addEventListener("click", async () => {
      await Agenti.showHiddenBanners();
      document.getElementById("hidden-messages-count").textContent =
        "They'll show again where they apply.";
      document.getElementById("hidden-messages-btn").hidden = true;
    });
  })();

  // ---------- Appearance ----------
  // Theme cards from theme.js's catalog, each painting both modes from
  // its swatch in its own heading face, and a System / Light / Dark switch.
  // Applied instantly (the whole page re-skins in place) and remembered per
  // browser; every other wired control (the nav toggle) follows via
  // AgentiTheme.onChange.
  const T = window.AgentiTheme;
  const cards = document.getElementById("theme-cards");
  const modeSeg = document.getElementById("mode-seg");
  const modeHint = document.getElementById("mode-hint");
  const MODE_LABEL = { system: ["monitor", "System"], light: ["sun", "Light"], dark: ["moon", "Dark"] };
  function preview(sw, font, pixel) {
    return `<div class="theme-preview${pixel ? " pixel" : ""}" style="--p-bg:${sw.bg};--p-panel:${sw.panel};--p-text:${sw.text};--p-dim:${sw.dim};--p-accent:${sw.accent};--p-border:${sw.border};--p-font:${font}">
      <div class="p-bar"><i></i><b></b></div>
      <div class="p-card"><div class="p-title">Agenti</div><div class="p-line"></div><div class="p-line short"></div><div class="p-btn">Run</div></div>
    </div>`;
  }
  function paintThemes() {
    const current = T.skin();
    cards.innerHTML = Object.entries(T.SKINS).map(([id, s]) => `
      <button type="button" class="theme-card${id === current ? " active" : ""}" role="radio" aria-checked="${id === current}" data-skin-choice="${esc(id)}">
        <div class="theme-previews">${preview(s.swatch.light, s.display, id !== "original")}${preview(s.swatch.dark, s.display, id !== "original")}</div>
        <div class="theme-card-body">
          <span class="check">${Agenti.icon("check", 13)}</span>
          <span><span class="theme-name">${esc(s.label)}</span><div class="theme-blurb">${esc(s.blurb)}</div></span>
        </div>
      </button>`).join("");
    modeSeg.querySelectorAll("[data-mode]").forEach((b) => {
      const [ic, label] = MODE_LABEL[b.dataset.mode];
      b.innerHTML = `${Agenti.icon(ic)}<span>${label}</span>`;
      const on = T.mode() === b.dataset.mode;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    modeHint.textContent = T.mode() === "system"
      ? `Following your system, which is ${T.resolvedMode()} right now.`
      : `Always ${T.mode()}, whatever your system is set to.`;
  }
  cards.addEventListener("click", (e) => {
    // Not [data-skin]: in Arcade, <html> has it, and a click between the
    // cards would match it.
    const b = e.target.closest("[data-skin-choice]");
    if (b) T.setSkin(b.dataset.skinChoice);
  });
  modeSeg.addEventListener("click", (e) => {
    const b = e.target.closest("[data-mode]");
    if (b) T.setMode(b.dataset.mode);
  });
  T.onChange(paintThemes);
  paintThemes();

  // ---------- who am I ----------
  const kv = document.getElementById("account-kv");
  let me;
  try {
    me = await Agenti.me();
  } catch (err) {
    kv.innerHTML = `<dt>Error</dt><dd>${esc(Agenti.errorText(err))}</dd>`;
    return;
  }
  // Read for gating the admin sections below; not shown as a list. What a
  // person sees here is their ROLE — the one word the permission list was
  // standing in for.
  const perms = me.permissions || [];
  kv.innerHTML = `
    <dt>User</dt><dd>${esc(me.user)}</dd>
    <dt>Role</dt><dd>${me.role ? esc(Agenti.roleLabel(me.role)) : '<span class="muted">none — ask an admin for access</span>'}</dd>`;

  // ---------- which sections this caller gets ----------
  const canManage = perms.includes("iam:manage");
  const canReadIam = perms.includes("iam:read") || canManage;
  const canEditEngagement = perms.includes("engagement:manage");
  const canApproveEngagement = perms.includes("engagement:approve");
  const showEngagementBtn = canEditEngagement || canApproveEngagement;
  // Agents, Users and Platform: admins (and readers, view only).
  tabs.querySelector('[data-pane="agents"]').hidden = !canReadIam;
  tabs.querySelector('[data-pane="providers"]').hidden = !canManage;
  tabs.querySelector('[data-pane="engagement"]').hidden = !showEngagementBtn;
  tabs.querySelector('[data-pane="users"]').hidden = !canReadIam;
  tabs.querySelector('[data-pane="platform"]').hidden = !canReadIam;
  // A fragment naming a section this caller cannot see falls back to Account.
  showPane(paneFromHash(), { push: false });

  // The require-2fa policy (rbac.MFA_SETUP_ALLOWED_PATHS): this session may
  // only enroll until it has. Every other panel on this page would 403, so
  // say why once, at the top, and put the person in front of the form.
  const mfaRequired = !!me.mfa_setup_required || mfaParam;
  if (mfaRequired) {
    Agenti.banner(document.getElementById("mfa-required-banner"), "err",
      "Two-factor authentication is required for your account and is not set up yet. " +
      "Until it is, this account can do nothing else — set it up under Security with your password and an authenticator app.");
    showPane("security");
  }

  // ---------- password change ----------
  // Like 2FA set-up: only a "Change password"
  // button until you've confirmed it's you in the ONE popup
  // (Agenti.requireApproval). That re-authentication mints a single-use,
  // two-minute grant server-side (`self password-start`); then the box
  // appears, filled with a generated password (password-gen.js), and saving
  // spends the grant. A too-short or unchanged password is refused without
  // spending it, so it can be fixed in place.
  // After a change that ends every session: say so, then go to the login page.
  const signOutSoon = () => setTimeout(() => { Agenti.clearAuth(); location.href = "login.html"; }, 1600);
  const pwForm = document.getElementById("password-form");
  const pwBanner = document.getElementById("pw-banner");
  const pwStartPanel = document.getElementById("pw-start-panel");
  const pwStartBtn = document.getElementById("pw-start-btn");
  document.getElementById("pw-username").value = me.user || "";
  const pwGen = AgentiPassword.attach(document.getElementById("pw-new"));
  let pwGrant = null, pwTimer = null;
  function closePasswordForm() {
    clearTimeout(pwTimer);
    pwGrant = null;
    pwGen.hide();
    pwForm.hidden = true;
    pwStartPanel.hidden = false;
  }
  pwStartBtn.addEventListener("click", async () => {
    pwBanner.className = "banner";
    const r = await Agenti.requireApproval({
      title: "Change password",
      description: "Confirm it's you, then choose your new password.",
      submit: (creds) => Agenti.post("auth/password/start", Agenti.selfCreds(creds, "current")),
    });
    if (!r) return; // canceled — nothing changed
    pwGrant = r.grant;
    pwGen.regenerate();
    pwStartPanel.hidden = true;
    pwForm.hidden = false;
    pwForm.querySelector("button[type=submit]").focus();
    clearTimeout(pwTimer);
    pwTimer = setTimeout(() => {
      closePasswordForm();
      Agenti.banner(pwBanner, "warn", "For your security, that closed after 2 minutes. Press Change password to start again.");
    }, Math.max(10, (r.expires_in || 120) - 2) * 1000);
  });
  document.getElementById("pw-cancel-btn").addEventListener("click", () => {
    pwBanner.className = "banner";
    closePasswordForm();
    pwStartBtn.focus();
  });
  pwForm.addEventListener("submit", async function (e) {
    e.preventDefault();
    pwBanner.className = "banner";
    const problem = pwGen.check();
    if (problem) { Agenti.banner(pwBanner, "err", problem); return; }
    if (!pwGrant) { closePasswordForm(); return; }
    const btn = pwForm.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      await Agenti.post("auth/password", { new: pwGen.value, grant: pwGrant });
      clearTimeout(pwTimer);
      await pwGen.saved(me.user);
      Agenti.banner(pwBanner, "ok", "Password changed. Signing you out — log back in with the new one.");
      signOutSoon();
    } catch (err) {
      const msg = String((err && err.message) || err);
      // A spent or expired grant can't be retried: back to the button.
      if (err && err.code === "grant-invalid") {
        closePasswordForm();
        Agenti.banner(pwBanner, "err", "That confirmation has expired. Press Change password to confirm it's you again.");
      } else {
        Agenti.banner(pwBanner, "err", msg);
      }
    } finally {
      btn.disabled = false;
    }
  });

  // ---------- 2FA enroll/re-enroll ----------
  // Re-authentication (current password + a current code from the OLD
  // factor, if any) happens ONCE, in the universal popup, at "start" — it
  // mints a single-use grant server-side (iam.mint_action_grant) that
  // "confirm" consumes instead of asking again. That's not just tidier: a
  // SECOND reauthenticate_self call with the SAME old code would fail its
  // own replay check (the code is already spent), which is exactly the
  // class of bug already found and fixed once for WebAuthn registration.
  const mfaBanner = document.getElementById("mfa-banner");
  const mfaStatus = document.getElementById("mfa-status");
  const mfaStartPanel = document.getElementById("mfa-start-panel");
  const mfaOldCodeHint = document.getElementById("mfa-old-code-hint");
  const mfaConfirmPanel = document.getElementById("mfa-confirm-panel");
  const mfaRecoveryPanel = document.getElementById("mfa-recovery-panel");
  mfaStatus.textContent = me.totp_enrolled
    ? "Enabled."
    : "Not set up yet — you need an authenticator app.";
  mfaOldCodeHint.hidden = !me.totp_enrolled;
  if (mfaRequired) {
    document.getElementById("mfa-start-btn").focus();
    mfaStartPanel.scrollIntoView({ block: "center" });
  }

  document.getElementById("mfa-start-btn").addEventListener("click", async () => {
    mfaBanner.className = "banner";
    const r = await Agenti.requireApproval({
      title: me.totp_enrolled ? "Replace two-factor authentication" : "Set up two-factor authentication",
      description: me.totp_enrolled
        ? "Confirm your password and a current code from the device you're replacing."
        : "Confirm your password to generate a new 2FA secret.",
      submit: (creds) => Agenti.post("auth/mfa/enrol/start", Agenti.selfCreds(creds, "current")),
    });
    if (!r) return; // canceled
    Agenti.showCopyable(document.getElementById("mfa-secret"), r.secret, "Copy secret");
    const qrHost = document.getElementById("mfa-qr");
    qrHost.innerHTML = "";
    const qr = Agenti.qrCode(r.qr_modules, "QR code for your authenticator app");
    if (qr) qrHost.appendChild(qr);
    mfaConfirmPanel.dataset.secret = r.secret;
    mfaConfirmPanel.dataset.grant = r.grant;
    mfaStartPanel.hidden = true;
    mfaConfirmPanel.hidden = false;
    mfaRecoveryPanel.hidden = true;
  });

  // The candidate secret, its QR code and the single-use grant leave the page
  // as soon as they are no longer needed (cancelled or confirmed).
  function forgetMfaCandidate() {
    delete mfaConfirmPanel.dataset.secret;
    delete mfaConfirmPanel.dataset.grant;
    const secretEl = document.getElementById("mfa-secret");
    secretEl.replaceChildren();
    secretEl.parentElement.querySelectorAll("button.copy-btn").forEach((b) => b.remove());   // holds the text
    document.getElementById("mfa-qr").replaceChildren();
    document.getElementById("mfa-code").value = "";
  }

  document.getElementById("mfa-cancel-btn").addEventListener("click", () => {
    mfaConfirmPanel.hidden = true;
    mfaStartPanel.hidden = false;
    forgetMfaCandidate();
  });

  document.getElementById("mfa-confirm-btn").addEventListener("click", async () => {
    mfaBanner.className = "banner";
    const body = {
      grant: mfaConfirmPanel.dataset.grant,
      secret: mfaConfirmPanel.dataset.secret,
      code: document.getElementById("mfa-code").value.trim(),
    };
    try {
      const r = await Agenti.post("auth/mfa/enrol/confirm", body);
      mfaConfirmPanel.hidden = true;
      forgetMfaCandidate();
      mfaRecoveryPanel.hidden = false;
      const codes = (r.recovery_codes || []).join("\n");
      Agenti.showCopyable(document.getElementById("mfa-recovery-codes"), codes, "Copy recovery codes");
      mfaStatus.textContent = "Enabled. You've been signed out everywhere — sign in again with your new code.";
      // Enrolling lifts the require-2fa confinement on the next request; the
      // rest of the page can be used again, so tell them so.
      const req = document.getElementById("mfa-required-banner");
      if (req.classList.contains("show")) {
        Agenti.banner(req, "ok", "Two-factor authentication is set up. Save the recovery codes below, then sign in again — enrolling a new factor signs out every session, this one included.");
      }
    } catch (err) {
      // Most likely cause of a failure here: the grant from "start" expired
      // (2 minutes) before this was submitted — the message says so and
      // names the fix (start over), rather than reading as a mystery.
      Agenti.banner(mfaBanner, "err", Agenti.errorText(err));
    }
  });

  // ---------- passkeys ----------
  // Registration is a real WebAuthn ceremony (Agenti.webauthnCreate — see
  // api.js), gated by the SAME current-password(+2FA)-first discipline as
  // password change / TOTP enrollment above — collected by the universal
  // popup, not fields on this page: reauthenticate_self runs inside
  // agenti-authd's op_webauthn_register_begin, so a hijacked session cookie
  // cannot silently add a persistent login method. Removal opens the same
  // popup fresh per row, rather than reusing one set of embedded fields.
  const passkeyBanner = document.getElementById("passkey-banner");
  const passkeyList = document.getElementById("passkey-list");
  const passkeyEmpty = document.getElementById("passkey-empty");
  const passkeyName = document.getElementById("passkey-name");

  // The whole section exists only where passkeys can work: turned on, a
  // domain set, and this tab open at that domain.
  const passkeysHere = await Agenti.passkeysUsable();
  document.getElementById("passkeys-panel").hidden = !passkeysHere;

  function passkeyRowHtml(p) {
    const when = p.last_used_at ? `last used ${Agenti.when(p.last_used_at)}` : "never used yet";
    return `<div class="list-row field-row" style="margin-bottom:0;">
      <span class="list-icon">${Agenti.icon("fingerprint")}</span>
      <div class="list-main">
        <div class="list-title">${esc(p.name || "(unnamed device)")}</div>
        <div class="list-sub">added ${Agenti.when(p.created_at)} · ${esc(when)}</div>
      </div>
      <div class="list-actions">
        <button type="button" class="btn btn-sm btn-ghost" data-remove-passkey="${esc(p.credential_id)}" title="Remove this passkey">${Agenti.icon("trash", 14)}<span class="btn-label">Remove</span></button>
      </div>
    </div>`;
  }

  async function loadPasskeys() {
    try {
      const rows = await Agenti.get("auth/webauthn/passkeys");
      passkeyList.innerHTML = rows.map(passkeyRowHtml).join("");
      passkeyList.hidden = rows.length === 0;
      passkeyEmpty.hidden = rows.length > 0;
      passkeyList.querySelectorAll("[data-remove-passkey]").forEach((b) => {
        b.addEventListener("click", () => removePasskey(b.dataset.removePasskey));
      });
    } catch (err) {
      Agenti.banner(passkeyBanner, "err", Agenti.errorText(err));
    }
  }
  const passkeysLoading = passkeysHere ? loadPasskeys() : Promise.resolve();   // awaited at the end

  async function removePasskey(credentialId) {
    passkeyBanner.className = "banner";
    const r = await Agenti.requireApproval({
      title: "Remove passkey",
      description: "Confirm it's you to remove this passkey.",
      submit: (creds) => Agenti.post(`auth/webauthn/passkeys/${encodeURIComponent(credentialId)}/remove`,
        Agenti.selfCreds(creds, "current")),
    });
    if (!r) return; // canceled
    // Removing a passkey signs the account out everywhere (a session opened
    // with a lost passkey must not outlive it), this one included.
    Agenti.banner(passkeyBanner, "ok", "Passkey removed. Signing you out everywhere — sign in again.");
    signOutSoon();
  }

  const passkeyAddBtn = document.getElementById("passkey-add-btn");
  passkeyAddBtn.addEventListener("click", async () => {
    passkeyBanner.className = "banner";
    // (The panel shows only where passkeysUsable() passed, so no origin check here.)
    const name = passkeyName.value.trim();
    passkeyAddBtn.disabled = true;
    try {
      const r = await Agenti.requireApproval({
        title: "Add a passkey",
        description: "Confirm it's you to start adding a new passkey.",
        submit: async (creds) => {
          const options = await Agenti.post("auth/webauthn/register/start", Agenti.selfCreds(creds));
          let credential;
          try {
            credential = await Agenti.webauthnCreate(options);
          } catch (ceremonyErr) {
            throw new Error(Agenti.passkeyCanceled(ceremonyErr) ? "Passkey setup was canceled." : Agenti.errorText(ceremonyErr));
          }
          // finish deliberately does NOT re-send password/totp — the
          // server no longer asks for them here (see authd.py's
          // op_webauthn_register_finish docstring): sending the same
          // code twice used to trip its own replay defense on the
          // second use, meaning any account with 2FA enrolled could
          // never finish adding a passkey at all.
          return Agenti.post("auth/webauthn/register/finish", { name, credential });
        },
      });
      if (!r) return; // canceled
      // A new factor signs the account out everywhere, this browser included
      // (audit run 3, F36), as enrolling an authenticator app does.
      Agenti.banner(passkeyBanner, "ok", "Passkey added. Signing you out everywhere — sign in again with it.");
      passkeyName.value = "";
      signOutSoon();
    } finally {
      passkeyAddBtn.disabled = false;
    }
  });

  // An admin section's read: now if its tab is the one shown, else the first
  // time it is. Each loads independently, so the slowest (the control center)
  // never holds up another.
  function onPane(pane, fn) {
    if (!paneLoaders.has(pane)) paneLoaders.set(pane, []);
    paneLoaders.get(pane).push(fn);
    if (pane === shownPane) loadPane(pane);
  }
  // One GET /dashboard shared by the vault, key-encryption and provider cards;
  // `fresh` after a change re-reads it.
  const dashboard = (fresh) => Agenti.memo("dashboard", { fresh: !!fresh });

  // Runs a change takes cover or programs from are stopped by the server (audit
  // run 1, F04; run 3, F53); say which, so the admin is never surprised by a run
  // that ended.
  function stoppedNote(r) {
    const s = (r && r.runs_stopped) || [];
    if (!s.length) return "";
    return ` Stopped ${s.length} run${s.length === 1 ? "" : "s"} the change affects (each wrote a partial report): `
      + s.map((x) => `${x.agent} ${x.slot} — ${x.reason}`).join("; ") + ".";
  }

  // The admin sections, each in its own file (settings-<name>.js), in this order.
  const ctx = { esc, linesOf, me, canManage, canReadIam, canEditEngagement, canApproveEngagement,
    showEngagementBtn, onPane, dashboard, stoppedNote };
  for (const section of ["agents", "engagement", "platform", "users"]) window.AgentiSettings[section](ctx);

  await Promise.allSettled([...paneLoads, passkeysLoading]);
});

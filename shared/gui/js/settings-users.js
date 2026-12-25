// settings-users.js — Settings → Users: the list, access (grant, remove), password and 2FA resets,
// rename, disable, delete, new users, and the "<name>'s dashboard" pop-up. One section of the Settings page:
// settings.js calls it once, with what the sections share (`ctx`).

window.AgentiSettings = window.AgentiSettings || {};
AgentiSettings.users = function (ctx) {
  const { esc, me, canManage, canReadIam, onPane } = ctx;

  // ---------- a fixed-window pager over an already-fetched array ----------
  // Client-side only: the backend routes this page calls (list-users) return their full result set every time, unfiltered by page —
  // this caps how much of that gets painted into the DOM at once, which is
  // what actually costs time for an organization with hundreds of accounts.
  function makePager(containerEl, { onChange }) {
    let page = 1;
    let size = 25;
    let total = 0;
    function pageCount() { return size === Infinity ? 1 : Math.max(1, Math.ceil(total / size)); }
    function clamp() { const p = pageCount(); if (page > p) page = p; if (page < 1) page = 1; }
    return {
      setTotal(t) { total = t; clamp(); },
      reset() { page = 1; },
      slice(items) { clamp(); return size === Infinity ? items : items.slice((page - 1) * size, page * size); },
      render() {
        clamp();
        const pages = pageCount();
        const start = total === 0 ? 0 : (size === Infinity ? 1 : (page - 1) * size + 1);
        const end = size === Infinity ? total : Math.min(total, page * size);
        containerEl.innerHTML = total === 0 ? "" : `
          <div class="pager-size">
            <label>Show
              <select class="pager-size-select">
                ${[25, 50, 100].map((n) => `<option value="${n}"${n === size ? " selected" : ""}>${n}</option>`).join("")}
                <option value="all"${size === Infinity ? " selected" : ""}>All</option>
              </select>
            </label>
          </div>
          <div class="pager-info">${start}–${end} of ${total}</div>
          <div class="pager-nav">
            <button type="button" class="btn btn-sm pager-prev"${page <= 1 ? " disabled" : ""}>Prev</button>
            <span class="pager-page">Page ${page} of ${pages}</span>
            <button type="button" class="btn btn-sm pager-next"${page >= pages ? " disabled" : ""}>Next</button>
          </div>`;
        if (total === 0) return;
        containerEl.querySelector(".pager-size-select").addEventListener("change", (e) => {
          size = e.target.value === "all" ? Infinity : parseInt(e.target.value, 10);
          page = 1;
          onChange();
        });
        containerEl.querySelector(".pager-prev").addEventListener("click", () => { page -= 1; onChange(); });
        containerEl.querySelector(".pager-next").addEventListener("click", () => { page += 1; onChange(); });
      },
    };
  }

  // ---------- Users (admin) ----------
  if (canReadIam) {
    const panel = document.getElementById("users-panel");
    panel.hidden = false;
    const tbody = document.getElementById("users-tbody");
    const usersBanner = document.getElementById("users-banner");
    const WEB_ROLES = ["operator", "admin"];
    const roleLabel = Agenti.roleLabel;
    const userUrl = (name, action) => `admin/users/${encodeURIComponent(name)}/${action}`;
    const describeAccess = (role) => `${roleLabel(role)} access for the whole organization`;

    // The table's Role cell is read-only plain text: just the role word(s).
    // Removing access only happens from inside the Grant dialog.
    function roleText(name) {
      const mine = userBindings(name);
      if (!mine.length) return `<span class="muted">none</span>`;
      return esc(mine.map((b) => `${b.effect === "deny" ? "DENY " : ""}${roleLabel(b.role)}`).join(", "));
    }

    const usersPager = makePager(document.getElementById("users-pager"), { onChange: renderUsersRows });
    let usersCache = [];
    let bindingsCache = [];
    // A user's bindings to the web roles (in bindingsCache order), and whether one grants `role`.
    const userBindings = (name) => bindingsCache.filter((b) => b.subject_kind === "user" && b.subject === name
      && WEB_ROLES.includes(b.role));
    const hasRole = (name, role) => userBindings(name).some((b) => b.effect === "allow" && b.role === role);
    // Status is a plain dot, the word rides the title tooltip along with the
    // password/2FA set-up state.
    function statusTitle(r) {
      if (!r.active) return "Disabled";
      if (r.kind === "service") return "Active (service account)";
      if (!r.has_password) return "Active — no password set yet (one-time link pending)";
      if (r.totp_required && !r.has_totp) return "Active — 2FA required by policy, not yet set up";
      return "Active";
    }
    // The Dashboard button, drawn only where the server's ladder
    // (iam.dashboard_access) would let this caller open it: an admin opens
    // anyone's but another admin's, never their own (that's the landing
    // page). The server checks again regardless.
    function canOpenDashboard(r) {
      return canManage && r.name !== me.user && !hasRole(r.name, "admin");
    }
    function renderUsersRows() {
      const rows = usersPager.slice(usersCache);
      // Slim rows: rename is a faint pencil by the
      // name, disable/re-enable a faint glyph by the status dot, and only
      // access and delete stay on the right. No boxes round the icons.
      const glyph = (data, name, title, icon, extra = "") =>
        `<button type="button" class="row-glyph${extra}" data-${data}="${esc(name)}" title="${esc(title)}" aria-label="${esc(title)}">${Agenti.icon(icon, 15)}</button>`;
      tbody.innerHTML = rows.map((r) => {
        const others = canManage && r.name !== me.user;
        const status = esc(statusTitle(r));
        return `
          <tr>
            <td class="name-cell"><span class="u-name">${esc(r.name)}</span>${others ? glyph("rename", r.name, `Rename ${r.name}…`, "edit", " soft") : ""}</td>
            <td>${esc(r.kind)}</td>
            <td class="status-cell"><span class="status-dot ${r.active ? "ok" : "err"}" title="${status}"><span class="sr-only">${status}</span></span>${others
              ? (r.active ? glyph("disable", r.name, `Disable ${r.name}…`, "lock", " soft")
                          : glyph("enable", r.name, `Re-enable ${r.name}…`, "check", " soft")) : ""}</td>
            <td class="access-cell">${roleText(r.name)}</td>
            <td class="dashboard-cell">${canOpenDashboard(r) ? `<button type="button" class="row-glyph dash" data-dashboard="${esc(r.name)}" title="Open ${esc(r.name)}'s dashboard" aria-label="Open ${esc(r.name)}'s dashboard">${Agenti.icon("dashboard", 15)}<span class="lbl-full">View dashboard</span></button>` : ""}</td>
            <td class="actions"><div class="actions-wrap">${canManage && r.active ? `${glyph("grant", r.name, `Access and security for ${r.name}…`, "key", " accent")}${!r.has_password || r.reenrol ? glyph("relink", r.name, `New set-up link for ${r.name}`, "link") : ""}` : ""}${others ? glyph("delete", r.name, `Permanently delete ${r.name}…`, "trash", " danger") : ""}</div></td>
          </tr>`;
      }).join("") || `<tr><td colspan="6" class="muted">No users.</td></tr>`;
      usersPager.render();
    }

    async function paintUsers() {
      if (!tbody.querySelector("tr")) tbody.innerHTML = `<tr><td colspan="6" class="muted">Loading…</td></tr>`;
      try {
        const [rows, bindings] = await Promise.all([Agenti.get("admin/users"), Agenti.get("admin/bindings")]);
        bindingsCache = bindings || [];
        usersCache = (rows || []).slice().sort((a, b) => a.name.localeCompare(b.name));
        usersPager.setTotal(usersCache.length);
        renderUsersRows();
      } catch (err) {
        tbody.innerHTML = `<tr><td colspan="6"><p class="hint warn">${esc(Agenti.errorText(err))}</p></td></tr>`;
        document.getElementById("users-pager").innerHTML = "";
      }
    }
    onPane("users", paintUsers);

    // ----- "<name>'s dashboard" pop-up -----
    // An exact copy of that user's landing page: dashboard.html itself, in
    // embed mode, scoped to them (?user=). Every page reached from it keeps
    // ?user=&embed=1, so the admin stays inside the pop-up and inside what
    // the server lets them do there.
    const udDialog = document.getElementById("user-dashboard-dialog");
    const udFrame = document.getElementById("ud-frame");
    tbody.addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-dashboard]");
      if (!btn) return;
      const name = btn.dataset.dashboard;
      document.getElementById("ud-title").textContent = `${name}'s dashboard`;
      udFrame.title = `${name}'s dashboard`;
      udFrame.src = `dashboard.html?user=${encodeURIComponent(name)}&embed=1`;
      udDialog.showModal();
    });
    // Closing unloads the page, which ends its live streams.
    udDialog.addEventListener("close", () => { udFrame.src = "about:blank"; });

    // ----- the grant dialog -----
    const dlg = document.getElementById("grant-dialog");
    const grantForm = document.getElementById("grant-form");
    const grantBanner = document.getElementById("grant-banner");
    const grantWho = document.getElementById("grant-who");
    const grantCurrentField = document.getElementById("grant-current-field");
    const grantCurrentList = document.getElementById("grant-current-list");
    // The shared role picker — ONE template (settings.html's
    // #access-section-template), cloned into the Grant dialog and the New
    // User dialog, so the two pickers are structurally identical markup, not
    // two hand-copied lookalikes.
    function mountAccessSection(mountEl) {
      const tpl = document.getElementById("access-section-template");
      mountEl.innerHTML = "";
      mountEl.appendChild(tpl.content.cloneNode(true));
      const root = mountEl;
      return {
        root,
        getRole: () => root.querySelector('input[name="role"]:checked').value,
        setRole: (role) => {
          const r = root.querySelector(`input[name="role"][value="${role}"]`)
            || root.querySelector('input[name="role"][value="operator"]');
          r.checked = true;
        },
      };
    }
    const grantEls = mountAccessSection(document.querySelector("#grant-form [data-access-mount]"));

    // The ONLY place access can be removed from. Removing admin is a role
    // change like granting it: the approval popup (password + 2FA or a
    // passkey), since a grant-free demotion let one admin credential open
    // another admin's private dashboard (audit run 3, F33). Operator is the
    // floor: there is nothing below it to remove.
    function renderGrantCurrent(name) {
      const mine = userBindings(name);
      grantCurrentField.hidden = !mine.length;
      grantCurrentList.innerHTML = mine.map((b) => {
        // Your own admin binding is the one thing this dialog must not let you
        // take away: there would be nobody left signed in to give it back
        // from here (the server refuses it too).
        const own = name === me.user && b.role === "admin";
        const removable = b.effect === "allow" && b.role === "admin" && !own;
        return `<div class="field-row" style="align-items:center; gap:8px; margin:0;">
          <span class="chip chip-locked" style="flex:1 1 auto; margin:0;">${esc(`${b.effect === "deny" ? "DENY " : ""}${roleLabel(b.role)}`)}</span>
          ${removable ? `<button type="button" class="btn btn-sm btn-danger" data-remove-current='${esc(JSON.stringify({ name, role: b.role }))}'>Remove</button>`
            : own ? `<span class="hint" style="margin:0;">your own access — another admin can change it</span>` : ""}
        </div>`;
      }).join("");
    }
    grantCurrentList.addEventListener("click", async (e) => {
      const target = e.target.closest("[data-remove-current]");
      if (!target) return;
      const b = JSON.parse(target.dataset.removeCurrent);
      grantBanner.className = "banner";
      target.disabled = true;
      try {
        const r = await Agenti.approvePost(userUrl(b.name, "access"), { role: "operator" }, {
          title: `Remove ${roleLabel(b.role)} from '${b.name}'`,
          description: `'${b.name}' becomes an operator on their next request.`,
        });
        if (!r) return; // canceled
        await paintUsers();
        renderGrantCurrent(b.name);
      } catch (err) {
        Agenti.banner(grantBanner, "err", Agenti.errorText(err));
      } finally {
        target.disabled = false;
      }
    });
    // Password/MFA reset for a DIFFERENT user — admin only, through
    // /admin/users/... Two independent actions, per their own explicit ask
    // ("I want the resetting password job and resetting MFA job to be
    // separate tasks") — resetting one never touches the other, and each
    // mints its own approval grant.
    const resetPasswordField = document.getElementById("reset-password-field");
    const resetMfaField = document.getElementById("reset-mfa-field");
    const resetBanner = document.getElementById("reset-banner");
    const resetPasswordDirectBtn = document.getElementById("reset-password-direct-btn");
    const resetPasswordLinkBtn = document.getElementById("reset-password-link-btn");
    const resetPasswordDirectForm = document.getElementById("reset-password-direct-form");
    const resetPasswordValue = document.getElementById("reset-password-value");
    const resetPasswordDirectConfirm = document.getElementById("reset-password-direct-confirm");
    const resetPasswordDirectCancel = document.getElementById("reset-password-direct-cancel");
    const resetPasswordLinkResult = document.getElementById("reset-password-link-result");
    const resetPasswordLinkValue = document.getElementById("reset-password-link-value");
    const resetMfaBtn = document.getElementById("reset-mfa-btn");

    function resetPasswordWithApproval(name, mode, newPassword) {
      return Agenti.approvePost(userUrl(name, "reset-password"), { mode, new_password: mode === "direct" ? newPassword : undefined }, {
        title: mode === "link" ? "Send password reset link" : "Reset password",
        description: mode === "link"
          ? `Generate a one-time password reset link for '${name}', valid 24h. `
            + `You never see the password they choose.`
          : `Set a new password for '${name}' directly. They are signed out `
            + `everywhere immediately.`,
      });
    }

    // A generated password, ready to copy and hand over (password-gen.js).
    // Not offered to the admin's own password manager: it isn't theirs.
    const resetPwGen = AgentiPassword.attach(resetPasswordValue);
    resetPasswordDirectBtn.addEventListener("click", () => {
      resetBanner.className = "banner";
      resetPasswordLinkResult.hidden = true;
      resetPwGen.regenerate();
      resetPasswordDirectForm.hidden = false;
    });
    resetPasswordDirectCancel.addEventListener("click", () => {
      resetPasswordDirectForm.hidden = true;
    });
    resetPasswordDirectConfirm.addEventListener("click", async () => {
      const name = grantForm.dataset.name;
      const value = resetPwGen.value;
      resetBanner.className = "banner";
      const problem = resetPwGen.check();
      if (problem) {
        Agenti.banner(resetBanner, "err", problem);
        return;
      }
      resetPasswordDirectConfirm.disabled = true;
      try {
        const r = await resetPasswordWithApproval(name, "direct", value);
        if (!r) return; // canceled
        resetPasswordDirectForm.hidden = true;
        Agenti.banner(resetBanner, "ok", `Password reset for '${r.user}' (approved by `
          + `${r.approved_by}); ${r.sessions_revoked} session(s) revoked.`);
      } finally {
        resetPasswordDirectConfirm.disabled = false;
      }
    });
    resetPasswordLinkBtn.addEventListener("click", async () => {
      const name = grantForm.dataset.name;
      resetBanner.className = "banner";
      resetPasswordDirectForm.hidden = true;
      resetPasswordLinkBtn.disabled = true;
      try {
        const r = await resetPasswordWithApproval(name, "link");
        if (!r) return; // canceled
        Agenti.showCopyable(resetPasswordLinkValue, Agenti.linkUrl("reset-password.html", r.reset_token), "Copy link");
        resetPasswordLinkResult.hidden = false;
      } finally {
        resetPasswordLinkBtn.disabled = false;
      }
    });
    resetMfaBtn.addEventListener("click", async () => {
      const name = grantForm.dataset.name;
      document.getElementById("reset-mfa-link-result").hidden = true;
      if (!(await Agenti.ask({ title: `Reset MFA for '${name}'?`, ok: "Reset MFA", danger: true,
        body: "Every authenticator app and passkey on the account stops working immediately." }))) return;
      resetBanner.className = "banner";
      resetMfaBtn.disabled = true;
      try {
        const r = await Agenti.approvePost(userUrl(name, "reset-mfa"), {}, {
          title: "Reset two-factor authentication",
          description: `Clear every authenticator app and passkey for '${name}'. If 2FA is `
            + `required for them, you get a one-time link to send them to set it up again.`,
        });
        if (!r) return; // canceled
        Agenti.banner(resetBanner, "ok", `2FA reset for '${r.user}' (approved by `
          + `${r.approved_by}); ${r.passkeys_removed} passkey(s) removed.`);
        // Required 2FA comes back only through this one-time link (F11).
        if (r.enrolment_token) {
          Agenti.showCopyable(document.getElementById("reset-mfa-link-value"),
            Agenti.linkUrl("enrol.html", r.enrolment_token), "Copy link");
          document.getElementById("reset-mfa-link-result").hidden = false;
        }
      } finally {
        resetMfaBtn.disabled = false;
      }
    });

    // Pre-selects the target's current BEST role — highest authority first.
    const ROLE_PRIORITY = ["admin", "operator"];
    async function openGrant(name, presetRole) {
      grantWho.textContent = name;
      grantForm.dataset.name = name;
      grantBanner.className = "banner";
      resetBanner.className = "banner";
      resetPasswordDirectForm.hidden = true;
      resetPasswordLinkResult.hidden = true;
      document.getElementById("reset-mfa-link-result").hidden = true;
      resetPasswordValue.value = "";
      resetPasswordField.hidden = !canManage;
      resetMfaField.hidden = !canManage;
      const resetSection = document.getElementById("reset-section");
      resetSection.hidden = !canManage;
      resetSection.open = false;
      renderGrantCurrent(name);
      grantEls.setRole(ROLE_PRIORITY.find((r) => hasRole(name, r)) || presetRole || "operator");
      dlg.showModal();
    }
    // "Save access": grants the chosen role. Granting is a real,
    // re-authenticated action (the one approval popup, every time); a role
    // already held is simply left alone.
    grantForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      grantBanner.className = "banner";
      const name = grantForm.dataset.name;
      const role = grantEls.getRole();
      if (hasRole(name, role)) {
        Agenti.banner(grantBanner, "ok", `${name} already has ${roleLabel(role)} access.`);
        return;
      }
      const btn = document.getElementById("grant-submit");
      btn.disabled = true;
      try {
        // The one approval popup, every time (api.js requireApproval).
        const r = await Agenti.approvePost(userUrl(name, "access"), { role }, {
          title: "Grant access",
          description: `Grant ${describeAccess(role)} to '${name}'.`,
        });
        if (!r) { Agenti.banner(grantBanner, "err", "Canceled — nothing was saved."); return; }
        dlg.close();
        Agenti.banner(usersBanner, "ok", `${name} now has ${describeAccess(role)}.`);
        await paintUsers();
      } catch (err) {
        Agenti.banner(grantBanner, "err", Agenti.errorText(err));
      } finally {
        btn.disabled = false;
      }
    });

    tbody.addEventListener("click", async (e) => {
      const target = e.target.closest("button");
      if (!target) return;
      const disableName = target.dataset.disable;
      const relinkName = target.dataset.relink;
      const grantName = target.dataset.grant;
      const renameName = target.dataset.rename;
      const deleteName = target.dataset.delete;
      const enableName = target.dataset.enable;
      usersBanner.className = "banner";
      if (enableName) {
        const r = await Agenti.approvePost(userUrl(enableName, "enable"), {}, {
          title: "Re-enable user",
          description: `Re-enable '${enableName}'. They can sign in again and get back whatever `
            + `access the account kept, so this needs your password and a 2FA code (or a passkey).`,
        });
        if (!r) return; // canceled
        Agenti.banner(usersBanner, "ok", `'${r.user}' can sign in again (approved by ${r.approved_by}).`);
        await paintUsers();
      } else if (grantName) {
        openGrant(grantName);
      } else if (renameName) {
        openRenameUser(renameName);
      } else if (deleteName) {
        // Rename and delete re-point or destroy an identity every audit and
        // run-history record refers to, so authd always requires the password too.
        const r = await Agenti.approvePost(userUrl(deleteName, "delete"), {}, {
          title: "Delete user",
          description: `Permanently delete '${deleteName}'. This cannot be undone — every `
            + `credential, permission and API key is destroyed. Their name stays on `
            + `past reports, run history and audit logs, marked (deleted).`,
          confirmText: "DELETE",
        });
        if (!r) return; // canceled
        Agenti.banner(usersBanner, "ok", `'${r.name}' was permanently deleted (approved by ${r.approved_by}).`);
        await paintUsers();
      } else if (disableName) {
        const r = await Agenti.approvePost(userUrl(disableName, "disable"), {}, {
          title: "Disable user",
          description: `Disable '${disableName}'. They are signed out at once and cannot sign in `
            + `until an admin re-enables the account (the check mark by their status dot).`,
        });
        if (!r) return; // canceled
        Agenti.banner(usersBanner, "ok", `'${disableName}' is disabled (approved by ${r.approved_by}).`);
        await paintUsers();
      } else if (relinkName) {
        const waiting = (usersCache.find((u) => u.name === relinkName) || {}).reenrol;
        const r = await Agenti.approvePost(userUrl(relinkName, "enrolment-link"), {}, {
          title: "New set-up link",
          description: waiting
            ? `Make a new link for '${relinkName}' to set 2FA up again. It asks for their password.`
            : `Make a new link for '${relinkName}'. Whoever opens it sets the account's password, so `
              + `send it only to them.`,
        });
        if (r) {
          showEnrolmentLink(relinkName, r.enrolment_token, waiting
            ? `New one-time link for '${relinkName}' to set 2FA up again (it asks for their password, and any older link stops working). Valid 48h:`
            : `New one-time set-up link for '${relinkName}'. Send it to them — it lets them set their own password (and 2FA) and expires in 48h. Any older link stops working:`);
        }
      }
    });

    // ----- the Rename user dialog -----
    const renameUserDlg = document.getElementById("user-rename-dialog");
    const renameUserForm = document.getElementById("user-rename-form");
    const renameUserInput = document.getElementById("user-rename-name");
    const renameUserBanner = document.getElementById("user-rename-banner");
    let renameUserTarget = null;
    function openRenameUser(name) {
      renameUserTarget = name;
      renameUserBanner.className = "banner";
      document.getElementById("user-rename-who").textContent = name;
      renameUserInput.value = name;
      renameUserDlg.showModal();
      renameUserInput.select();
    }
    renameUserForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const oldName = renameUserTarget;
      const newName = renameUserInput.value.trim().toLowerCase();
      if (!newName || newName === oldName) { renameUserDlg.close(); return; }
      if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(newName)) {
        Agenti.banner(renameUserBanner, "err", "Names are lowercase letters, digits, '-' or '_', starting with a letter or digit, max 64 characters.");
        return;
      }
      renameUserDlg.close();
      const r = await Agenti.approvePost(userUrl(oldName, "rename"), { new_name: newName }, {
        title: "Rename user",
        description: `Rename '${oldName}' to '${newName}' — every permission, API key `
          + `and passkey moves with it. Their session ends; they'll need to sign in `
          + `again as '${newName}'.`,
      });
      if (!r) return; // canceled
      // Their own API key moves with them; if it could not, it was removed.
      const keyNote = (r.user_key || "").startsWith("removed") ? ` Their own API key was ${r.user_key}.` : "";
      Agenti.banner(usersBanner, keyNote ? "warn" : "ok", `'${r.old}' is now '${r.new}' (approved by ${r.approved_by}).${keyNote}`);
      await paintUsers();
    });

    const linkPanel = document.getElementById("new-user-link-panel");
    const linkCode = document.getElementById("new-user-link");
    function showEnrolmentLink(name, token, lead) {
      const url = Agenti.linkUrl("enrol.html", token);
      document.getElementById("new-user-link-lead").textContent = lead;
      Agenti.showCopyable(linkCode, url, "Copy link");
      linkPanel.hidden = false;
      linkPanel.scrollIntoView({ block: "nearest" });
    }

    // ----- the New user dialog -----
    const newUserOpenBtn = document.getElementById("new-user-open-btn");
    if (canManage) {
      const newUserDlg = document.getElementById("new-user-dialog");
      const newUserForm = document.getElementById("add-user-form");
      const newUserBanner = document.getElementById("new-user-banner");
      const newUserName = document.getElementById("new-user-name");
      const newUserKind = document.getElementById("new-user-kind");
      const newUserEls = mountAccessSection(document.querySelector("#add-user-form [data-access-mount]"));

      newUserOpenBtn.addEventListener("click", () => {
        newUserBanner.className = "banner";
        newUserForm.reset();
        newUserEls.setRole("operator");
        newUserDlg.showModal();
        newUserName.focus();
      });

      newUserForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        newUserBanner.className = "banner";
        linkPanel.hidden = true;
        const name = newUserName.value.trim();
        const kind = newUserKind.value;
        const role = newUserEls.getRole();
        const btn = document.getElementById("new-user-submit");
        btn.disabled = true;
        try {
          // Creating an account is an admin action like any other: the wizard
          // ends with the re-authentication popup, every time, and one
          // approval covers the account AND its role. Nothing
          // is created until it passes.
          const r = await Agenti.approvePost("admin/users", { name, kind, role, no_link: kind === "service" }, {
            title: "Create user",
            description: `Create ${kind === "service" ? "the service account" : "the account"} `
              + `'${name}' with ${describeAccess(role)}. Confirm it's you to finish.`,
          });
          if (!r) return;     // canceled: nothing was created; the wizard stays open
          newUserDlg.close();
          await paintUsers();
          if (r.enrolment_token) {
            showEnrolmentLink(name, r.enrolment_token,
              `Account created with ${describeAccess(role)}. Send this ONE-TIME link to them — it lets them set their own password and 2FA, and expires in 48h:`);
          } else {
            Agenti.banner(usersBanner, "ok", `Service account '${name}' created with ${describeAccess(role)}. Issue it an API key on the host: sudo agenti admin issue-key --user ${name}`);
          }
        } catch (err) {
          Agenti.banner(newUserBanner, "err", Agenti.errorText(err));
        } finally {
          btn.disabled = false;
        }
      });
    } else {
      newUserOpenBtn.hidden = true;
    }
  }
};

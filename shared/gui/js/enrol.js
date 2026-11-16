// No auth on this page by design — see shared/api/main.py's comment on
// GET/POST /enrol/{token}. The token itself is the proof; it is
// single-use and expires (iam.ENROLMENT_TOKEN_TTL_S), so this page's
// whole job is to spend it exactly once, checking first so a stale link
// says so plainly instead of failing opaquely on submit.
//
// 2FA: GET /enrol/{token} says whether the
// require-2fa policy applies to this account and hands over a CANDIDATE
// secret (nothing is stored — the same two-step shape as Settings' own
// enrol/confirm). The server only commits it when the code typed here
// was generated from it, so a mistyped secret or a wrong clock can never
// leave the account enrolled in a factor it cannot produce.
//
// The password box comes filled with a generated password (password-gen.js);
// the QR code is drawn here in the site's own style (Agenti.qrCode).
//
// After an admin's 2FA reset (info.reenrol, audit run 3 F11) the same link
// sets up 2FA again instead: it asks for the CURRENT password, which it
// never changes, and the authenticator is not optional.
document.addEventListener("DOMContentLoaded", async () => {
  const token = new URLSearchParams(location.search).get("token") || "";
  const title = document.getElementById("enrol-title");
  const sub = document.getElementById("enrol-sub");
  const banner = document.getElementById("enrol-banner");
  const form = document.getElementById("enrol-form");
  const done = document.getElementById("enrol-done");
  const skipWrap = document.getElementById("enrol-skip-wrap");
  const skip = document.getElementById("enrol-skip");
  const codeInput = document.getElementById("enrol-totp-code");
  // Step 2 of first-run setup (setup.html): the same enrollment, then sign
  // in and come back to setup.html for the optional steps.
  const setup = new URLSearchParams(location.search).get("setup") === "1";
  if (setup) {
    document.getElementById("enrol-progress").hidden = false;
    document.querySelector(".login-card").classList.add("setup-card");
    document.getElementById("enrol-signin").href = "login.html?next=setup.html";
    document.getElementById("enrol-signin").textContent = "Sign in to finish";
  }

  if (!token) {
    sub.textContent = "This link is missing its token.";
    Agenti.banner(banner, "err", "Ask whoever invited you for a fresh link.");
    return;
  }

  let info;
  try {
    info = await Agenti.get(`enrol/${encodeURIComponent(token)}`, { noRedirect: true });
  } catch (err) {
    if (err.status === 429) {
      sub.textContent = "Too many tries from this address.";
      Agenti.banner(banner, "err", "Wait a few minutes, then open the link again.");
    } else {
      sub.textContent = "This link is invalid or has expired.";
      Agenti.banner(banner, "err", "Ask an admin to send you a new one — links are valid for 48 hours and work once.");
    }
    return;
  }

  const reenrol = !!info.reenrol;
  const pwInput = document.getElementById("enrol-password");
  document.getElementById("enrol-username").value = info.user;
  let pw;
  if (reenrol) {
    title.textContent = `Set up 2FA again, ${info.user}`;
    sub.textContent = "An admin reset your two-factor authentication. Confirm your password, then add an authenticator app.";
    document.getElementById("enrol-pw-heading").textContent = "1. Your current password";
    document.querySelector('label[for="enrol-password"]').textContent = "Current password";
    pwInput.name = "password";
    pwInput.autocomplete = "current-password";
    pw = {
      check: () => (pwInput.value ? "" : "Enter your current password — this link keeps it and only sets up 2FA again."),
      get value() { return pwInput.value; },
      saved: async () => {},
    };
  } else {
    title.textContent = `Welcome, ${info.user}`;
    sub.textContent = setup ? "Set up Agenti" : "Set up your account";
    pw = AgentiPassword.attach(pwInput);
  }
  form.hidden = false;

  // The second factor: mandatory under the policy, offered otherwise
  // (then the "Skip" box says so).
  const required = !!info.totp_required;
  const qr = Agenti.qrCode(info.qr_modules, "QR code for your authenticator app");
  if (qr) document.getElementById("enrol-qr").appendChild(qr);
  Agenti.showCopyable(document.getElementById("enrol-secret"), info.totp_secret || "", "Copy secret");
  codeInput.required = required;
  if (!required) {
    skipWrap.hidden = false;
    skip.addEventListener("change", () => {
      codeInput.disabled = skip.checked;
      if (skip.checked) codeInput.value = "";
    });
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    banner.className = "banner";
    const problem = pw.check();
    if (problem) { Agenti.banner(banner, "err", problem); return; }
    const code = codeInput.value.trim();
    const enrolling = !(skip.checked && !required);
    if (enrolling && !/^[0-9]{6}$/.test(code)) {
      Agenti.banner(banner, "err", required
        ? "Enter the 6-digit code from your authenticator app — 2FA is required for this account."
        : "Enter the 6-digit code from your authenticator app, or tick “Skip 2FA for now”.");
      return;
    }
    const body = { new: pw.value };
    if (enrolling) { body.totp_secret = info.totp_secret; body.totp_code = code; }
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      const r = await Agenti.post(`enrol/${encodeURIComponent(token)}`, body, { noRedirect: true });
      await pw.saved(info.user);
      form.hidden = true;
      if (reenrol) document.getElementById("enrol-done-msg").textContent = "2FA is set up again. Sign in with your password and a code from the new app.";
      done.hidden = false;
      if (setup) {
        const [, two, three] = document.querySelectorAll("#enrol-progress li");
        two.classList.add("done"); two.removeAttribute("aria-current");
        three.setAttribute("aria-current", "step");
      }
      if (r.recovery_codes && r.recovery_codes.length) {
        Agenti.showCopyable(document.getElementById("enrol-recovery-codes"), r.recovery_codes.join("\n"), "Copy recovery codes");
        document.getElementById("enrol-recovery").hidden = false;
      }
    } catch (err) {
      Agenti.banner(banner, "err", Agenti.errorText(err));
      btn.disabled = false;
    }
  });
});

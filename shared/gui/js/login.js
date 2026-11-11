// Two steps, two endpoints (main.py): POST /auth/login sets a session
// cookie and says whether a second factor is needed; if so, POST
// /auth/totp promotes it. The CSRF value comes back in the BODY of
// whichever call completes the login, and api.js keeps it for every
// later write.
document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("login-form");
  const bannerEl = document.getElementById("banner");
  const btn = document.getElementById("login-btn");
  const stepPw = document.getElementById("step-password");
  const stepTotp = document.getElementById("step-totp");
  let pendingTotp = false;

  const next = new URLSearchParams(location.search).get("next");
  const dest = next && /^[a-z]+\.html(\?.*)?$/.test(next) ? next : "dashboard.html";

  const passkeyBtn = document.getElementById("passkey-btn");
  const passkeyDivider = document.getElementById("passkey-divider");

  // Arriving here right after logging out deserves a word, not a blank form.
  if (new URLSearchParams(location.search).get("signedout") === "1") {
    Agenti.banner(bannerEl, "ok", "You've signed out.");
    history.replaceState(null, "", location.pathname);
  }

  // The second-factor field accepts a 6-digit code or a recovery code
  // ("xxxxx-xxxxx"). A recovery code has letters, which the numeric keypad
  // the field asks for by default cannot type — so this toggle swaps it.
  const totpInput = document.getElementById("totp");
  const recoveryBtn = document.getElementById("totp-recovery");
  let recoveryMode = false;
  recoveryBtn.addEventListener("click", () => {
    recoveryMode = !recoveryMode;
    totpInput.inputMode = recoveryMode ? "text" : "numeric";
    totpInput.placeholder = recoveryMode ? "xxxxx-xxxxx" : "";
    totpInput.value = "";
    document.getElementById("totp-label").textContent = recoveryMode ? "Recovery code" : "6-digit code";
    document.getElementById("totp-hint").textContent = recoveryMode
      ? "One of the recovery codes you saved when you set up 2FA. Each works once."
      : "Enter the current code from your authenticator app.";
    recoveryBtn.textContent = recoveryMode ? "Use the authenticator app instead" : "Lost your device? Use a recovery code";
    totpInput.focus();
  });

  // A fresh install: nobody can sign in until the first admin exists.
  Agenti.get("auth/setup-status", { noRedirect: true }).then((st) => {
    if (st && st.setup_needed) {
      if (st.reachable) { location.replace("setup.html"); return; }
      Agenti.banner(bannerEl, "warn",
        "Agenti isn't set up yet, and setup isn't offered through a tunnel or proxy. Open Agenti at its own address (agenti gui status on the machine shows it) and enter the setup code, or run sudo agenti setup there.");
    }
  }).catch(() => { /* an older server, or authd down: the form explains itself */ });

  // Offered only where passkeys can work: on, and this page open at the
  // passkey domain (by IP it can only fail). Otherwise it stays hidden.
  Agenti.passkeysUsable().then((ok) => {
    passkeyBtn.hidden = !ok;
    passkeyDivider.hidden = !ok;
  });

  passkeyBtn.addEventListener("click", async () => {
    bannerEl.className = "banner err";
    passkeyBtn.disabled = true;
    try {
      const options = await Agenti.post("auth/webauthn/login/start", {}, { noRedirect: true });
      const credential = await Agenti.webauthnGet(options);
      const resp = await Agenti.post("auth/webauthn/login/finish",
        { credential }, { noRedirect: true });
      done(resp);
    } catch (err) {
      // A canceled/timed-out ceremony (the person backed out of the
      // OS picker, or has no passkey for this site) is not an error
      // worth alarming over — the password form is right there.
      if (Agenti.passkeyCanceled(err)) {
        Agenti.banner(bannerEl, "err", "Passkey sign-in was canceled — use your password instead.");
      } else {
        Agenti.banner(bannerEl, "err", Agenti.errorText(err));
      }
    } finally {
      passkeyBtn.disabled = false;
    }
  });

  function done(resp) {
    Agenti.setCsrf(resp.csrf || "");
    Agenti.forgetClosedBanners();   // banners closed with ✕ come back at each sign-in
    if (resp.mfa_setup_required) {
      // The require-2fa policy: the session is real, but the API refuses
      // it everything except the enrollment routes until an authenticator
      // app is set up. Say so here, then go straight to that form.
      Agenti.banner(bannerEl, "ok",
        "Logged in. Two-factor authentication is required for this account " +
        "and is not set up yet — taking you to set it up now.");
      setTimeout(() => { location.href = "settings.html?mfa=required"; }, 1400);
      return;
    }
    if (resp.must_change_password) {
      Agenti.banner(bannerEl, "ok",
        "Logged in. Your password must be changed on the host before long: " +
        "sudo agenti admin user set-password " + resp.user);
      setTimeout(() => { location.href = dest; }, 2500);
      return;
    }
    location.href = dest;
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    stopCount();
    btn.disabled = true;
    bannerEl.className = "banner err";
    try {
      if (!pendingTotp) {
        // Names are lowercase by rule, so a capital typed on a phone is
        // never a different account — accept it rather than refuse it.
        const resp = await Agenti.post("auth/login", {
          user: document.getElementById("user").value.trim().toLowerCase(),
          password: document.getElementById("password").value,
        }, { noRedirect: true });
        if (resp.totp_required) {
          pendingTotp = true;
          stepPw.hidden = true;
          stepTotp.hidden = false;
          btn.textContent = "Verify code";
          document.getElementById("totp").focus();
        } else {
          done(resp);
        }
      } else {
        const code = Agenti.normaliseSecondFactor(totpInput.value);
        if (!code) {
          Agenti.banner(bannerEl, "err", recoveryMode
            ? "Enter one of your recovery codes (xxxxx-xxxxx)."
            : "Enter the 6-digit code from your authenticator app, or use a recovery code.");
          totpInput.focus();
          return;
        }
        const resp = await Agenti.post("auth/totp", { code }, { noRedirect: true });
        done(resp);
      }
    } catch (err) {
      if (pendingTotp && !recoveryMode && /already been used/i.test(Agenti.errorText(err))) {
        // One-use codes, kept on purpose: say when the next one comes and
        // sign in by itself once it is typed.
        waitForNextCode();
        return;
      }
      const msg = err.status === 429
        ? "Too many attempts — this account is temporarily locked. Try again later."
        : Agenti.errorText(err);
      Agenti.banner(bannerEl, "err", msg);
    } finally {
      btn.disabled = false;
    }
  });

  let stopCount = () => {}, autoSubmit = false;
  function waitForNextCode() {
    stopCount();
    autoSubmit = true;
    totpInput.value = "";
    totpInput.focus();
    Agenti.banner(bannerEl, "warn", "");
    stopCount = Agenti.codeWait(bannerEl, "you're signed in");
  }
  totpInput.addEventListener("input", () => {
    if (autoSubmit && /^[0-9]{6}$/.test(totpInput.value.trim())) {
      autoSubmit = false;
      stopCount();
      bannerEl.className = "banner err";
      form.requestSubmit();
    }
  });
});

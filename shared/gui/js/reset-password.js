// No auth on this page by design — the same "the token itself is the
// credential" shape as enrol.html, for the opposite case: an
// ALREADY-enrolled account whose admin minted a one-time reset link
// (iam.mint_password_reset_link). Single-use, short-lived
// (iam.PASSWORD_RESET_TOKEN_TTL_S), and touches ONLY the password —
// 2FA/passkeys are a deliberately separate admin action (reset MFA),
// never something this link can reach.
document.addEventListener("DOMContentLoaded", async () => {
  const token = new URLSearchParams(location.search).get("token") || "";
  const sub = document.getElementById("reset-sub");
  const banner = document.getElementById("reset-banner");
  const form = document.getElementById("reset-form");
  const done = document.getElementById("reset-done");

  if (!token) {
    sub.textContent = "This link is missing its token.";
    Agenti.banner(banner, "err", "Ask an admin for a fresh link.");
    return;
  }

  let info;
  try {
    info = await Agenti.get(`password-reset/${encodeURIComponent(token)}`, { noRedirect: true });
  } catch (err) {
    sub.textContent = "This link is invalid or has expired.";
    Agenti.banner(banner, "err", "Ask an admin to send you a new one — links are valid for 24 hours and work once.");
    return;
  }

  sub.textContent = `Welcome back, ${info.user}. Choose a new password.`;
  document.getElementById("reset-username").value = info.user;
  const pw = AgentiPassword.attach(document.getElementById("reset-password"));
  form.hidden = false;

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    banner.className = "banner";
    const problem = pw.check();
    if (problem) { Agenti.banner(banner, "err", problem); return; }
    const btn = form.querySelector("button[type=submit]");
    btn.disabled = true;
    try {
      await Agenti.post(`password-reset/${encodeURIComponent(token)}`,
        { new_password: pw.value }, { noRedirect: true });
      await pw.saved(info.user);
      form.hidden = true;
      done.hidden = false;
    } catch (err) {
      Agenti.banner(banner, "err", Agenti.errorText(err));
      btn.disabled = false;
    }
  });
});

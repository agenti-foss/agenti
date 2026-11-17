// The entry point: already logged in -> dashboard, otherwise -> login.
// /auth/me needs only a valid session (no permission), so it is the
// cheapest "am I logged in" question the API answers. It carries this
// browser's sign-in value like every request (audit run 3, N12; api.js keeps
// it under the same name).
let csrf = "";
try { csrf = localStorage.getItem("agenti-csrf") || ""; } catch (e) { /* no storage: sign in */ }
fetch("auth/me", { credentials: "same-origin", headers: { "X-Agenti-CSRF": csrf } })
  .then((r) => { location.replace(r.ok ? "dashboard.html" : "login.html"); })
  .catch(() => { location.replace("login.html"); });

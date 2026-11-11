// The entry point: already logged in -> dashboard, otherwise -> login.
// /auth/me needs only a valid session (no permission), so it is the
// cheapest "am I logged in" question the API answers.
fetch("auth/me", { credentials: "same-origin" })
  .then((r) => { location.replace(r.ok ? "dashboard.html" : "login.html"); })
  .catch(() => { location.replace("login.html"); });

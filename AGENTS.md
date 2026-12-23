# Agenti: notes for coding agents (Codex and others)

**Read `CLAUDE.md` first and follow it.** Despite its name it is this
project's working agreement for any agent: what Agenti is, the safety
invariants (never weaken them), the recurring traps, and how to test. Where
it and the code disagree, the code wins; keep both accurate as you build.

- Tests: `bash shared/ci.sh all` (`ruff`, `shellcheck`, `node` and the
  `cryptography` package on PATH first). GUI changes: also `shared/ci.sh gui`
  (needs `cd tests/gui && npm ci` once).
- One implementation, never two: CLI first, the API shells out to the CLI,
  the GUI calls the API.
- AI providers sit behind one seam (`model_session.py`; `docs/model-providers.md`).
  A provider change is proven by a real run, not only by tests.
- Never read, print or ask for API keys, the vault passphrase or YubiKey PINs.
- Real addresses and domains never go into committed files.
- Small, described commits; nothing is released or pushed to the public repo
  without the operator's go-ahead.

# Automated checks (CI)

Every push to `main`, and every pull request, is checked automatically on
GitHub before anyone has to remember to. This page says what is checked, how to
run the same checks yourself, and what to do when one fails.

## What runs

The jobs of `.github/workflows/ci.yml` (API routes and CLI verbs are part of **Tests**, GUI behaviour of **GUI views**):

| Job | What it checks |
|---|---|
| **Lint** | Python for syntax errors and undefined names; every bash script for syntax and real errors; every GUI script for JavaScript syntax; every `.json` file parses. |
| **Tests** | Every `shared/test_*.py` suite. None needs root, the vault, the network or the Agent SDK. |
| **API routes** | `shared/test_api_routes.py` (part of Tests): every one of the web API's routes called once through the real FastAPI app, with agenti-authd and the root bridge stubbed. What each route asks the CLI (argv and stdin) and authd, and what it answers, must match `tests/api/routes.golden.json`, and so must the route table. A refactor of the web routes (`shared/api/routes_*.py`) leaves it identical; an intended change is a diff to read, then `--update`. It needs the API's packages: CI builds a venv from `packaging/runtime/api.lock`; at a desk it uses `~/.local/agenti-tools/api-venv` if present, else it is skipped loudly. |
| **CLI verbs** | `shared/test_cli_golden.py` (part of Tests): 52 read verbs and 10 write verbs of `shared/agenti`, run for real as "root" in a user namespace (`unshare -rm`, no real privilege) against a fresh copy of `tests/cli/fixture.tar.gz` (a small install's data, made by `tests/cli/make_fixture.py`). Their exit codes, output and the files each write verb touched must match `tests/cli/golden.json` (temp paths and clock values normalized); read verbs must change no file. The net for moving the CLI's inline Python into modules. CI allows user namespaces on its runner (Ubuntu blocks them by default). |
| **Secrets scan** | The whole git history, looking for API keys, tokens and private keys that were committed by mistake. |
| **GUI views** | Every page of the web interface in a real browser (the runner's Chrome), at a phone and a desktop width, light and dark, in both skins (about 290 views). Fails on a script error, a page wider than the screen (it names the elements that stick out), a page that never shows its content, or an API call it has no recorded answer for. Every view is kept as a screenshot: the run's **gui-views** artifact, `index.html` inside. |
| **GUI behaviour** | `tests/gui/behaviour.js`, same recorded answers: what the shared pieces do when used. The one question popup (`Agenti.ask`: every answer path, Enter never confirms a destructive question), live feeds and timed re-reads resting in a hidden tab, copy buttons and icons on markup added later, a run page following a run that ends while it is open, in place (persona `fixtures/run-ends.json`), the dashboard's re-read rebuilding only the cards that came or went (`fixtures/dashboard-cards.json`), and the team chat repainting only what a new snapshot changed (`fixtures/team-chat.json`). |

The checks themselves are in one script, `shared/ci.sh`. GitHub only supplies
the computer to run it on, so a green result on GitHub means the same as a
green result on your own machine.

## Security workflow and pre-commit hook

`.github/workflows/security.yml` (push, pull request, and weekly): `pip-audit`
on the three runtime lock files, CodeQL (python, javascript, `security-extended`),
and on pull requests in the public repo a dependency review that fails on new
moderate-or-worse vulnerabilities (GitHub offers it only on public repos, so it
is skipped in agenti-dev). CodeQL's findings are the job's `codeql-*` artifact
and any finding not reviewed in `.github/codeql-reviewed.json` fails the job
(operator decision 2026-10-21), in both repos. A review covers the number of
findings it names (`count`) and may name the line it relies on (`relies_on`); one more, that line
gone, or a finding switched off in the code fails (`shared/test_codeql_gate.py`). `.githooks/pre-commit` scans staged changes with gitleaks and
refuses `secrets.env`, engagement configs and similar files; enable it once per
clone with `shared/install-hooks.sh`. `--no-verify` skips it; the whole-history
scan in CI cannot be skipped.

## Release workflow

`.github/workflows/release.yml` runs on a `vX.Y.Z` tag, in the public repo only
(tags are pushed there, never to agenti-dev): the same checks as every push (it calls `ci.yml`), build and
prove the packages (`package.yml`), then sign. Each build job reports its package's
name and SHA-256 as a job output (`packaging/deb-digest.sh`); the signing job
downloads exactly those three artifacts by name, writes `SHA256SUMS` from the
reported digests, refuses any file no build job made, and attests that list
(`subject-checksums`). It never signs "every .deb in the run": any job, including
a container job running a pulled image, can upload an artifact (audit run 2). The
test images are pinned by digest; refresh them with `packaging/image-digests.sh`.
The result is kept as a workflow artifact, and the GitHub Release is created
because the public repo's variable `RELEASE_PUBLISH` is `true` (unset it to make
tags build without publishing). `workflow_dispatch` is a dry run and never
publishes: in either repo it runs the checks and builds and proves the packages
(`gh workflow run release.yml`), and attests nothing, so `repo.sh add` can never
take a dry run's package. Lintian and the install tests also fetch exactly the
build jobs' artifacts by name and check their reported digests. The apt repository is updated and signed by hand afterwards
(`packaging/apt/repo.sh`, `docs/release-signing.md`).

## Download page

The public site for agenti-foss.org (home, download, docs, security and report-a-bug)
is its own repo, `agenti-foss/website`, built by its `build.py` and deployed by
Cloudflare Pages on every push to its `main`. Its docs are a copy of `docs/help/`
here: `python3 build.py --sync <this repo>/docs/help --check`. See its README.

## Run it yourself

```
shared/ci.sh          # lint + tests
shared/ci.sh lint     # just lint
shared/ci.sh test     # just tests
shared/ci.sh gui      # the GUI views and behaviour (once: cd tests/gui && npm ci)
```

`ci.sh` needs `ruff`, `shellcheck`, `node` and the `cryptography` package
(`pip install ruff shellcheck-py cryptography`). A tool you don't have is
skipped with a loud note on your machine, and counts as a failure on GitHub.
So does a suite that skips a part of itself: its `[SKIP]` line is printed on
your machine and fails the run on GitHub, which installs bubblewrap, tshark and
suricata for this. The few that may skip there are named in `run_tests`.
The GUI views also need Chrome or Chromium (`CHROME=<path>` if it is not
at `/usr/bin/chromium` or `/usr/bin/google-chrome`); screenshots land in
`tests/gui/out/index.html`.

## The GUI views' recorded answers

No Agenti runs on a CI runner, so `tests/gui/serve.py` serves the pages from
`shared/gui/` with the real server's security headers and answers each API
call from `tests/gui/fixtures/`. Those answers are recorded from a live **test**
box (never one holding client data) with an example engagement on it:

```
cd tests/gui && npm ci
node record.js https://<test box>:8420 <admin> <password file> <totp secret file> \
     --scrub <the box's address>=198.51.100.5 --scrub <its hostname>=agenti-box
```

It opens every page in `pages.json`, keeps what the API answered, replaces each
`--scrub` text, and refuses to write anything that still holds a private
address (other than the examples the docs already use) or an API key. Record
again when the visual check says *API call(s) not recorded*, or when a page's
data changes shape. To check a new page, add it to `pages.json` with the
element that shows once it has loaded.

## The pictures and buttons in the help

`node tests/gui/doc-shots.js [name ...]` takes them from the same example answers
(`fixtures/doc-shots.json`), so no picture can hold real data. Each shows one part of a page, drawn at
three times the pixels, once in light and once in dark (`name-dark.webp`, shown in dark mode), with its
natural size in `docs/help/images/sizes.json`. To add one: a line in
`SHOTS`, then `![what it shows](images/name.webp)` in the page, on a line of its own. Retake them when
the page they show changes.

A button is not a picture: `[Send](button:send)` draws the app's own, from `docs/help/buttons.json`, which
`python3 tests/gui/doc-buttons.py` takes from the pages' HTML; so do the small pills (the model, the
single / team switch). They are scaled to the text around them, and a picture is never a link. `test_help_docs.py` fails when a button no
longer matches the app, and on a missing or unused picture.

## When it goes red

Open the failed job on the GitHub Actions tab; the log names the file and line.
Fix it and push again; nothing else needs resetting. If the secrets scan flags
something real, **treat the secret as leaked and replace it** (removing it from
the file does not remove it from history). If it is a known-fake test value, add
its fingerprint to `.gitleaksignore` with a comment saying why it is fake.

## What this does not do yet

- The GUI views use recorded answers, so they prove layout and scripts, not the
  real server: sign-in, passkeys and live runs are checked on the box
  (`shared/gui_check.py`, Selenium). They do not compare pixels against a
  baseline either (fonts differ between machines): look at the screenshots
  when a change is visual. A self-hosted runner is deliberately avoided on a
  public repo.
- It does not deploy anything. Deploying stays a deliberate act on the box.
- It does not run the checks that need the real machine with systemd running
  (`sudo agenti verify`, `gui_check.py`). `package.yml` installs the packages on
  clean Kali, Debian and Ubuntu containers, but nothing is started there.
- The lint rules are narrow on purpose (`ruff.toml`): they find real bugs, not
  style. Widen them one rule at a time when you want to.
- To make a red result actually block a merge, turn on **branch protection** for
  `main` in the repository settings and require these jobs.

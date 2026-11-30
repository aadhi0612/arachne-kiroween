# Signed-in app (/app) restyle + bug fixes

Base: 78537e38c9855107f86ab95b70df3ec399c07706 (feature/accounts-billing-scm-ui). Files: `web/app/index.html`,
`web/static/app.css` (rewritten; only /app links it), `tests/test_web_ui.py`. Landing/docs/vendor untouched.

## Root causes fixed
- **"Cannot read properties of undefined (reading 'name')" / "http_404" alerts**: `paintNav` built tabs from
  `Object.keys(TABS)`, and `job` / `findings_project` were added to `TABS` later. That made them bare tabs, called with
  no argument (`project.name` on undefined; `GET /api/jobs/undefined` → 404 `{detail}` → `http_404`). Now only
  Dashboard and Connect are tabs. A selected repo or job shows as a coral context tab, and both detail views render
  an empty state when nothing is selected ("Select a repository to see its findings" / "Select a job to see its
  plan, gates and diff").
- **No `alert()`/`confirm()`/`prompt()`**: errors become inline view-error cards, form messages or dismissible
  toasts, worded by HTTP status and error code (404 "That item no longer exists", 401 "Your session expired — sign
  in again" with a Sign in link, 402 opens the upgrade/request/wait panel). Revoke uses a two-step inline confirm.
  "Request more uses" uses a textarea inside the panel. An `unhandledrejection` safety net catches anything missed.
  The job poll is guarded, and a navigation token stops a slow render from overwriting a newer view.
- **`[]` banner**: `JSON.stringify(Object.keys(sources))` of an empty map. Now an empty source list gives a calm
  mono line ("Advisory feed: using the built-in advisory set"), and `error` gives nothing. A warning appears only for
  sources whose own `stale` is true, named in words, e.g. "…stale or never synced for OSV (PyPI) — fixes use
  last-good data". The warning can be dismissed. This is client-side only; the /readyz shape is unchanged.
- **Mobile squeeze**: horizontal overflow from the non-wrapping header and tables. The header is now
  brand + usage chip + account menu, with a full-width segmented tab row on phones. Tables stack into labelled rows
  below 720px, and the diff scrolls inside its card.
- CSRF and session handling are unchanged. The boot-time `/auth/me` redirect is kept; an in-session 401 shows the
  toast with a sign-in link.

## Extras
- Hash routing (`#connect`, `#repo/<id>`, `#job/<id>`) makes the back button and refresh work.
- Docs and Home links appear in the header on desktop and in the account menu.
- `?billing=success|cancel` shows a toast.
- The usage chip counts reservations (`allowance - remaining`).

## Browser verification
Real FastAPI `w.app` was served by uvicorn from a temporary pytest harness, deleted before commit. It used real
Postgres, the dev IdP, MockLLM and LocalSCM, with dev sessions injected via Playwright routing to https://wb.test.
Headless Chrome ran at 390x844 (mobile, touch), 1440x900, 320x640 and 2560x1440.

The walk covered:
- empty dashboard
- clicking every nav tab in every state
- the no-repo and no-job states
- a missing job (404)
- connecting a repo
- repo findings
- a verified job (plan, gates, diff), then Approve PR → Open PR → PR card
- a queued job (polling)
- the account menu
- the 402 panel: Request more with an empty reason, and Upgrade → payments_not_enabled shown inline
- the real stale-source banner

Result: zero dialogs, zero page errors, and no horizontal overflow at any width.

The only console lines are Chrome's own "Failed to load resource: 404/402/409" network logs for the
deliberately triggered responses. Fetch always logs these, and JS cannot suppress them.

Screenshots: `.superpowers/mvp/app-shots/` (m390-*, d1440-*, m320-*, d2560-dash).

## Remaining rough edges
- The context tab label truncates long repo names on phones (ellipsis).
- On desktop, cards in the same grid row stretch to equal height, which leaves white space under a short Plan.
- A missing job via deep link still shows a "Job · 00000000" context tab above the 404 card.
- The PR cache is still per-session (pre-existing TODO).
- I did not test the connect form against a real SCM: with no local_path, a UI-connected repo is not scannable in
  the harness.

Tests added: viewport meta, no alert/confirm/prompt in the JS, the banner code has no JSON.stringify or `'[]'`,
empty-state text and nav-only tabs. Ruff: the touched test file is clean except F811 on the fixture import, which
was already there at HEAD.

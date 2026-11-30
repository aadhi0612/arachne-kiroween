# Dark theme + stale-asset fix — report

Base: 780ff045e1777dffed5d9d06121903bac2848011 (branch feature/accounts-billing-scm-ui). No infra/, Terraform, AWS or amplify.yml edits.

## What changed
- **One theme mechanism, three surfaces.** `api/web_assets.py` (stdlib only) holds `THEME_HEAD`, a single inline `<head>` script. It goes before the stylesheet in landing, /app and every docs page, so the theme applies before first paint.
  - It reads and writes localStorage `arachne-theme`, and migrates the old `arachne-docs-theme` once.
  - It falls back to `prefers-color-scheme`.
  - It sets `html[data-theme]` (the explicit choice) and `html[data-scheme]` (the resolved theme), updates `meta[theme-color]` and keeps `aria-pressed` on every `[data-theme-toggle]`.
  - It follows OS changes and other tabs (`storage` event), and dispatches `arachne-themechange`.
- **`THEME_BUTTON`** is the same markup in all three headers: a real `<button>` with moon/sun icons, the "Dark" label, `aria-label="Dark mode"` and `aria-pressed`.
- **CSS.** The light and dark palettes are tokens in landing.css, app.css and docs.css. Every hard-coded `#fff`/ink pair is tokenised, and `color-scheme` is set per theme.
  - The dark palette is the one specified: page #0a1819, card #0f2224 (glass), text #e6f4f3, muted #8fb3b3, line #1c3a3c, coral #ff5a3c, aqua #46c9bf, teal #1fbfa8.
  - Dark-only accents are coral and aqua glows.
- **3D hero.** `applyTheme()` in arachne3d.js runs on `arachne-themechange` with no reload and no scene rebuild. It retunes:
  - the lights and environment, plus a new coral rim light;
  - the web and stage rings, which become additive aqua;
  - the floor shadow, which becomes an aqua glow pool;
  - the glass tint and the coral/aqua/teal emissive levels, and the core glow;
  - the node and cell colours.
- **Docs.js** dropped its own toggle and private key. Mermaid re-renders on the shared event, and its dark palette now matches the site.
- **Stale assets:**
  - FastAPI serves `/`, `/app`, docs HTML and `/static/version.json` with `no-cache, no-store, must-revalidate`. The middleware no longer overwrites a route's own cache-control; everything else keeps `no-store`.
  - Every `/static/...` and `/docs/assets/...` URL, including import-map entries (the `three/addons/` prefix became explicit entries), carries `?v=<sha256[:10]>`.
  - FastAPI computes the stamps at startup. The committed files are pre-stamped by `scripts/web_build.py` (landing, app, `static/version.json`) and `scripts/docs_site/build.py` (docs), so Amplify's raw copy is already versioned and the build specs did not need to change. A test fails if the committed output is stale.
- **New-version toast.** /app embeds `<meta name="arachne-version">`. It polls `/static/version.json` with `cache:'no-store'` every 5 minutes, on visibilitychange and on focus, and shows "A new version is available." with a Reload button.
  - A sessionStorage guard stops a reload loop when the deployed version is skewed.
  - Dismissing the toast holds it until a newer version appears.
- **No blocking dialogs.** None were left; a test covers every web JS file. I added a `window` `error` handler that turns a synchronous throw into a toast.

## Verification
- Targeted: test_web_ui + test_docs_site, 39 passed. Full suite: 2121 passed, 5 skipped (baseline 2109). Commit 7907ce6. Ruff: only the 6 F811 `w`-fixture findings that were already in test_web_ui.py.
- Playwright with system Chrome (SwiftShader WebGL), FastAPI over real Postgres, dev IdP, MockLLM and LocalSCM through a temporary harness that was deleted. Screenshots are in `theme-shots/`:
  - Landing in light and dark at 1440x900 and 390x844 renders `.is-3d` in both.
  - Keyboard Enter on the toggle switches the scene live: the page marker survives, and the key is stored.
  - The choice carries to docs and /app.
  - Docs how-it-works shows 6/6 diagrams rendered dark, and they re-render light when toggled back.
  - /app dashboard and detail look right in both themes.
  - The version toast appears, Reload works, and the guard stops a loop.
  - There were no page errors or dialogs.
- I also served the Amplify-style `dist/` (amplify.yml's copy steps) with a plain static server. The landing renders 3D with every versioned asset at 200, docs diagrams render, and version.json is served.

## Rough edges / not done
- The specs say to keep amplify.yml and the Terraform build_spec in step. I left both untouched because the committed files are pre-stamped. If you prefer stamping at build time, add `python3 scripts/web_build.py` to both specs.
- Amplify's own cache headers for HTML and `static/version.json` are unchanged; that would mean editing `custom_headers` in infra/mvp/amplify.tf, which I did not touch.
  - /app comes from the Lambda with no-cache, so the reported phone case is covered.
  - Amplify-served landing and docs HTML rely on Amplify's defaults.
  - The app fetches version.json with `no-store` plus a cache-busting query.
- In dark mode the active tab in the app's mobile tab bar is an inverted light pill. It is legible but stark.
- The landing's faint "arachne" bigtype is almost invisible in dark. That is intentional but subtle.
- The spider's dark carapace shell has less separation from the ground than in light mode; the aqua glass, rims and glow carry it.

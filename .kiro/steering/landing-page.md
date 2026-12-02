---
inclusion: fileMatch
fileMatchPattern: 'remediation-framework/src/remediation/api/web/**'
---

# Landing page and web UI conventions

## Design tokens

| Token | Value |
|---|---|
| Primary ink | `#0e3a3d` |
| Accent coral | `#ff5a3c` |
| Teal | `#0f9d8a` |
| Aqua | `#46c9bf` |
| Paper | `#eef7f6` |

Dark mode tokens are defined in `static/landing.css` under `@media (prefers-color-scheme: dark)` and `[data-theme="dark"]`.

## Theme system

- `localStorage` key: `arachne-theme` (values: `'light'` | `'dark'`).
- `html[data-scheme]` is the resolved theme (set before first paint by the inline theme script in `index.html`).
- All theme-toggle buttons carry `data-theme-toggle`. The global click handler in the inline script handles toggling.
- Never add a second copy of the theme script. Never use `document.cookie` for theme.
- `meta[name=theme-color]` is updated to `#eef7f6` (light) or `#0a1819` (dark) on every theme change.

## Asset references

- All `/static/` assets are stamped `?v=<content-hash>` by `web_assets.py`. Do not hardcode version stamps; use `WA.version_refs()`.
- Fonts: system-only (`var(--sans)`, `var(--mono)`). No external font requests on the main landing page.
- The 3D spider hero (`arachne3d.js`) is a progressive enhancement: it adds `.is-3d` to `.sim` only when WebGL works and reduced motion is not set. The static SVG spider is always present as the fallback.

## Docs site

- Pages live in `scripts/docs_site/pages/<slug>.html`. First line is a JSON comment: `<!-- {"title": "...", "description": "..."} -->`.
- Code blocks contain raw text; HTML-escaping happens in `build.py`, not in the source.
- Run `python scripts/docs_site/build.py` to rebuild; run with `--check` in CI to catch stale output.
- NAV order in `build.py` is the canonical page order; prev/next links and the sidebar are generated from it.

## Halloween theme (Hollowmere)

- The Hollowmere landing page is the default site: `web/public/index.html` + `static/hollowmere.css` + `static/hollowmere.js`. The older 3D simulator is `web/public/simulator.html`, served at `/simulator`.
- No external JS libraries. Fonts (Oswald, Inter) are self-hosted under `static/fonts/`: the CSP is `default-src 'self'`, so never add Google Fonts.
- Scene plates, seam bands and the sprite sheet are generated artwork, self-hosted as `static/art/*.webp` (served from the same origin, so the CSP needs no extra host and the page cannot lose its art to a dead CDN link).
- The page is dark-only by design (no theme toggle); the 3D simulator, app and docs keep theirs.
- After editing any web file run `python scripts/docs_site/build.py && python scripts/web_build.py`.
- CSS custom properties: `--night: #110A2A`, `--ink: #F4F0FF`, `--soft: rgba(232,226,255,.78)`, `--ember: #FF9A3C`.
- All animation is vanilla JS + Web Animations API. No GSAP, no Three.js, no canvas libraries.

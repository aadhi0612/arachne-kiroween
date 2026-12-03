# Spec: Landing Page Flow Showcase and Docs Site UX

> Written on 4 December 2026, after these features were built, to document them. It was not the plan they were built from.

## Overview

The landing page (`public/index.html`) is the first thing a visitor sees: it must explain what Arachne does, demo the workflow visually, and guide both human users and AI assistants (Claude, Cursor, Windsurf) to the right setup path. The docs site (`web/docs/`) is an 11-page static site built from source fragments in `scripts/docs_site/pages/`; it covers architecture, quickstart, concepts, MCP setup (5 sub-pages), troubleshooting, and security.

This spec covers the landing flow showcase, the docs diagram UX improvements, and the AI-assistant MCP install prompt added in the final polish pass.

---

## Requirements

### R1 — Landing page flow showcase

- Animated "how it works" section: numbered steps (Connect repo → Scan → Review findings → Fix → PR), each step appearing as the user scrolls into view.
- Demo/showcase section: short screen-capture or animated illustration of the fix workflow (connect → scan result card → job card → PR link).
- CTA buttons: "Connect a repository" (scrolls to connect panel) and "Read the docs" (opens `/docs/`).
- The landing hero with the AR-8 procedural 3D field continues to exist (built by prior agent); this spec only extends it with the showcase section.
- All landing additions are pure HTML/CSS/vanilla JS — no bundler, no React.

### R2 — Docs site Mermaid diagram UX

- All 9 Mermaid diagrams in the docs site gain an "Enlarge" button that opens the diagram full-screen in a modal overlay.
- The modal has a close button, ESC key dismissal, and click-outside dismissal.
- The overlay is accessible (focus-trapped, `role="dialog"`, `aria-modal="true"`).
- `docs.css` additions keep the modal layered above the docs sidebar.
- `docs.js` additions wire the enlarge button without breaking the existing copy-code-button or language-tab behaviour.

### R3 — AI-assistant MCP install prompt

- New section in `docs/mcp/install/index.html` and `docs/mcp/authentication/index.html` specifically for AI coding assistants.
- Instructions for configuring Claude Desktop (`claude_desktop_config.json`) and Claude Code / Kiro (`mcp.json`) with the Arachne MCP server URL.
- Copy-to-clipboard command block for the full MCP configuration JSON (URL + auth header).
- Section in the main app (`app/index.html`): "Use Arachne from your AI assistant" with the same copy-to-clipboard block, shown after a PAT is created.

### R4 — Docs site source (`scripts/docs_site/pages/`)

- Each page is an HTML fragment rendered by `scripts/docs_site/build.py` into the final static output.
- Pages affected by this spec: `how-it-works.html`, `mcp-install.html`, `mcp-auth.html`.
- The build script adds prev/next navigation and the sidebar from a shared `NAV` list; page fragments must not duplicate that boilerplate.
- `version.json` bumped after every change to trigger the new-version toast in the app.

---

## Completed tasks

- [x] `public/index.html`: "How it works" animated step section (Connect → Scan → Review → Fix → PR)
- [x] `public/index.html`: Demo/showcase section with workflow illustration
- [x] `public/index.html`: CTA buttons — "Connect a repository" and "Read the docs"
- [x] `static/landing.css`: showcase section layout (grid, step numbers, animation keyframes)
- [x] `docs.js`: `enlargeDiagram()` — modal overlay with focus-trap, ESC, click-outside dismissal
- [x] `docs.js`: enlarge button injected next to every `.mermaid` block after render
- [x] `docs.css`: modal overlay styles — `z-index`, backdrop, responsive full-screen diagram
- [x] `docs/how-it-works/index.html`: threat-news data flow diagram (from agent-ae0e91dc)
- [x] `docs/mcp/install/index.html`: AI-assistant MCP install section — Claude Desktop + Claude Code / Kiro config blocks
- [x] `docs/mcp/authentication/index.html`: PAT creation walkthrough with copy-to-clipboard MCP config
- [x] `app/index.html`: "Use Arachne from your AI assistant" section in PAT panel with copy-to-clipboard block
- [x] `scripts/docs_site/pages/how-it-works.html`: updated source fragment
- [x] `scripts/docs_site/pages/mcp-install.html`: AI-assistant section source fragment
- [x] `scripts/docs_site/pages/mcp-auth.html`: PAT + MCP config walkthrough source fragment
- [x] `static/version.json`: bumped after each change

## Roadmap (not in this submission)

- [ ] Interactive live demo (sandbox scan against `aadhi0612/arachne-demo-vulnerable`) embedded in the landing page
- [ ] Video walkthrough of the fix workflow
- [ ] Docs search (client-side, pre-indexed at build time)
- [ ] Dark/light toggle persisted in `localStorage` on the landing page (currently only in the app)

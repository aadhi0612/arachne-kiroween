# Spec: Hollowmere Halloween Landing Page

## Overview

An HTML/CSS/JS illustrated descent page (`web/public/index.html` (styles in `static/hollowmere.css`, behaviour in `static/hollowmere.js`)) for the Kiroween 2026 Hackathon. Five Halloween scenes stacked vertically, joined by transparent rock-strata seam bands, with animated ghost-light waterfalls flowing through all of them. No external JS libraries; fonts self-hosted.

---

## Requirements

### R1 — Structure
- Page `web/public/index.html` with `static/hollowmere.css` and `static/hollowmere.js`; fonts and art are served locally from `static/`
- Five `<section class="scene">` elements in `#scroller` (position: fixed, translated by JS).
- Four `<div class="seam">` bands between scenes.
- `body` height set by JS to `scroller.offsetHeight` so native scroll drives everything.

### R2 — Five scenes and their overlays

| Scene | ID | Focus | Key overlays |
|-------|----|-------|-------------|
| Moonlit canyon + castle | `#top` | 50 | moonglow (50.2/25.6, 21%), upper falls canvas (47.4/51, 5.6×22%), mist pool, lower cascade canvas (44/80, 12.4×34%), 12 warm glows, wisp canvas (70 particles), 4 ghosts, 4 bats (8%–34%) |
| Crypt laboratory | `#story` | 48 | falls canvas (40.6/0, 17.2×90%, speed 0.9), mist, 8 cold glows (crystal ball + ghost jars), 3 warm glows, mote canvas (50 particles), 1 ghost |
| Mill wheel chamber | `#rites` | 40 | falls canvas (19.5/0, 18×38%, speed 1.05), mist, 5 warm wheel-pumpkin glows, 2 cold spellbook glows, 3 candle glows, spray canvas (60 particles, x 20–40%, y 30–48%) |
| Cauldron foundry | `#night` | 66 | falls canvas (67.4/0, 11.8×37%, speed 1), 3 lava canvases (speeds 0.55/0.6/0.5, 1.8×25% each at left 62.3/69.4/76.5%), 4 warm glows, 1 cold glow, bubble canvas (22 particles) |
| Lantern lake | `#finale` | 45 | moonglow (39.1/56.6, 19%), shimmer canvas (90 particles, x 34–44%, y 69–91%), 15 warm lantern glows, 2 ghosts, 3 bats (24%–40%) |

### R3 — Seam bands (4 total)

| Seam | Between | Band focus | Falls canvas position (% of band) |
|------|---------|-----------|----------------------------------|
| 1 | Hero → Story | 48 | left 44.8%, top 2%, w 10.4%, h 90% |
| 2 | Story → Rites | 40 | left 21.4%, top 22%, w 10.6%, h 74% |
| 3 | Rites → Night | 66 | left 60.8%, top 46%, w 13.6%, h 50% |
| 4 | Night → Finale | 45 | none |

Seam falls canvases fill with a horizontal gradient body (opaque cyan centre, transparent edges) before drawing streaks, so the stream reads as continuous across the dark scene joins.

### R4 — Animation systems

**Falls renderer** (`canvas.fall`):
- `mix-blend-mode: screen`, double CSS mask (feathered horizontal + vertical).
- Pre-rendered 8×160px streak sprites: `GHOST_A/B` (pale cyan), `LAVA_A/B` (orange-amber).
- Ghost streak count: `round(w/2.2) × 2`, anywhere across width. Lava: `round(w/3) × 3`, middle 50%.
- Ghost streaks dim towards edges: `alpha × (1 - |x/w - 0.5|² × 0.6)`.
- Seam falls canvases: no mask; horizontal gradient body instead.

**Particle canvases** (`canvas.dust`):
- `wisp`: rises from canyon floor, respawns at v=0.98 when v < 0.35, sways ±1.2%, pulses with `|sin(2t + phase)|`.
- `mote`: drifts up very slowly, wraps top→bottom, sways ±2%.
- `spray`: 1-second life loop, thrown sideways by `(r-0.5)×0.6`, falls in parabola `life²×0.9`.
- `bubble`: rises from bottom of box, wobbles `sin(1.4t)×3%`, radial gradient with highlight, `a = sin(life×π)×0.9`.
- `shimmer`: horizontal glints 12–32px, spread 0.3→1 down the light pillar.

**Ghosts**:
- Wander: `x += sin(0.35t + phase) × 1.2%`, `y += sin(0.9t + phase) × 1.4%`.
- Sway: `rotation = sin(0.7t + phase) × 6°`.
- Cursor repulsion within 260px: pushed away by `(1 - d/260)^1.5 × 90`px, eased `1 - e^(-3dt)`.

**Bats**:
- Path: x from -8% to 108% over `dur` seconds (loop).
- Height: `y0 + sin(prog×9 + offset×6) × (1–4)%`.
- Frame-toggle flap: wings-up / wings-down at 8–12 Hz.

**Smooth scroll**: `cur += (scrollY - cur) × (1 - e^(-7.5·dt))`. Snaps at < 0.05px.

**Hero parallax**: art `translateY(cur × 0.32)`, copy `translateX(-50%) translateY(cur × 0.55)`.

**Letter-spacing drift**: `--lsx` grows 0 → 0.18em as `hp = cur/heroHeight` goes 0 → 1.

**Load intro** (Web Animations API):
- Letters: `translateY(110%)→0`, 1200ms, 70ms stagger, 250ms delay.
- Subtitle: `letter-spacing 1.4em→.62em` + `clip-path inset(0 50%)→inset(0)` + `translateY(14px)→0`, 1600ms from 900ms.
- Hero art: `scale(1.09)→1`, 2600ms.
- Nav: `translateY(-100%)→0`, 900ms from 500ms.

**Section reveals**: first time copy block top < 80% viewport. Lines: `translateY(105%)→0`, 1000ms, 80ms stagger. Rule: `scaleX(0)→1`, 1100ms from 160ms.

**Cursor lantern**: 520px warm radial glow, `1 - e^(-10·dt)` follow, fine pointer only.

### R5 — Assets
All images are Higgsfield-generated art, shipped as local WebP files in `static/art/`. Sprite sheet: 1024×688px, ghosts top row, bats bottom row.

### R6 — Responsive (≤767px)
- `--artH: max(calc(100vw × 1520/2688), 92svh)`
- Art: `width = artH × 2688/1520`, `left = 50vw - focus% × artWidth/100`
- Band: same focus formula as art.
- Nav: 56px, logo + Tickets only.
- Hero copy: 9.6vw title, `--ls: .14em`, subtitle 11px at `artH × 0.305`.
- Copy blocks: full-width, semi-transparent panel, backdrop-filter blur(2px).

### R7 — Reduced motion
- CSS animations (glows, mist, moonglow) stop.
- Copy blocks shown immediately (no rise animation).
- Canvases draw one still frame at t=0.
- Scroll is instant (no easing).
- Load intro: letters/subtitle/art shown in final state immediately.

---

## Completed tasks

- [x] HTML structure: nav (grid 1fr/auto/1fr), `#scroller` (position: fixed, translate3d), 5 scenes, 4 seams
- [x] CSS tokens: `--night`, `--ink`, `--soft`, `--ember`, `--ease`, `--artH`
- [x] Scene/art/seam/band layout (position: absolute, % coordinates)
- [x] Warm glow (flicker animation), cold glow, mist (breathe), moonglow (ring halo + breathe) CSS
- [x] Ghost sprite system: crop formula, sheet image, opacity-on-load, filter
- [x] Bat sprite system: frame-toggle flap, aspect ratio, horizontal loop
- [x] Falls canvas renderer: ghost + lava sprites, edge dimming, seam gradient body, double mask
- [x] Wisp, mote, spray, bubble, shimmer particle canvas systems
- [x] Smooth scroll with exponential easing + snap
- [x] Hero parallax (art 0.32×, copy 0.55×)
- [x] Letter-spacing drift (`--lsx`)
- [x] Load intro (Web Animations API): letters, subtitle clip-path, art zoom, nav slide
- [x] Section reveals (line rise + rule scale)
- [x] Cursor lantern glow (fine pointer only)
- [x] Mobile responsive layout (focus-point shifting)
- [x] Reduced motion support (all animation paths)
- [x] Nav: SVG crescent-moon logo, 5 links, Tickets button
- [x] All 5 scene image backgrounds (Higgsfield art, served from `static/art/`)
- [x] All 4 seam band images (Higgsfield art, served from `static/art/`)
- [x] All section copy blocks with line-wrap animation containers
- [x] Finale: centred copy, two-button row

## Roadmap (not in this submission)

- [x] heroArt parallax is applied inside the scroll tick (`hollowmere.js`: `heroArt.style.transform = translate3d(...)`)
- [x] Sprite sheet `onload` re-applies sprites (`SHEET_IMG.onload = applySprites`)
- [x] HTML structure validated with Python `html.parser` (no unclosed or mismatched tags in `public/index.html`)
- [ ] Test on Safari (WebKit) for canvas `mix-blend-mode: screen` support
- [ ] Test on iOS Safari for `92svh` viewport unit support
- [x] Open Graph and Twitter card meta with a 1200x630 scene image (`static/og.jpg`)

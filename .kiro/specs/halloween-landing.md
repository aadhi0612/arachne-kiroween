# Spec: Hollowmere Halloween Landing Page

## Overview

For the Kiroween 2026 Hackathon, the Arachne landing page gets a full Halloween-themed restyle as a single-page illustrated descent called "Hollowmere: A Night of Lanterns". The page demonstrates Kiro's ability to build rich, animated, illustrative web experiences from a detailed natural-language spec.

## Requirements

### R1 — Structure
- The default landing page (`web/public/index.html`, with `static/hollowmere.css` and `static/hollowmere.js`), no external JS libraries. The previous 3D simulator page lives at `/simulator`.
- Five full-bleed illustrated scenes stacked vertically, joined by transparent rock-strata seam bands.
- One continuous ghost-light waterfall flowing from the hero pool through every scene to the lake.

### R2 — Scenes
1. **Hero** (`#top`): Moonlit canyon of gothic houses, castle on the moon, ghost-light falls, pool.
2. **Our Story** (`#story`): Underground crypt laboratory, glass tower of captured ghosts.
3. **The Rites** (`#rites`): Mill chamber with jack-o'-lantern-studded wheel.
4. **Plan Your Night** (`#night`): Cauldron foundry, three lava streams, molten potion.
5. **Finale** (`#finale`): Cave mouth onto moonlit lake of floating lanterns.

### R3 — Seams
- Four illustrated seam bands using Higgsfield-generated transparent PNG assets.
- Each seam straddles the join between two scenes (translateY -50%).
- Seams 1–3 have falls canvases behind their openings.

### R4 — Animation
- Ghost-light falls: canvas streaks, `mix-blend-mode: screen`, feathered mask.
- Lava streams: same canvas system with warm colour sprites.
- Particle systems: wisp (hero), mote (crypt), spray (mill), bubble (cauldron), shimmer (lake).
- Glows: CSS `radial-gradient` + `flicker` / `breathe` keyframe animations.
- Ghost sprites: cursor repulsion within 260px, sinusoidal wander, sway.
- Bat sprites: horizontal flight loop, sinusoidal altitude, frame-toggle flap.
- Smooth scroll: exponential easing `1 - e^(-7.5·dt)`.
- Hero parallax: art lags at 0.32×, copy lags at 0.55×.
- Letter-spacing drift: `--lsx` grows from 0 to 0.18em as hero scrolls away.
- Section reveals: lines rise out of clip masks on first viewport entry.
- Cursor lantern: 520px warm radial glow follows cursor with `1 - e^(-10·dt)` smoothing.
- Load intro: letters rise 70ms apart, subtitle clips open from centre, art zooms 1.09→1.

### R5 — Assets
- All scene images are generated artwork stored in the repo as `static/art/*.webp` (same-origin, no external image host).
- Sprite sheet (ghosts + bats) from same CDN.
- Fonts: Oswald (titles) + Inter (body) from Google Fonts CDN.

### R6 — Responsive
- Mobile (≤767px): art widens to fill height, shifts to scene focus point.
- Nav collapses to logo + Tickets only on mobile.
- Copy blocks get a semi-transparent panel with backdrop blur on mobile.

### R7 — Accessibility
- Reduced motion: glows stop, copy is shown without rise, canvases draw one still frame, scroll is instant.
- Semantic section landmarks (`aria-label`) on each scene.
- Nav has `aria-label`.

## Tasks

- [x] Task 1: HTML structure — nav, scroller, 5 scenes, 4 seams
- [x] Task 2: CSS tokens, scene/art layout, glow/mist/moonglow animations
- [x] Task 3: Ghost and bat sprite system (sprite sheet crop formula)
- [x] Task 4: Falls canvas renderer (ghost + lava, streak sprites, edge feathering)
- [x] Task 5: Particle canvas system (wisp, mote, spray, bubble, shimmer)
- [x] Task 6: Smooth scroll + hero parallax + letter-spacing drift
- [x] Task 7: Load intro (Web Animations API)
- [x] Task 8: Section reveals (IntersectionObserver-style scroll check)
- [x] Task 9: Cursor lantern glow
- [x] Task 10: Mobile responsive layout
- [x] Task 11: Reduced motion support

# Landing page rebuild: ARACHNE AR-8 field simulator

BASE: 123f129e225ce4b43c742e2917f7e74bd2464fa7 (branch feature/accounts-billing-scm-ui) · COMMIT: 01bb1b4 · pytest 2090 passed / 5 skipped · ruff: no new findings (23 pre-existing)

## What shipped
- `web/public/index.html`: the hero is a full-viewport simulator. It has a pale aqua-white instrument HUD, a header, PIPELINE, GATES, ADVISORY FEED and USAGE cards, the coral operating-mode readout, assembly buttons and display toggles, a scrub rail with ticks, and a status line. The CTAs are "Get started free" and "Sign in", both linking to `/auth/login`. Below the hero are How it works, Plans and the footer. The plan copy is unchanged ("Pricing TBD", "Talk to us", "3 free fixes every month. No card required.").
- `web/static/landing.css`: new and scoped to the landing page, so `app.css` and the `/app` shell are untouched. It uses system font stacks only.
- `web/static/arachne3d.js`: the procedural AR-8 spider. It has:
  - two petal carapace plates, with a Fresnel-alpha glass shader and ceramic frames;
  - eight glossy lenses with coral rims and unscrewing gear rings;
  - a lifting reactor core with a gear and pistons;
  - 8 legs × 22 links, drawn as 4 InstancedMeshes and posed each frame by accumulating bend down the chain;
  - a telescoping spinneret whose silk thread carries dew beads and a "PR #142" tag;
  - a swaying orb web, stage rings with a repo node ring, and a shadow catcher plus a contact blob.

  Every property is a function of a single playhead `t` (25 s loop, per-property keyframes with smoothstep). The renderer uses NeutralToneMapping, sRGB, RoomEnvironment PMREM at 0.45, a key light plus an aqua fill, FOV 26 and DPR capped at 1.75. The scene stops rendering when the tab is hidden or the hero is off-screen. The URL accepts `?t=` and `?pause=1`.
- Vendored three r170 into `web/static/vendor/three/`: `three.module.min.js` (licence header kept; r170 has no `three.core.js`), `RoomEnvironment.js`, `BufferGeometryUtils.js` and `LICENSE.txt`. They load through an inline import map. Total page weight is about 790 KB before compression.
- Fallback: the static SVG spider hero is the default markup. The script adds `.is-3d` only when WebGL works and reduced motion is not requested, so a failed script degrades instead of blanking the page.
- FastAPI (`api/app.py`): new `/static/{path}` route, confined to `web/static` with an extension allowlist. JS is served as `text/javascript`, because the app sends nosniff. Two new tests cover this in `test_web_ui.py`.
- Amplify: the build used to copy only `static/app.css`, so the new files would have 404'd. A new repo-root `amplify.yml` copies `static/` recursively, and `infra/mvp/amplify.tf` build_spec mirrors it. A repo `amplify.yml` should override the app-level spec on push. If it does not, `terraform apply` of amplify.tf is needed. I did not touch AWS.

## Verified
- Served the page from a local server with the production CSP and nosniff headers.
- Took Playwright screenshots in headless Chrome (SwiftShader) under `landing-shots/`:
  - t=5: CONNECT, camera on the optics.
  - t=9.5: SCAN, petals open, matrix flagged.
  - t=13: FIX, core lifted, gates running.
  - t=18.6: PR, tag on the silk.
  - t=21: teardown.
  - t=23: hero hold.
  - Widths 1920, 390 and 360 (`scrollWidth` equals the viewport width, so there is no horizontal scroll), the reduced-motion fallback, and a full-page capture.
- Checked controls in the browser:
  - The scrub rail sets t to 9.5 and the mode reads SCANNING.
  - A mouse drag orbits the camera.
  - Space toggles play.
- The only console error is the favicon 404.

## Rough edges
- I could not measure fps: SwiftShader is software rendering. The scene uses about 123 draw calls and 83k triangles.
- At 1920 px the PR tag can slide under the advisory card at about t=19.
- Lens rings that have unscrewed far look detached from some angles.
- Labels can overlap HUD cards at extreme orbit angles.
- The advisory IDs are real GHSA IDs, but the versions are illustrative.

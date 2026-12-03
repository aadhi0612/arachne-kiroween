"""Stamp the static web UI for hosting (Amplify copies these files as committed; FastAPI serves the same bytes).

    python scripts/web_build.py          # rewrite landing + app HTML in place, write web/static/version.json
    python scripts/web_build.py --check  # exit 1 if any of them is stale (CI / tests)

What it does (all of it lives in remediation-framework/src/remediation/api/web_assets.py, shared with api/app.py):
- puts the shared theme bootstrap (<script id="theme-init">) into each page's <head>;
- adds ?v=<content hash> to every /static/... asset URL, including import-map entries;
- embeds the app's version in /app's <meta name="arachne-version"> and writes the same value to static/version.json,
  which the running app polls to offer "A new version is available — reload".
The docs pages get the same treatment from scripts/docs_site/build.py. Run both after editing any web file:
    python scripts/docs_site/build.py && python scripts/web_build.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SRC = ROOT / "remediation-framework" / "src" / "remediation" / "api" / "web_assets.py"


def _assets():
    spec = importlib.util.spec_from_file_location("arachne_web_assets", _SRC)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def outputs() -> dict[Path, str]:
    wa = _assets()
    web = wa.WEB
    return {web / "public" / "index.html": wa.landing_html(web),
            web / "public" / "simulator.html": wa.page_html(web, "simulator.html"),
            web / "app" / "index.html": wa.app_html(web),
            web / "static" / "version.json": wa.version_json(web)}


def main(argv: list[str]) -> int:
    stale = []
    for f, text in outputs().items():
        if "--check" in argv:
            if not f.exists() or f.read_text() != text: stale.append(str(f))
        elif not f.exists() or f.read_text() != text:
            f.write_text(text)
    if stale:
        print("stale web build output (run scripts/web_build.py):\n  " + "\n  ".join(stale)); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

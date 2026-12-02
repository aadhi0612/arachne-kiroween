"""Build the static Arachne docs site (served at /docs/ by FastAPI and by Amplify).

    python scripts/docs_site/build.py          # write remediation-framework/src/remediation/api/web/docs/**/index.html
    python scripts/docs_site/build.py --check  # exit 1 if the committed output is stale

Each page is a body fragment in pages/<slug>.html whose first line is an HTML comment holding JSON metadata
({"title": ..., "description": ...}). This script wraps every fragment in the same shell: header, the one sidebar
(NAV, with the active page highlighted), an "On this page" outline built from the fragment's <h2 id>/<h3 id>, and
prev/next links in NAV order. Inside `<pre><code class="lang-x">` and `<pre class="mermaid">` the fragment holds RAW
text; it is HTML-escaped here, so sources stay readable. No third-party dependency, no network: output is plain files
that need only /docs/assets/docs.{css,js} and, on pages with diagrams, /static/vendor/mermaid/mermaid.min.js.
Every asset URL is stamped ?v=<content hash> and every page carries the shared theme bootstrap (one inline <head>
script, localStorage key `arachne-theme`, same as the landing page and /app), both from api/web_assets.py.
"""
from __future__ import annotations

import html
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGES = HERE / "pages"
OUT = HERE.parents[1] / "remediation-framework" / "src" / "remediation" / "api" / "web" / "docs"


def _web_assets():
    """api/web_assets.py by path (stdlib only): cache-busting stamps + the shared theme script and toggle."""
    spec = importlib.util.spec_from_file_location("arachne_web_assets", OUT.parent.parent / "web_assets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


WA = _web_assets()

# (section, [(url path under /docs/, source fragment, sidebar label)])
NAV: list[tuple[str, list[tuple[str, str, str]]]] = [
    ("Get started", [("", "intro", "Introduction"),
                     ("quickstart/", "quickstart", "Quickstart")]),
    ("Learn", [("how-it-works/", "how-it-works", "How it works"),
               ("concepts/", "concepts", "Concepts")]),
    ("MCP server", [("mcp/", "mcp-overview", "Overview"),
                    ("mcp/install/", "mcp-install", "Install & connect"),
                    ("mcp/authentication/", "mcp-auth", "Authentication"),
                    ("mcp/tools/", "mcp-tools", "Tools reference"),
                    ("mcp/examples/", "mcp-examples", "Examples")]),
    ("Built with Kiro", [("kiro/", "kiro-usage", "Kiro usage")]),
    ("Help", [("troubleshooting/", "troubleshooting", "Troubleshooting & FAQ"),
              ("security/", "security", "Security & data handling")]),
]
FLAT = [(path, src, label, section) for section, items in NAV for path, src, label in items]

_HEAD = re.compile(r'<h([23]) id="([^"]+)">(.*?)</h\1>', re.S)
_CODE = re.compile(r'(<pre><code class="lang-[\w-]+">)(.*?)(</code></pre>)', re.S)
_MERMAID = re.compile(r'(<pre class="mermaid">)(.*?)(</pre>)', re.S)


def _esc_blocks(body: str) -> str:
    def esc(m): return m.group(1) + html.escape(m.group(2).strip("\n"), quote=False) + m.group(3)
    return _MERMAID.sub(esc, _CODE.sub(esc, body))


def _strip_tags(s: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def _sidebar(active: str) -> str:
    out = ['<nav class="sidebar" id="sidebar" aria-label="Documentation">']
    for section, items in NAV:
        out.append(f'<p class="nav-section">{html.escape(section)}</p><ul>')
        for path, _src, label in items:
            cur = ' class="active" aria-current="page"' if path == active else ""
            out.append(f'<li><a href="/docs/{path}"{cur}>{html.escape(label)}</a></li>')
        out.append("</ul>")
    out.append("</nav>")
    return "\n".join(out)


def _toc(body: str) -> str:
    rows = [f'<li class="toc-h{lvl}"><a href="#{hid}">{html.escape(_strip_tags(txt))}</a></li>'
            for lvl, hid, txt in _HEAD.findall(body)]
    if not rows: return ""
    return ('<aside class="toc" aria-label="On this page"><p class="toc-title">On this page</p><ul>'
            + "".join(rows) + "</ul></aside>")


def _anchors(body: str) -> str:
    return _HEAD.sub(lambda m: f'<h{m.group(1)} id="{m.group(2)}">{m.group(3)}'
                               f'<a class="anchor" href="#{m.group(2)}" aria-label="Link to this section">#</a></h{m.group(1)}>', body)


def _pager(i: int) -> str:
    parts = ['<nav class="pager" aria-label="Previous and next pages">']
    if i > 0:
        p = FLAT[i - 1]
        parts.append(f'<a class="prev" href="/docs/{p[0]}"><span>Previous</span>{html.escape(p[2])}</a>')
    else:
        parts.append("<span></span>")
    if i + 1 < len(FLAT):
        n = FLAT[i + 1]
        parts.append(f'<a class="next" href="/docs/{n[0]}"><span>Next</span>{html.escape(n[2])}</a>')
    parts.append("</nav>")
    return "".join(parts)


def render(i: int) -> str:
    path, src, label, section = FLAT[i]
    raw = (PAGES / f"{src}.html").read_text()
    first, _, body = raw.partition("\n")
    meta = json.loads(first.strip().removeprefix("<!--").removesuffix("-->"))
    body = _esc_blocks(body)
    toc = _toc(body)
    body = _anchors(body)
    mermaid = '<pre class="mermaid">' in body
    title = html.escape(meta["title"])
    scripts = ('<script src="/static/vendor/mermaid/mermaid.min.js" defer></script>\n' if mermaid else "") + \
        '<script src="/docs/assets/docs.js" defer></script>\n<script src="/static/spooky.js" defer></script>'
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Arachne docs</title>
<meta name="description" content="{html.escape(meta["description"])}">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#f4fbfb">
{WA.THEME_HEAD}
<link rel="icon" href="/docs/assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/docs/assets/docs.css">
<link rel="stylesheet" href="/static/spooky.css">
<link rel="stylesheet" href="/static/spooky-ui.css">
{scripts}
</head>
<body>
<!-- GENERATED by scripts/docs_site/build.py from scripts/docs_site/pages/{src}.html. Edit the source, then rebuild. -->
<header class="topbar">
  <button class="menu-btn" id="menu-btn" aria-controls="sidebar" aria-expanded="false" aria-label="Open navigation">
    <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path d="M3 6h18M3 12h18M3 18h18" stroke="currentColor" stroke-width="2" fill="none"/></svg>
  </button>
  <a class="brand" href="/docs/"><span class="brand-mark" aria-hidden="true"></span>Arachne <span class="brand-sub">docs</span></a>
  <span class="spacer"></span>
  <a class="top-link" href="/">Home</a>
  <a class="top-link" href="/app">Open app</a>
  {WA.THEME_BUTTON}
</header>
<div class="layout">
{_sidebar(path)}
<div class="scrim" id="scrim"></div>
<main class="content" id="content">
<p class="eyebrow">{html.escape(section)}</p>
<h1>{title}</h1>
<p class="lede">{html.escape(meta["description"])}</p>
{body.strip()}
{_pager(i)}
</main>
{toc}
</div>
</body>
</html>
"""
    return WA.version_refs(page, OUT.parent)


def outputs() -> dict[Path, str]:
    return {OUT / p / "index.html": render(i) for i, (p, *_rest) in enumerate(FLAT)}


def main(argv: list[str]) -> int:
    stale = []
    for f, text in outputs().items():
        if "--check" in argv:
            if not f.exists() or f.read_text() != text: stale.append(str(f))
        else:
            f.parent.mkdir(parents=True, exist_ok=True); f.write_text(text)
    if stale:
        print("stale docs output (run scripts/docs_site/build.py):\n  " + "\n  ".join(stale)); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

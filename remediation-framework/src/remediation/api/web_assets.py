"""Cache busting and the shared theme bootstrap for the three web surfaces (landing /, signed-in /app, docs /docs/).

Stdlib only, so the build scripts (scripts/web_build.py, scripts/docs_site/build.py) load this file by path without
the app's dependencies, and FastAPI (api/app.py) imports it to serve exactly what the scripts write.

- Every same-origin asset URL in the HTML (/static/..., /docs/assets/...; stylesheets, scripts, vendored modules and
  import-map entries) gets `?v=<first 10 hex of the file's sha256>`, so a new deploy is a new URL and no browser or
  CDN can pair new HTML with an old script. Rewriting is idempotent: an existing `?v=` is replaced.
- The signed-in app embeds its version (`<meta name="arachne-version">`, a hash of the app's own sources with the
  version stamps removed, so it is the same wherever it is computed); /static/version.json carries the deployed
  value and the app offers a reload when they differ.
- THEME_HEAD is the one inline <head> script all three pages carry: it applies the saved theme (localStorage
  `arachne-theme`, shared by all three surfaces) before first paint, and wires every [data-theme-toggle] button.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

WEB = Path(__file__).parent / "web"
THEME_KEY = "arachne-theme"
THEME_EVENT = "arachne-themechange"

# url prefix -> directory it is served from (same layout under FastAPI and on Amplify)
_ROOTS = (("/static/", ("static",)), ("/docs/assets/", ("docs", "assets")))
_REF = re.compile(r"""(?P<url>/(?:static|docs/assets)/[A-Za-z0-9_./-]+\.(?:css|js|mjs|svg|json))(?:\?v=[0-9a-f]{10})?(?=["'])""")
_STAMP = re.compile(r"\?v=[0-9a-f]{10}")
_VERSION_META = re.compile(r'(<meta name="arachne-version" content=")[^"]*(">)')
_THEME_SCRIPT = re.compile(r'<script id="theme-init">.*?</script>', re.S)

# Runs in <head> before the stylesheet paints anything. ES5, no dependencies, every storage call guarded.
# data-theme = the visitor's explicit choice (absent: follow the OS); data-scheme = the resolved theme, always set.
THEME_HEAD = (
    '<script id="theme-init">'
    "(function(){var d=document.documentElement,K='" + THEME_KEY + "',E='" + THEME_EVENT + "',"
    "m=window.matchMedia?window.matchMedia('(prefers-color-scheme: dark)'):null;"
    "function g(k){try{return localStorage.getItem(k)}catch(e){return null}}"
    "function s(k,v){try{localStorage.setItem(k,v)}catch(e){}}"
    "function ok(v){return v==='light'||v==='dark'}"
    "var t=g(K);if(!ok(t)){t=g('arachne-docs-theme');if(ok(t))s(K,t);else t=null}"
    "if(t)d.setAttribute('data-theme',t);"
    "function dark(){var a=d.getAttribute('data-theme');return a?a==='dark':!!(m&&m.matches)}"
    "function paint(){var on=dark(),i,b=document.querySelectorAll('[data-theme-toggle]'),c=document.querySelector('meta[name=theme-color]');"
    "d.setAttribute('data-scheme',on?'dark':'light');"
    "for(i=0;i<b.length;i++)b[i].setAttribute('aria-pressed',on?'true':'false');"
    "if(c)c.setAttribute('content',on?'#0a1819':'#eef7f6')}"
    "function apply(v,save){if(ok(v))d.setAttribute('data-theme',v);else d.removeAttribute('data-theme');"
    "if(save&&ok(v))s(K,v);paint();"
    "try{window.dispatchEvent(new CustomEvent(E,{detail:{theme:dark()?'dark':'light'}}))}catch(e){}}"
    "window.arachneTheme={isDark:dark,set:function(v){apply(v,true)},toggle:function(){apply(dark()?'light':'dark',true)}};"
    "if(m){var f=function(){if(!d.getAttribute('data-theme'))apply(null)};if(m.addEventListener)m.addEventListener('change',f);else if(m.addListener)m.addListener(f)}"
    "window.addEventListener('storage',function(e){if(e.key===K&&ok(e.newValue))apply(e.newValue)});"
    "document.addEventListener('click',function(e){var x=e.target&&e.target.closest?e.target.closest('[data-theme-toggle]'):null;"
    "if(x){e.preventDefault();window.arachneTheme.toggle()}});"
    "document.addEventListener('DOMContentLoaded',paint);paint()})();"
    "</script>"
)

# The visible toggle: a real <button> (Enter/Space work), aria-pressed = dark on, constant accessible name.
THEME_BUTTON = (
    '<button type="button" class="theme-toggle" data-theme-toggle aria-pressed="false" aria-label="Dark mode" title="Dark mode">'
    '<svg class="ico-moon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20.5 14.2A8.5 8.5 0 1 1 9.8 3.5a7 7 0 0 0 10.7 10.7z"/></svg>'
    '<svg class="ico-sun" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/>'
    '<path d="M12 2.5v2.2M12 19.3v2.2M4.6 4.6l1.6 1.6M17.8 17.8l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.6 19.4l1.6-1.6M17.8 6.2l1.6-1.6"/></svg>'
    '<span class="theme-txt">Dark</span></button>'
)


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:10]


def asset_path(url: str, web: Path = WEB) -> Path | None:
    for prefix, parts in _ROOTS:
        if url.startswith(prefix):
            base = web.joinpath(*parts).resolve()
            f = (base / url[len(prefix):]).resolve()
            return f if f.is_relative_to(base) and f.is_file() else None
    return None


def version_refs(html: str, web: Path = WEB) -> str:
    """Stamp every same-origin asset URL that names an existing file with its content hash (idempotent)."""
    def sub(m: re.Match) -> str:
        f = asset_path(m["url"], web)
        return m["url"] + (f"?v={file_hash(f)}" if f else "")
    return _REF.sub(sub, html)


def sync_theme(html: str) -> str:
    """Replace the page's theme-init script with the current THEME_HEAD (every page carries the same one)."""
    if not _THEME_SCRIPT.search(html): raise ValueError("page has no <script id=\"theme-init\"> in its <head>")
    return _THEME_SCRIPT.sub(lambda _m: THEME_HEAD, html, count=1)


def _normalise(text: str) -> str:
    return _VERSION_META.sub(r"\1\2", _STAMP.sub("", text))


def app_version(web: Path = WEB) -> str:
    """The signed-in app's version: its HTML (stamps removed) + its stylesheet. Same value from any checkout."""
    h = hashlib.sha256()
    for text in (sync_theme((web / "app" / "index.html").read_text()), (web / "static" / "app.css").read_text()):
        h.update(_normalise(text).encode()); h.update(b"\0")
    return h.hexdigest()[:10]


def page_html(web: Path = WEB, name: str = "index.html") -> str:
    """A public page (web/public/<name>) with the shared theme script and every asset URL stamped."""
    return version_refs(sync_theme((web / "public" / name).read_text()), web)


def landing_html(web: Path = WEB) -> str:
    return page_html(web, "index.html")


def app_html(web: Path = WEB) -> str:
    html = version_refs(sync_theme((web / "app" / "index.html").read_text()), web)
    if not _VERSION_META.search(html): raise ValueError('app shell has no <meta name="arachne-version">')
    return _VERSION_META.sub(lambda m: m[1] + app_version(web) + m[2], html, count=1)


def version_json(web: Path = WEB) -> str:
    return json.dumps({"version": app_version(web)}) + "\n"

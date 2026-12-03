"""The MVP web UI: public marketing page, signed-in app shell, and the API routes it drives.

Reuses the metering-wired `w` fixture (real Postgres, real dev IdP + browser sessions, MockLLM, LocalSCM) from
test_metering_flow so job runs never touch a real LLM or a real SCM.
"""
from fastapi.testclient import TestClient

from test_metering_flow import w, person, project, submit, drain  # noqa: F401  (fixture + helpers)
from test_sessions_api import callback, start_login


def test_public_page_serves_without_auth(w):
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = anon.get("/")
    assert r.status_code == 200
    assert "Arachne" in r.text and "innerHTML" not in r.text
    assert "text/html" in r.headers["content-type"]


def test_shared_stylesheet_serves(w):
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = anon.get("/static/app.css")
    assert r.status_code == 200 and "text/css" in r.headers["content-type"]


def test_landing_static_files_serve_with_module_safe_types(w):  # noqa: F811
    """The 3D landing page's script, stylesheet and vendored three.js load same-origin (the CSP allows only 'self')
    with a JS MIME type, since nosniff makes the browser refuse a module served as anything else."""
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    page = anon.get("/simulator").text
    for path in ("/static/landing.css", "/static/arachne3d.js", "/static/vendor/three/three.module.min.js",
                 "/static/vendor/three/RoomEnvironment.js", "/static/vendor/three/BufferGeometryUtils.js"):
        r = anon.get(path)
        assert r.status_code == 200, path
        want = "text/css" if path.endswith(".css") else "text/javascript"
        assert want in r.headers["content-type"], path
    assert "/static/arachne3d.js" in page and "/static/landing.css" in page and 'href="/auth/login"' in page
    assert "Get started free" in page and "Hatchling" in page and "3 free fixes every month" in page
    assert anon.get("/simulator").headers["cache-control"].startswith("no-cache")


def test_static_route_refuses_traversal_and_unknown_types(w):  # noqa: F811
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    assert anon.get("/static/../app.py").status_code == 404
    assert anon.get("/static/%2e%2e/%2e%2e/app.py").status_code == 404
    assert anon.get("/static/vendor/three/LICENSE.txt").status_code == 200
    assert anon.get("/static/nope.js").status_code == 404


def test_app_shell_without_session_redirects_to_login(w):
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    r = anon.get("/app", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/auth/login"


def test_login_redirects_to_the_signed_in_app_and_app_shell_loads(w):
    env = {"api": TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False), "idp_http": w.idp_http}
    r = callback(env, start_login(env))
    assert r.status_code == 303 and r.headers["location"] == "/app"
    shell = env["api"].get("/app")
    assert shell.status_code == 200 and "Work mode" in shell.text and "innerHTML" not in shell.text
    # a phone must never keep an old shell: revalidate every load, and it names the version it was built from
    cc = shell.headers["cache-control"]
    assert "no-cache" in cc and "no-store" in cc and "must-revalidate" in cc
    from remediation.api.web_assets import app_version
    assert f'<meta name="arachne-version" content="{app_version()}">' in shell.text


def _shell() -> str:
    from remediation.api.app import APP_HTML
    return APP_HTML.read_text()


def _js_function(src: str, name: str) -> str:
    """The source of one top-level `function name(...) {...}` in the shell's script (up to the next top-level line)."""
    start = src.index(f"function {name}(")
    end = src.find("\n}\n", start)
    return src[start:end]


def test_app_shell_is_mobile_ready():
    html = _shell()
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in html
    assert 'href="/docs/"' in html and 'href="/"' in html            # docs + back to the landing page


def test_app_shell_never_uses_blocking_dialogs():
    """Errors render inline or as dismissible toasts: no alert()/confirm()/prompt() anywhere in the app's JS."""
    import re
    js = _shell()
    for fn in ("alert", "confirm", "prompt"):
        assert not re.search(rf"(?<![\w.]){fn}\s*\(", js), fn


def test_data_banner_never_dumps_raw_json():
    """The /readyz feed notice names sources in words: an empty source list is a calm one-liner, never `[]`."""
    banner = _js_function(_shell(), "paintDataBanner")
    assert "JSON.stringify" not in banner and "'[]'" not in banner
    assert "Advisory feed: using the built-in advisory set" in banner
    assert "stale or never synced" in banner and ".stale" in banner
    assert "Advisory feed: last updated " in banner and "feed.fetched_at" in banner      # the synced feed's own timestamp


def test_detail_views_have_empty_states_and_are_not_nav_tabs():
    """Job / findings views were reachable as bare tabs with nothing selected ("reading 'name'" / http_404 alerts);
    now only Dashboard + Connect are tabs and the detail views show a friendly empty state without a selection."""
    html = _shell()
    assert "const NAV = [['dashboard', 'Dashboard'], ['connect', 'Connect']];" in html
    assert "Select a repository to see its findings" in html
    assert "Select a job to see its plan, gates and diff" in html
    assert "That item no longer exists" in html and "Your session expired — sign in again" in html


def test_authenticated_user_sees_findings_and_triggers_a_fix(w):
    """Mirrors the app shell's "Scan now" -> "Fix this" -> job-status flow, with the worker run synchronously
    against MockLLM/LocalSCM (no real LLM or SCM call)."""
    a = person(w)
    pid = project(a)

    scan = a.c.post(f"/api/projects/{pid}/scan")
    assert scan.status_code == 200
    findings = scan.json()
    assert findings and all(f["fix_state"] == "fixed" for f in findings if f.get("fix_state") == "fixed")

    listed = a.c.get("/api/findings").json()
    assert any(f["project_id"] == pid for f in listed)

    jid = submit(a, pid).json()["job_id"]
    job = drain(w, a.tenant, jid)
    assert job["outcome"] == "verified"

    status = a.c.get(f"/api/jobs/{jid}").json()
    assert status["result"]["outcome"] == "verified"

    assert a.c.post(f"/api/approvals/{jid}/open_pr", json={"approve": True}).status_code == 200
    pr = a.c.post(f"/api/jobs/{jid}/open-pr")
    assert pr.status_code == 200 and pr.json()["url"]


def test_usage_exhausted_shows_the_402_upgrade_request_wait_options(w):
    a = person(w)
    pid = project(a)
    for _ in range(3):
        assert submit(a, pid).status_code == 202
    r = submit(a, pid)
    assert r.status_code == 402
    body = r.json()
    assert body["error"] == "quota_exhausted"
    assert body["options"] == ["upgrade", "request_more", "wait"]
    assert "resets_at" in body
    # the Upgrade option, with no real payment provider configured, says so rather than pretending to charge
    checkout = a.c.post("/v1/billing/checkout", json={"plan_code": "weaver"})
    assert checkout.status_code == 409 and checkout.json()["error"] == "payments_not_enabled"
    # the Request-more option is the other way forward
    req = a.c.post("/v1/usage/requests", json={"message": "need one more fix this month"})
    assert req.status_code == 201 and req.json()["status"] == "pending"


# ---------------------------------------------------------------- dark theme + stale-asset protection
import json  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

from remediation.api import web_assets as WA  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


def _anon():
    from remediation.api.app import create_app
    return TestClient(create_app(None, object(), "https://ui.test/mcp", None), base_url="https://ui.test",
                      raise_server_exceptions=False)


def _surfaces() -> dict[str, str]:
    """What a browser receives for each themeable surface: the 3D simulator and the app as FastAPI serves them, one docs page
    as built. The Hollowmere landing at / is a painted night scene and is dark-only by design (see test_landing_*)."""
    return {"landing": _anon().get("/simulator").text, "app": WA.app_html(), "docs": (WA.WEB / "docs" / "index.html").read_text()}


def test_theme_toggle_is_in_the_header_of_all_three_surfaces():
    headers = {"landing": ('<header class="hud-top">', "</header>"), "app": ('<header class="bar glass">', "</header>"),
               "docs": ('<header class="topbar">', "</header>")}
    for name, html in _surfaces().items():
        start, end = headers[name]
        bar = html.split(start, 1)[1].split(end, 1)[0]
        assert WA.THEME_BUTTON in bar, name
    b = WA.THEME_BUTTON
    assert b.startswith('<button type="button"') and 'aria-pressed="false"' in b and 'aria-label="Dark mode"' in b
    assert "ico-sun" in b and "ico-moon" in b and "data-theme-toggle" in b


def test_one_shared_theme_key_applied_before_first_paint_in_head():
    for name, html in _surfaces().items():
        head = html.split("</head>", 1)[0]
        assert head.count(WA.THEME_HEAD) == 1, name
        assert head.index(WA.THEME_HEAD) < head.index('rel="stylesheet"'), f"{name}: theme must apply before CSS paints"
        assert '<meta name="color-scheme" content="light dark">' in head, name
    js = WA.THEME_HEAD
    assert "K='arachne-theme'" in js and "prefers-color-scheme: dark" in js and "'arachne-themechange'" in js
    assert "try{return localStorage.getItem(k)}catch(e)" in js       # storage blocked (private mode) never throws
    for css in ("static/landing.css", "static/app.css", "docs/assets/docs.css"):
        text = (WA.WEB / css).read_text()
        assert ':root[data-theme="dark"]' in text and "prefers-color-scheme:dark" in text, css
        assert ':root:not([data-theme="light"])' in text and "color-scheme:dark" in text, css
        assert "--coral:#ff5a3c" in text and "#0a1819" in text and "#e6f4f3" in text, css


def test_3d_hero_follows_the_theme_live():
    js = (WA.WEB / "static" / "arachne3d.js").read_text()
    assert "window.addEventListener('arachne-themechange'" in js and "function applyTheme(dark)" in js
    for knob in ("scene.environmentIntensity = T.env", "rimLight.intensity", "floor.material.opacity", "M.glass.color",
                 "M.coral.emissiveIntensity", "M.aqua.emissiveIntensity", "drawBlob(dark)"):
        assert knob in js, knob


def _asset_urls(html: str) -> list[str]:
    return re.findall(r"""["'](/(?:static|docs/assets)/[^"'?]+\.(?:css|js|mjs|svg)(?:\?[^"']*)?)["']""", html)


def test_every_static_asset_url_is_content_versioned():
    for name, html in _surfaces().items():
        urls = _asset_urls(html)
        assert urls, name
        for ref in urls:
            url, _, query = ref.partition("?")
            f = WA.asset_path(url)
            assert f is not None, f"{name}: {ref}"
            assert query == f"v={WA.file_hash(f)}", f"{name}: {ref}"
    page = _anon().get("/").text                                                       # the Hollowmere landing too
    urls = _asset_urls(page)
    assert any("hollowmere.css" in u for u in urls) and any("hollowmere.js" in u for u in urls)
    for ref in urls:
        url, _, query = ref.partition("?")
        assert query == f"v={WA.file_hash(WA.asset_path(url))}", ref
    landing = _surfaces()["landing"]
    imap = json.loads(re.search(r'<script type="importmap">(.*?)</script>', landing, re.S).group(1))["imports"]
    assert imap and all("?v=" in v for v in imap.values())          # a prefix entry could not carry a version


def test_committed_web_build_output_is_fresh():
    """Amplify publishes the committed files as-is, so they must already carry the current stamps."""
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "web_build.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert (WA.WEB / "public" / "index.html").read_text() == WA.landing_html()
    assert (WA.WEB / "public" / "simulator.html").read_text() == WA.page_html(WA.WEB, "simulator.html")
    assert (WA.WEB / "app" / "index.html").read_text() == WA.app_html()


def test_version_json_exists_matches_the_app_and_is_never_cached():
    on_disk = json.loads((WA.WEB / "static" / "version.json").read_text())
    assert re.fullmatch(r"[0-9a-f]{10}", on_disk["version"]) and on_disk["version"] == WA.app_version()
    r = _anon().get("/static/version.json")
    assert r.status_code == 200 and r.json() == on_disk and "no-cache" in r.headers["cache-control"]
    app = WA.app_html()
    assert "fetch('/static/version.json?t=' + Date.now(), { cache: 'no-store'" in app
    assert "A new version is available." in app and "'Reload'" in app and "5 * 60 * 1000" in app
    assert "visibilitychange" in app


def test_landing_html_is_revalidated_and_static_assets_still_serve():
    c = _anon()
    assert "no-cache" in c.get("/").headers["cache-control"]
    css = c.get("/static/app.css")
    assert css.status_code == 200 and css.headers["cache-control"] == "no-store"


def test_no_blocking_dialogs_in_any_web_javascript():
    files = [WA.WEB / "public" / "index.html", WA.WEB / "app" / "index.html", *WA.WEB.glob("static/*.js"),
             *WA.WEB.glob("docs/assets/*.js")]
    assert len(files) >= 4
    for f in files:
        for fn in ("alert", "confirm", "prompt"):
            assert not re.search(rf"(?<![\w.]){fn}\s*\(", f.read_text()), f"{f.name}: {fn}("
    assert "window.addEventListener('error'" in WA.app_html()        # a sync throw in a handler becomes a toast


def test_connect_page_has_the_provider_picker_and_access_step():
    """Any source control from one page: five provider cards with inline SVG marks, provider-specific inputs, the
    access step (public / token with per-provider scope help), the honest private-repo limit, beta labels, and the
    patch export on verified jobs. Everything renders through DOM nodes (no innerHTML, no blocking dialogs)."""
    html = _shell()
    for pid, name in (("github", "GitHub"), ("gitlab", "GitLab"), ("bitbucket", "Bitbucket"), ("azure", "Azure DevOps"), ("git", "Any Git")):
        assert f"id: '{pid}', name: '{name}'" in html
    assert "createElementNS(SVGNS, 'svg')" in html and "/v1/scm/connections" in html
    assert "Public repository — scan and fix, no token" in html
    assert "Add a token so Arachne can open pull/merge requests" in html
    assert "Connect with a token: Arachne uses it" not in html
    assert "verified against the documented API shapes, not yet against a live account" in html
    for scope in ("Contents — Read and write", "Pull requests — Read and write", "Scope: api", "repository:write",
                  "pullrequest:write", "Code — Read & write"):
        assert scope in html
    assert "type: 'password'" in html and "My GitLab is self-hosted" in html
    assert "Download patch" in html and "/patch`" in html and "git apply" in html
    assert "innerHTML" not in html and "outerHTML" not in html


def test_patch_export_needs_auth_and_a_verified_job(w):  # noqa: F811
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    assert anon.get("/api/jobs/00000000-0000-0000-0000-000000000000/patch").status_code == 401
    a = person(w)
    assert a.c.get("/api/jobs/00000000-0000-0000-0000-000000000000/patch").status_code == 404


# ---- the Hollowmere landing page at "/" ------------------------------------------------------------------------------------



def test_landing_keeps_every_entry_point_and_section():
    """The illustrated page must still reach everything the previous landing did: sign-in, docs, the live threat feed,
    plans, and the 3D simulator (moved to /simulator)."""
    html = _anon().get("/").text
    for needle in ('href="/auth/login"', 'href="/docs/"', 'href="/simulator"', 'href="#how"', 'href="#threats"', 'href="#pricing"',
                   "Get started free", "Sign in", "Hatchling", "Weaver", "Warden", "King", "3 free fixes every month"):
        assert needle in html, needle
    for sid in ("top", "how", "gates", "cauldron", "finale", "threats", "pricing"):
        assert f'id="{sid}"' in html, sid
    # the live threat strip, lists and news feed the page script fills in
    for tid in ("th-total", "th-kev", "th-eco", "th-upd", "th-list", "th-kev-list", "th-vendors", "th-adv", "th-news", "th-news-data"):
        assert f'id="{tid}"' in html, tid
    assert "/api/public/threats" in html and "innerHTML" not in html


def test_landing_is_five_scenes_with_four_seams_and_a_sprite_sheet():
    import re
    html = _anon().get("/").text
    assert html.count('<section class="scene') == 5 and html.count('<div class="seam"') == 4
    plates = re.findall(r"--img:url\('(/static/art/[^']+\.webp)'\)", html)
    assert len(plates) == 5 and len(set(plates)) == 5
    assert len(re.findall(r'<img src="/static/art/[^"]+\.webp" alt=""', html)) == 4
    assert 'data-sheet="/static/art/sheet.webp' in html
    assert html.count('class="sprite ghost"') == 7 and html.count('class="sprite bat"') == 7


def test_landing_loads_nothing_from_third_parties_except_the_art():
    """CSP is default-src 'self' only: the art, fonts and scripts are all same-origin files."""
    import re
    html = _anon().get("/").text
    hosts = set(re.findall(r'(?:src|href)="(https?://[^/"]+)', html.replace("&amp;", "&")))
    assert "images.higgs.ai" not in html and "fonts.googleapis.com" not in html and "fonts.gstatic.com" not in html
    for tag in re.findall(r"<(?:script|link)\b[^>]*>", html):
        if "src=" in tag or 'rel="stylesheet"' in tag or 'rel="preload"' in tag:
            assert re.search(r'(?:src|href)="/', tag), tag
    css = (WA.WEB / "static" / "hollowmere.css").read_text()
    assert "@import" not in css and not re.search(r"url\((?!/static/fonts/|['\"]?data:)", css) and "googleapis" not in css


def test_csp_allows_only_same_origin_art_and_fonts_are_self_hosted(w):  # noqa: F811
    anon = TestClient(w.app, base_url="https://wb.test", raise_server_exceptions=False)
    csp = anon.get("/").headers["content-security-policy"]
    assert "default-src 'self'" in csp and "img-src 'self';" in csp and "higgs" not in csp
    assert "font-src" not in csp and "connect-src" not in csp and "frame-ancestors 'none'" in csp
    for font in ("Oswald-latin.woff2", "Inter-latin.woff2"):
        r = anon.get(f"/static/fonts/{font}")
        assert r.status_code == 200 and r.headers["content-type"] == "font/woff2" and r.content[:4] == b"wOF2", font
    for path in ("/static/hollowmere.css", "/static/hollowmere.js"):
        assert anon.get(path).status_code == 200, path


def test_landing_is_dark_only_but_still_applies_a_stored_theme_before_paint():
    """The painted night scene has no light variant, so there is no toggle here (the 3D simulator, app and docs keep theirs);
    the shared pre-paint bootstrap still runs first so a stored choice carries over to those pages."""
    html = _anon().get("/").text
    head = html.split("</head>", 1)[0]
    assert head.count(WA.THEME_HEAD) == 1 and head.index(WA.THEME_HEAD) < head.index('rel="stylesheet"')
    assert '<meta name="color-scheme" content="dark">' in head and "ico-moon" not in html
    assert html.count("<button") == 1 and '<button class="btn" type="submit">Send</button>' in html    # the feedback form only


def test_landing_honours_reduced_motion_and_has_landmarks():
    html = _anon().get("/").text
    css = (WA.WEB / "static" / "hollowmere.css").read_text()
    js = (WA.WEB / "static" / "hollowmere.js").read_text()
    assert "prefers-reduced-motion" in css and "prefers-reduced-motion" in js
    assert html.count("aria-label") >= 8 and "<main" in html and "<header" in html and "<footer" in html
    assert html.count('aria-hidden="true"') >= 10                        # decorative layers are hidden from assistive tech


def test_simulator_page_serves_and_links_back():
    r = _anon().get("/simulator")
    assert r.status_code == 200 and "/static/arachne3d.js" in r.text and 'href="/auth/login"' in r.text
    assert r.headers["cache-control"].startswith("no-cache")

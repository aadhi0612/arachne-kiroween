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
    page = anon.get("/").text
    for path in ("/static/landing.css", "/static/arachne3d.js", "/static/vendor/three/three.module.min.js",
                 "/static/vendor/three/RoomEnvironment.js", "/static/vendor/three/BufferGeometryUtils.js"):
        r = anon.get(path)
        assert r.status_code == 200, path
        want = "text/css" if path.endswith(".css") else "text/javascript"
        assert want in r.headers["content-type"], path
    assert "/static/arachne3d.js" in page and "/static/landing.css" in page and 'href="/auth/login"' in page
    assert "Get started free" in page and "Hatchling" in page and "3 free fixes every month" in page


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

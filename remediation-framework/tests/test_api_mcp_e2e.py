"""Workbench API, webhooks and full end-to-end flow against real Postgres + seeded repos + mock LLM."""
import json, time, uuid, shutil, pytest, jwt
from fastapi.testclient import TestClient
from remediation.devidp import DevIdP
from remediation.auth import TokenValidator
from remediation.api.app import create_app, SCOPES
from remediation.service import Service
from remediation.queue import Queue
from remediation.worker import Worker
from remediation.scm.local import LocalSCM
from remediation.secrets import FileSecretProvider, tenant_secret_name
from remediation.registry import MirrorMetaClient
from remediation.agents.llm import MockLLM
from remediation import webhooks
from conftest import REPOS, KB

ISS, API = "https://idp.test", "https://wb.test"
ALL = SCOPES


@pytest.fixture(scope="module")
def idp(): return DevIdP(ISS)


@pytest.fixture()
def env(db, store, mirror, idp, tmp_path):
    scm = LocalSCM(tmp_path / "scm")
    svc = Service(db, Queue(db, backoff_base=0), store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), scm)
    sec = tmp_path / "sec"; sec.mkdir()
    secrets = FileSecretProvider(sec)
    api = TestClient(create_app(svc, TokenValidator(ISS, API, jwks=idp.jwks()), API, secrets), raise_server_exceptions=False)
    t1, t2 = db.create_tenant("t-" + uuid.uuid4().hex[:5], 4), db.create_tenant("t-" + uuid.uuid4().hex[:5], 4)
    return dict(svc=svc, api=api, idp=idp, t1=t1, t2=t2, sec=sec, scm=scm, db=db)


def H(env, tenant, scopes=ALL, aud=API, sub="fde@example.com"):
    return {"Authorization": "Bearer " + env["idp"].issue(sub, tenant, aud, scopes)}


def add_project(env, tenant, repo="py-yamlish"):
    r = env["api"].post("/api/projects", headers=H(env, tenant), json={"name": repo, "repo": f"org/{repo}-{uuid.uuid4().hex[:4]}", "local_path": str(REPOS / repo)})
    assert r.status_code == 201, r.text; return r.json()["id"]


# ---------------- authn / authz
def test_health_ready_metrics_are_public_and_data_routes_are_not(env):
    c = env["api"]
    assert c.get("/healthz").json() == {"status": "ok"} and c.get("/readyz").json()["status"] == "ready"
    assert b"http_requests_total" in c.get("/metrics").content
    r = c.get("/api/projects"); assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]
    assert c.get("/.well-known/oauth-protected-resource").json()["resource"] == API


@pytest.mark.parametrize("mut", ["wrong_aud", "expired", "alg_none", "wrong_issuer", "no_tenant", "other_key"])
def test_bad_tokens_rejected(env, mut):
    idp = env["idp"]
    if mut == "wrong_aud": tok = idp.issue("u", env["t1"], "https://other-service", ALL)        # token passthrough attempt
    elif mut == "expired": tok = idp.issue("u", env["t1"], API, ALL, ttl=-3600)
    elif mut == "alg_none": tok = jwt.encode({"iss": ISS, "sub": "u", "aud": API, "exp": int(time.time()) + 99, "tenant_id": env["t1"], "scope": "projects:read"}, key=None, algorithm="none")
    elif mut == "wrong_issuer": tok = DevIdP("https://evil").issue("u", env["t1"], API, ALL)
    elif mut == "no_tenant": tok = jwt.encode({"iss": ISS, "sub": "u", "aud": API, "exp": int(time.time()) + 99, "scope": "projects:read"}, idp.key, algorithm="RS256", headers={"kid": idp.kid})
    else: tok = DevIdP(ISS).issue("u", env["t1"], API, ALL)    # right claims, attacker's key
    r = env["api"].get("/api/projects", headers={"Authorization": "Bearer " + tok})
    assert r.status_code in (401, 403)


def test_scope_enforcement(env):
    h = H(env, env["t1"], ["projects:read"])
    assert env["api"].get("/api/projects", headers=h).status_code == 200
    assert env["api"].post("/api/projects", headers=h, json={"name": "x", "repo": "a/b"}).status_code == 403
    assert env["api"].post("/api/approvals/x/open_pr", headers=h, json={"approve": True}).status_code == 403


def test_tenant_isolation_through_the_api(env):
    pid = add_project(env, env["t1"])
    assert env["api"].get("/api/projects", headers=H(env, env["t2"])).json() == []
    assert env["api"].post(f"/api/projects/{pid}/scan", headers=H(env, env["t2"])).status_code == 404
    assert env["api"].post("/api/jobs", headers=H(env, env["t2"]), json={"project_id": pid, "idempotency_key": "k"}).status_code == 404


def test_ui_is_served_and_has_no_innerhtml(env):
    html = env["api"].get("/").text
    assert "Arachne" in html and "innerHTML" not in html                 # untrusted text must go through textContent


# ---------------- webhooks
def test_webhook_signature_replay_and_enqueue(env):
    t = env["t1"]
    (env["sec"] / tenant_secret_name(t, "github_webhook").replace("/", "__")).write_text("s3cr3t")
    repo = f"org/hook-{uuid.uuid4().hex[:4]}"; env["svc"].db.add_project(t, "hook", repo, str(REPOS / "py-yamlish"))
    body = json.dumps({"repository": {"full_name": repo}}).encode()
    good = {"X-Hub-Signature-256": webhooks.sign(b"s3cr3t", body), "X-GitHub-Event": "push", "X-GitHub-Delivery": "d-1"}
    c = env["api"]
    assert c.post(f"/webhooks/github/{t}", content=body, headers={**good, "X-Hub-Signature-256": "sha256=00"}).status_code == 401
    assert c.post(f"/webhooks/github/{t}", content=body, headers={k: v for k, v in good.items() if k != "X-Hub-Signature-256"}).status_code == 401
    r = c.post(f"/webhooks/github/{t}", content=body, headers=good); assert r.json()["status"] == "queued"
    assert c.post(f"/webhooks/github/{t}", content=body, headers=good).json()["status"] == "duplicate_ignored"
    assert c.post(f"/webhooks/github/{uuid.uuid4()}", content=body, headers=good).status_code == 401      # unknown tenant


# MCP: see test_mcp_server.py (every MCP call needs a real account, so those tests use metered accounts)


# ---------------- full e2e: submit -> worker -> approvals -> PR
def drain(env, n=5):
    w = Worker(env["svc"], "test-worker", lease_seconds=60)
    for _ in range(n):
        if not w.run_once(): break


def wait_job(env, tenant, jid):
    for _ in range(20):
        j = env["svc"].q.get(tenant, jid)
        if j["status"] in ("done", "dead"): return j
        drain(env, 1)
    raise AssertionError("job did not finish")


def test_e2e_verified_fix_requires_approval_then_opens_idempotent_pr(env):
    t, api = env["t1"], env["api"]; pid = add_project(env, t)
    r = api.post("/api/jobs", headers=H(env, t), json={"project_id": pid, "idempotency_key": "e2e-1"}).json()
    again = api.post("/api/jobs", headers=H(env, t), json={"project_id": pid, "idempotency_key": "e2e-1"}).json()
    assert r["job_id"] == again["job_id"] and again["created"] is False
    j = wait_job(env, t, r["job_id"]); assert j["outcome"] == "verified", j["result"]
    d = api.get(f"/api/jobs/{r['job_id']}", headers=H(env, t)).json()
    assert d["result"]["versions"]["acme-yamlish"]["to"] == "1.0.1" and "## Automated" in d["markdown"] and d["events"]
    # PR must be refused before human approval
    assert api.post(f"/api/jobs/{r['job_id']}/open-pr", headers=H(env, t)).status_code == 409
    assert api.post(f"/api/approvals/{r['job_id']}/open_pr", headers=H(env, t, ["jobs:read"]), json={"approve": True}).status_code == 403
    assert api.post(f"/api/approvals/{r['job_id']}/open_pr", headers=H(env, t), json={"approve": True}).json()["ok"]
    pr = api.post(f"/api/jobs/{r['job_id']}/open-pr", headers=H(env, t)).json(); pr2 = api.post(f"/api/jobs/{r['job_id']}/open-pr", headers=H(env, t)).json()
    assert pr["created"] is True and pr2["created"] is False and pr["url"] == pr2["url"]
    body = json.loads(open(pr["url"].replace("file://", "")).read())["body"]
    for needle in ("Gate results", "Independent rescan", "Test delta", "Confidence", "acme-yamlish"): assert needle in body
    assert env["db"].audit_verify() == 0


def test_e2e_major_bump_gate_then_low_confidence_pr_candidate(env):
    t, api = env["t1"], env["api"]; pid = add_project(env, t, "npm-http-major")
    jid = api.post("/api/jobs", headers=H(env, t), json={"project_id": pid, "idempotency_key": "maj"}).json()["job_id"]
    assert wait_job(env, t, jid)["outcome"] == "needs_approval"
    new = api.post(f"/api/approvals/{jid}/major_bump", headers=H(env, t), json={"approve": True}).json()["new_job"]
    j2 = wait_job(env, t, new); assert j2["outcome"] == "verified" and j2["result"]["confidence"].startswith("low")


def test_e2e_unverifiable_and_nofix_never_open_prs(env):
    t, api = env["t1"], env["api"]
    for repo, want in (("py-red-baseline", "unverifiable"), ("py-nofix", "no_fix_available")):
        pid = add_project(env, t, repo)
        jid = api.post("/api/jobs", headers=H(env, t), json={"project_id": pid, "idempotency_key": "x-" + repo}).json()["job_id"]
        assert wait_job(env, t, jid)["outcome"] == want
        assert api.post(f"/api/jobs/{jid}/open-pr", headers=H(env, t)).status_code == 409


def test_worker_retries_infrastructure_failure_then_succeeds(env, monkeypatch):
    t = env["t1"]; pid = add_project(env, t); jid, _ = env["svc"].submit(t, pid, "u", "retry-" + uuid.uuid4().hex[:4])
    real, calls = env["svc"].execute_job, {"n": 0}
    def flaky(job):
        calls["n"] += 1
        if calls["n"] == 1: raise ConnectionError("registry blip")
        return real(job)
    monkeypatch.setattr(env["svc"], "execute_job", flaky)
    j = wait_job(env, t, jid)
    assert j["outcome"] == "verified" and j["attempts"] == 2


# ---------------- sync bookkeeping, staleness in /readyz, scheduled sync
def test_sync_runs_recorded_audited_and_staleness_reported_in_readyz(env, monkeypatch):
    svc, api = env["svc"], env["api"]
    monkeypatch.setenv("SYNC_STALE_HOURS", "48")
    svc.record_sync_run("osv:PyPI", "failed", {}, "boom")
    d = api.get("/readyz").json()
    assert d["status"] == "ready" and d["data"]["stale"] is True            # failure/staleness degrades to a warning, not a 503
    svc.record_sync_run("osv:PyPI", "ok", {"fetched": 1}, None)
    svc.record_sync_run("kev", "ok", {}, None)
    d = api.get("/readyz").json()["data"]
    assert d["stale"] is False and d["sources"]["osv:PyPI"]["last_failure"] and d["sources"]["kev"]["stale"] is False
    assert env["db"].audit_verify() == 0
    with env["db"].system() as c:
        from sqlalchemy import text
        assert c.execute(text("select count(*) from audit_log where action in ('sync.ok','sync.failed')")).scalar() >= 3


def test_scheduled_sync_runs_once_per_interval(env):
    w = Worker(env["svc"], "sync-worker"); calls = []
    env["svc"].record_sync_run("seed", "ok", {}, None)        # a recent run exists
    assert w.maybe_sync(24, run=lambda: calls.append(1)) is False and calls == []
    assert w.maybe_sync(0, run=lambda: calls.append(1)) is True and calls == [1]


def test_ui_has_stale_data_banner(env):
    assert "stale or never synced" in env["api"].get("/app").text

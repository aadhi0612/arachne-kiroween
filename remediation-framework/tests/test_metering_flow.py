"""Metering wired through Service, the Workbench API, MCP, the worker and the CLI.

Real Postgres (as rem_app), real dev IdP + browser sessions, real pipeline on the seeded repos with the mock LLM.
One use = one PR created: failed/unverifiable/no-fix/dead jobs release, a verified job holds its reservation while
awaiting approval, open_pr consumes exactly once.

Everything runs on the storage ports (Task 39), the Postgres backend here; the probes (usage events, audit rows) are
raw SQL. The same scenarios run on the item backends (memory, DynamoDB Local) in test_ports_wiring_service.py.
"""
import datetime as dt
import json
import os
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from remediation import cli, devidp, obs
from remediation.accounts.store import AccountStore
from remediation.agents.llm import MockLLM
from remediation.api.app import create_app
from remediation.api.auth_routes import BrowserAuth, OIDCClient, RateLimiter
from remediation.auth import TokenValidator
from remediation.mcp.server import TOOLS, create_app as create_mcp
from remediation.metering.entitlements import Decision, Denied, Entitlements
from remediation.accounts.pats import PatAccess
from remediation.metering.ledger import Ledger
from remediation.registry import MirrorMetaClient
from remediation.scm.local import LocalSCM
from remediation.secrets import FileSecretProvider
from remediation.service import Service
from remediation.store.factory import open_store
from remediation.store.scopes import SystemScope
from remediation.worker import Worker
from conftest import KB, REPOS
from test_sessions_api import CALLBACK, CLIENT, ISS, API, callback, start_login

SALT = b"metering-flow-salt"
MCPR = "https://mcp.test"
MCP_ALL = sorted(t["scope"] for t in TOOLS.values())
UTC = dt.timezone.utc


def _kill_unfinished_jobs(owner_url):
    """The queue is shared by the whole session: leftover queued jobs would be claimed by these tests' workers."""
    e = create_engine(owner_url)
    with e.begin() as c:
        c.execute(text("UPDATE jobs SET status='dead', locked_by=NULL, locked_until=NULL WHERE status IN ('queued','running')"))
    e.dispose()


@pytest.fixture()
def w(db, pg_urls, store, mirror, tmp_path, monkeypatch):
    _kill_unfinished_jobs(pg_urls[0])
    monkeypatch.setenv("DEV_IDP", "1")
    monkeypatch.setenv("PROFILE", "test")
    idp = devidp.DevIdP(ISS)
    idp_http = TestClient(devidp.create_app(idp=idp, client_secret="dev-secret", code_clients={CLIENT: [CALLBACK]}), base_url=ISS)
    acc, led = AccountStore(db, SALT), Ledger(db, SALT)
    ports = open_store("postgres", db=db, salt=SALT, backoff_base=0)
    svc = Service(ports, store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"),
                  entitlements=Entitlements(ports))
    oidc = OIDCClient(issuer=ISS, client_id=CLIENT, authorize_url=ISS + "/authorize", token_url=ISS + "/token",
                      redirect_uri=CALLBACK, http=idp_http, jwks=idp.jwks())
    browser = BrowserAuth(oidc=oidc, store=ports, state_key=os.urandom(32), limiter=RateLimiter(rate=10_000),
                          metered=True)
    app = create_app(svc, TokenValidator(ISS, API, jwks=idp.jwks()), API, FileSecretProvider(tmp_path), browser_auth=browser,
                     store=ports, pats=PatAccess(ports))
    mcp = TestClient(create_mcp(svc, TokenValidator(ISS, MCPR, jwks=idp.jwks()), MCPR, pats=PatAccess(ports)),
                     raise_server_exceptions=False)
    yield SimpleNamespace(db=db, svc=svc, led=led, acc=acc, idp=idp, idp_http=idp_http, app=app, mcp=mcp,
                          q=ports.bind(SystemScope("test")).jobs, ports=ports,
                          bearer=TestClient(app, base_url=API, raise_server_exceptions=False))
    _kill_unfinished_jobs(pg_urls[0])


def person(w):
    """A signed-in person with their own browser client (cookie + CSRF header) and personal organisation."""
    c = TestClient(w.app, base_url=API, raise_server_exceptions=False)
    env = {"api": c, "idp_http": w.idp_http}
    assert callback(env, start_login(env)).status_code == 303
    me = c.get("/auth/me")
    assert me.status_code == 200, me.text
    c.headers["x-csrf-token"] = me.headers["x-csrf-token"]
    body = me.json()
    return SimpleNamespace(c=c, aid=body["account"]["id"], tenant=body["memberships"][0]["tenant_id"], me=body)


def project(p, repo="py-yamlish"):
    r = p.c.post("/api/projects", json={"name": repo, "repo": f"org/{repo}-{uuid.uuid4().hex[:6]}", "local_path": str(REPOS / repo)})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def submit(p, pid, key=None):
    return p.c.post("/api/jobs", json={"project_id": pid, "idempotency_key": key or uuid.uuid4().hex})


def bearer(w, tenant, scopes, account_id=None, aud=API, sub="ops@example.com"):
    extra = {"account_id": account_id} if account_id else None
    return {"Authorization": "Bearer " + w.idp.issue(sub, tenant, aud, scopes, extra=extra)}


def drain(w, tenant, jid):
    wk = Worker(w.svc, "metering-worker", lease_seconds=60)
    for _ in range(20):
        j = w.svc.job(tenant, jid)
        if j["status"] in ("done", "dead"):
            return j
        wk.run_once()
    raise AssertionError("job did not finish")


def usage(w, aid):
    return w.led.status(aid)


def events(w, aid, jid):
    with w.db.account(aid) as c:
        return [(r.kind, r.reason, r.awaiting_approval) for r in c.execute(
            text("SELECT kind, reason, awaiting_approval FROM usage_events WHERE job_id = :j ORDER BY id"), {"j": jid})]


def counter(c, *labels):
    return (c.labels(*labels) if labels else c)._value.get()


# ---------------- quota at the API

def test_submit_at_limit_is_402_with_three_options_and_idempotent_resubmit_does_not_reserve(w):
    a = person(w)
    pid = project(a)
    keys = [uuid.uuid4().hex for _ in range(3)]
    for k in keys:
        r = submit(a, pid, k)
        assert r.status_code == 202 and r.json()["created"] is True, r.text
    again = submit(a, pid, keys[0])               # same key: same job, no second reservation
    assert again.status_code == 202 and again.json()["created"] is False
    r = submit(a, pid)
    assert r.status_code == 402, r.text
    body = r.json()
    assert body["error"] == "quota_exhausted" and body["options"] == ["upgrade", "request_more", "wait"]
    assert dt.datetime.fromisoformat(body["resets_at"]) > dt.datetime.now(UTC)
    u = a.c.get("/v1/usage").json()
    assert (u["allowance"], u["reserved"], u["consumed"], u["remaining"], u["plan"]) == (3, 3, 0, 0, "hatchling")
    assert a.c.get("/auth/me").json()["usage"]["remaining"] == 0


def test_scans_and_findings_are_free(w):
    a = person(w)
    pid = project(a)
    assert a.c.post(f"/api/projects/{pid}/scan").status_code == 200
    assert a.c.get("/api/findings").status_code == 200
    s = usage(w, a.aid)
    assert (s.reserved, s.consumed) == (0, 0)


# ---------------- settlement by outcome

@pytest.mark.parametrize("repo,outcome", [("py-nofix", "no_fix_available"), ("py-red-baseline", "unverifiable")])
def test_job_without_pr_releases(w, repo, outcome):
    a = person(w)
    jid = submit(a, project(a, repo)).json()["job_id"]
    assert usage(w, a.aid).reserved == 1
    assert drain(w, a.tenant, jid)["outcome"] == outcome
    assert events(w, a.aid, jid) == [("reserve", None, False), ("release", outcome, False)]
    s = usage(w, a.aid)
    assert (s.reserved, s.consumed, s.remaining) == (0, 0, 3)


def test_failed_outcome_releases(w, monkeypatch):
    a = person(w)
    jid = submit(a, project(a)).json()["job_id"]
    monkeypatch.setattr("remediation.service.run_pipeline", lambda *a_, **k: {"outcome": "failed", "gates": []})
    assert drain(w, a.tenant, jid)["outcome"] == "failed"
    assert events(w, a.aid, jid)[-1][:2] == ("release", "failed")


def test_dead_job_releases(w, monkeypatch):
    a = person(w)
    jid = submit(a, project(a)).json()["job_id"]
    monkeypatch.setattr(w.svc, "execute_job", lambda job: (_ for _ in ()).throw(ConnectionError("down")))
    assert drain(w, a.tenant, jid)["status"] == "dead"
    assert events(w, a.aid, jid)[-1][:2] == ("release", "dead")
    assert usage(w, a.aid).reserved == 0


def test_verified_then_approved_pr_consumes_exactly_once(w):
    a = person(w)
    jid = submit(a, project(a)).json()["job_id"]
    assert drain(w, a.tenant, jid)["outcome"] == "verified"
    assert events(w, a.aid, jid) == [("reserve", None, True)]        # held for approval
    assert a.c.post(f"/api/approvals/{jid}/open_pr", json={"approve": True}).status_code == 200
    pr1 = a.c.post(f"/api/jobs/{jid}/open-pr")
    pr2 = a.c.post(f"/api/jobs/{jid}/open-pr")
    assert pr1.status_code == 200 and pr2.status_code == 200 and pr1.json()["url"] == pr2.json()["url"]
    s = usage(w, a.aid)
    assert (s.consumed, s.reserved, s.remaining) == (1, 0, 2)
    assert [e[0] for e in events(w, a.aid, jid)] == ["reserve", "consume"]


def test_reject_open_pr_releases(w):
    a = person(w)
    jid = submit(a, project(a)).json()["job_id"]
    assert drain(w, a.tenant, jid)["outcome"] == "verified"
    assert a.c.post(f"/api/approvals/{jid}/open_pr", json={"approve": False}).status_code == 200
    assert events(w, a.aid, jid)[-1][:2] == ("release", "rejected_open_pr")
    assert usage(w, a.aid).reserved == 0


def test_major_bump_reject_releases_and_approve_rerun_pr_is_one_use(w):
    a = person(w)
    pid = project(a, "npm-http-major")
    rej = submit(a, pid).json()["job_id"]
    assert drain(w, a.tenant, rej)["outcome"] == "needs_approval"
    assert events(w, a.aid, rej) == [("reserve", None, True)]        # held for the human (7-day hold)
    assert a.c.post(f"/api/approvals/{rej}/major_bump", json={"approve": False}).status_code == 200
    assert events(w, a.aid, rej)[-1][:2] == ("release", "rejected_major_bump")

    jid = submit(a, pid).json()["job_id"]
    assert drain(w, a.tenant, jid)["outcome"] == "needs_approval"
    r = a.c.post(f"/api/approvals/{jid}/major_bump", json={"approve": True})
    new = r.json()["new_job"]
    assert new and new != jid
    assert events(w, a.aid, jid)[-1][:2] == ("release", "superseded")
    assert w.svc.job(a.tenant, new)["account_id"] is not None
    assert drain(w, a.tenant, new)["outcome"] == "verified"
    assert a.c.post(f"/api/approvals/{new}/open_pr", json={"approve": True}).status_code == 200
    assert a.c.post(f"/api/jobs/{new}/open-pr").status_code == 200
    s = usage(w, a.aid)
    assert (s.consumed, s.reserved) == (1, 0)


# ---------------- per person

def test_usage_is_per_person_session_and_bearer(w):
    a, b = person(w), person(w)
    submit(a, project(a))
    ua, ub = a.c.get("/v1/usage").json(), b.c.get("/v1/usage").json()
    assert ua["reserved"] == 1 and ub["reserved"] == 0 and ub["remaining"] == 3
    hb = bearer(w, b.tenant, ["jobs:read"], account_id=b.aid)
    assert w.bearer.get("/v1/usage", headers=hb).json() == ub
    # a bearer principal without a person has no usage
    assert w.bearer.get("/v1/usage", headers=bearer(w, b.tenant, ["jobs:read"])).status_code == 403


# ---------------- request more uses + admin

def test_request_more_one_pending_and_admin_grant_unblocks(w):
    a = person(w)
    pid = project(a)
    for _ in range(3):
        assert submit(a, pid).status_code == 202
    assert submit(a, pid).status_code == 402
    r = a.c.post("/v1/usage/requests", json={"message": "need two more for the release"})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert a.c.post("/v1/usage/requests", json={"message": "again"}).status_code == 409
    # the organisation owner's session never carries usage:admin
    assert a.c.get("/v1/admin/usage/requests").status_code == 403
    assert a.c.post(f"/v1/admin/usage/requests/{rid}/decide", json={"granted_qty": 2}).status_code == 403
    ha = bearer(w, a.tenant, ["usage:admin"], sub="admin@example.com")
    lst = w.bearer.get("/v1/admin/usage/requests", headers=ha)
    assert lst.status_code == 200 and rid in [x["id"] for x in lst.json()]
    assert w.bearer.get("/v1/admin/usage/requests", headers=bearer(w, a.tenant, ["jobs:read"])).status_code == 403
    d = w.bearer.post(f"/v1/admin/usage/requests/{rid}/decide", headers=ha, json={"granted_qty": 2})
    assert d.status_code == 200, d.text
    assert w.bearer.post(f"/v1/admin/usage/requests/{rid}/decide", headers=ha, json={"granted_qty": 2}).status_code == 404
    assert submit(a, pid).status_code == 202 and submit(a, pid).status_code == 202
    assert submit(a, pid).status_code == 402
    with w.db.system() as c:
        assert c.execute(text("SELECT count(*) FROM usage_request_list('granted') WHERE id = :r"), {"r": rid}).scalar() == 1
        audit = c.execute(text("SELECT actor, detail FROM audit_log WHERE action = 'usage.grant' AND resource = :r"), {"r": rid}).one()
    assert audit.actor == "admin@example.com" and audit.detail["granted_qty"] == 2 and audit.detail["account_id"] == a.aid
    assert w.db.audit_verify() == 0


def test_admin_decline_marks_request_declined_and_allows_a_new_one(w):
    b = person(w)
    rid = b.c.post("/v1/usage/requests", json={"message": "please"}).json()["id"]
    ha = bearer(w, b.tenant, ["usage:admin"], sub="admin@example.com")
    assert w.bearer.post(f"/v1/admin/usage/requests/{rid}/decide", headers=ha, json={"granted_qty": 0, "decline": True}).status_code == 200
    rows = w.bearer.get("/v1/admin/usage/requests?status=declined", headers=ha).json()
    assert any(x["id"] == rid and x["decided_by"] == "admin@example.com" for x in rows)
    assert b.c.post("/v1/usage/requests", json={"message": "again"}).status_code == 201
    assert usage(w, b.aid).allowance == 3


# ---------------- profile, frozen org, MCP, metrics, reaper

def test_prod_profile_requires_an_account(w, monkeypatch):
    a = person(w)
    pid = project(a)
    monkeypatch.setenv("PROFILE", "prod")
    with pytest.raises(PermissionError, match="account required"):
        w.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex)
    r = w.bearer.post("/api/jobs", headers=bearer(w, a.tenant, ["jobs:submit"]), json={"project_id": pid, "idempotency_key": "x"})
    assert r.status_code == 403 and r.json()["error"] == "account_required"
    # the same bearer with the person's claim is metered
    r = w.bearer.post("/api/jobs", headers=bearer(w, a.tenant, ["jobs:submit"], account_id=a.aid), json={"project_id": pid, "idempotency_key": "y"})
    assert r.status_code == 202 and usage(w, a.aid).reserved == 1


def test_test_profile_without_account_is_unmetered(w):
    a = person(w)
    pid = project(a)
    jid, created = w.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex)
    assert created and usage(w, a.aid).reserved == 0


def test_frozen_org_denies_writes(w):
    owner, member = person(w), person(w)
    org = w.acc.create_org(owner.aid, "frozen-co")
    token = w.acc.invite(org, owner.aid, member.me["account"]["email"], "member")
    w.acc.accept_invite(member.aid, token)
    pid = w.db.add_project(org, "p", f"o/{uuid.uuid4().hex[:6]}", str(REPOS / "py-yamlish"))
    w.acc.delete_account(owner.aid)
    with pytest.raises(Denied) as e:
        w.svc.submit(org, pid, "u", uuid.uuid4().hex, account_id=member.aid)
    assert e.value.decision.code == "org_frozen"
    r = member.c.post("/api/jobs", headers={"x-tenant-id": org}, json={"project_id": pid, "idempotency_key": "f"})
    assert r.status_code == 403 and r.json() == {"error": "org_frozen"}
    assert usage(w, member.aid).reserved == 0
    with pytest.raises(Denied):
        w.svc.open_pr(org, str(uuid.uuid4()), "u", account_id=member.aid)


def test_prod_bearer_without_person_cannot_write_to_frozen_org(w, monkeypatch):
    owner = person(w)
    org = w.acc.create_org(owner.aid, "frozen-prod")
    w.acc.delete_account(owner.aid)
    monkeypatch.setenv("PROFILE", "prod")
    with pytest.raises(Denied) as e:
        w.svc.open_pr(org, str(uuid.uuid4()), "ops")
    assert e.value.decision.code == "org_frozen"
    r = w.bearer.post("/api/projects", headers=bearer(w, org, ["projects:write"]), json={"name": "p", "repo": "o/p"})
    assert r.status_code == 403 and r.json() == {"error": "org_frozen"}


def test_not_a_member_is_403(w):
    a, b = person(w), person(w)
    pid = project(a)
    with pytest.raises(Denied) as e:
        w.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex, account_id=b.aid)
    assert e.value.decision.code == "not_a_member"


def test_mcp_submit_is_metered_and_quota_is_a_structured_tool_error(w):
    a = person(w)
    pid = project(a)
    h = bearer(w, a.tenant, MCP_ALL, account_id=a.aid, aud=MCPR)

    def call():
        r = w.mcp.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                "params": {"name": "fix_submit", "arguments": {"project_id": pid, "idempotency_key": uuid.uuid4().hex}}})
        assert r.status_code == 200, r.text
        return r.json()["result"]

    for _ in range(3):
        assert not call().get("isError")
    res = call()
    assert res["isError"] is True
    err = json.loads(res["content"][0]["text"])
    assert err["error"] == "quota_exhausted" and err["options"] == ["upgrade", "request_more", "wait"]
    assert usage(w, a.aid).reserved == 3


def test_metrics_count_reservations_and_refusals(w):
    a = person(w)
    pid = project(a)
    ok0, ref0 = counter(obs.USAGE_RESERVATIONS, "ok"), counter(obs.QUOTA_REFUSALS, "quota_exhausted")
    for _ in range(4):
        submit(a, pid)
    assert counter(obs.USAGE_RESERVATIONS, "ok") == ok0 + 3
    assert counter(obs.QUOTA_REFUSALS, "quota_exhausted") == ref0 + 1
    assert "quota_refusals_total" in w.bearer.get("/metrics").text


def test_reap_keeps_live_leases_and_cli_reaps(w, monkeypatch, capsys):
    a = person(w)
    pid = project(a)
    old = dt.datetime.now(UTC) - dt.timedelta(hours=2)
    orphan, live = str(uuid.uuid4()), str(uuid.uuid4())
    w.led.reserve(a.aid, orphan, old)
    w.led.reserve(a.aid, live, old)
    w.q.enqueue(a.tenant, pid, uuid.uuid4().hex, {}, job_id=live, account_id=a.aid)
    claimed = w.q.claim("reap-test", 300)
    assert str(claimed["id"]) == live and str(claimed["account_id"]) == a.aid
    assert w.svc.reap_usage() >= 1
    assert events(w, a.aid, orphan)[-1][:2] == ("release", "reaped")
    assert [e[0] for e in events(w, a.aid, live)] == ["reserve"]
    w.q.complete(a.tenant, live, "reap-test", "failed", {"outcome": "failed"})
    monkeypatch.setattr("remediation.bootstrap.build_service", lambda env=None: w.svc)
    assert cli.main(["reap-usage"]) == 0
    assert capsys.readouterr().out.strip().isdigit()
    assert events(w, a.aid, live)[-1][:2] == ("release", "reaped")


# ---------------- review round 1: reaper holds, atomic re-run transfer, prod guards, CSRF, detail

def _reaped(w, aid, jid):
    return [e[:2] for e in events(w, aid, jid)][-1] == ("release", "reaped")


def test_reaper_keeps_a_still_queued_job_older_than_max_age(w):
    a = person(w)
    pid = project(a)
    jid = str(uuid.uuid4())
    w.led.reserve(a.aid, jid, dt.datetime.now(UTC) - dt.timedelta(hours=2))
    w.q.enqueue(a.tenant, pid, uuid.uuid4().hex, {}, job_id=jid, account_id=a.aid)
    w.svc.reap_usage()
    assert [e[0] for e in events(w, a.aid, jid)] == ["reserve"]


@pytest.mark.parametrize("outcome", ["needs_approval", "verified"])
def test_jobs_waiting_on_a_human_are_held_seven_days(w, outcome):
    a = person(w)
    now = dt.datetime.now(UTC)
    recent, old = str(uuid.uuid4()), str(uuid.uuid4())
    w.led.reserve(a.aid, recent, now - dt.timedelta(hours=1))         # past the 40-minute job age
    w.led.reserve(a.aid, old, now - dt.timedelta(days=8))             # past the 7-day hold
    for j in (recent, old):
        w.svc._settle({"id": j, "account_id": a.aid}, outcome)
    w.svc.reap_usage()
    assert events(w, a.aid, recent) == [("reserve", None, True)]
    assert _reaped(w, a.aid, old)


def _major_at_limit(w):
    """A person whose needs_approval major-bump job holds the third and last use of the month."""
    a = person(w)
    jid = submit(a, project(a, "npm-http-major")).json()["job_id"]
    assert drain(w, a.tenant, jid)["outcome"] == "needs_approval"
    for _ in range(2):
        w.led.reserve(a.aid, str(uuid.uuid4()))
    assert usage(w, a.aid).remaining == 0
    return a, jid


def test_approving_a_major_bump_at_the_limit_moves_the_use_to_the_rerun(w):
    a, jid = _major_at_limit(w)
    r = a.c.post(f"/api/approvals/{jid}/major_bump", json={"approve": True})
    assert r.status_code == 200, r.text
    new = r.json()["new_job"]
    assert events(w, a.aid, jid)[-1][:2] == ("release", "superseded")
    assert drain(w, a.tenant, new)["outcome"] == "verified"
    assert a.c.post(f"/api/approvals/{new}/open_pr", json={"approve": True}).status_code == 200
    assert a.c.post(f"/api/jobs/{new}/open-pr").status_code == 200
    s = usage(w, a.aid)
    assert (s.consumed, s.reserved, s.remaining) == (1, 2, 0)        # one use for the PR; the two fillers still held


def test_concurrent_submit_cannot_take_the_slot_freed_by_a_rerun(w):
    import threading
    a, jid = _major_at_limit(w)
    pid = w.svc.job(a.tenant, jid)["project_id"]
    stop, won, errors = threading.Event(), [], []

    def hammer():
        while not stop.is_set():
            try:
                w.svc.submit(a.tenant, str(pid), "u", uuid.uuid4().hex, account_id=a.aid)
                won.append(1)
            except Denied:
                pass
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))

    ts = [threading.Thread(target=hammer) for _ in range(6)]
    [t.start() for t in ts]
    try:
        new = w.svc.decide(a.tenant, jid, "major_bump", True, "human")
    finally:
        stop.set()
        [t.join() for t in ts]
    assert new and not won and not errors, (won, errors)
    s = usage(w, a.aid)
    assert (s.reserved, s.remaining) == (3, 0)


def test_refused_rerun_leaves_the_approval_pending_and_retryable(w, monkeypatch):
    a, jid = _major_at_limit(w)
    real = w.svc.require

    def frozen(account_id, action, tenant):
        raise Denied(Decision(False, "org_frozen", {}))
    monkeypatch.setattr(w.svc, "require", frozen)
    r = a.c.post(f"/api/approvals/{jid}/major_bump", json={"approve": True})
    assert r.status_code == 403 and r.json() == {"error": "org_frozen"}
    assert [x["kind"] for x in w.svc.approvals(a.tenant) if str(x["job_id"]) == jid] == ["major_bump"]
    assert [e[0] for e in events(w, a.aid, jid)] == ["reserve"]        # still held
    monkeypatch.setattr(w.svc, "require", real)
    r = a.c.post(f"/api/approvals/{jid}/major_bump", json={"approve": True})
    assert r.status_code == 200 and r.json()["new_job"]
    assert usage(w, a.aid).reserved == 3
    with w.db.tenant(a.tenant) as c:
        assert c.execute(text("SELECT count(*) FROM audit_log WHERE action = 'approval.reopened' AND resource = :j"), {"j": jid}).scalar() == 1


def test_prod_open_pr_refuses_a_job_with_no_account(w, monkeypatch):
    a = person(w)
    jid, _ = w.svc.submit(a.tenant, project(a), "u", uuid.uuid4().hex)     # test profile: unmetered, no account
    assert drain(w, a.tenant, jid)["outcome"] == "verified"
    w.svc.decide(a.tenant, jid, "open_pr", True, "human")
    monkeypatch.setenv("PROFILE", "prod")
    with pytest.raises(PermissionError, match="no account"):
        w.svc.open_pr(a.tenant, jid, "u", account_id=a.aid)
    r = a.c.post(f"/api/jobs/{jid}/open-pr")
    assert r.status_code == 403 and r.json() == {"error": "account_required"}


def test_profile_defaults_to_prod_without_the_env_var():
    from remediation.metering import is_prod, profile
    assert profile({}) == "prod" and is_prod({})
    assert not is_prod({"PROFILE": "dev"}) and is_prod({"PROFILE": "prod"})


def test_cookie_post_to_usage_requests_without_csrf_is_403(w):
    a = person(w)
    r = a.c.post("/v1/usage/requests", json={"message": "hi"}, headers={"x-csrf-token": ""})
    assert r.status_code == 403 and r.json()["error"] == "invalid_csrf_token"


def test_repo_limit_refusal_keeps_its_numbers_and_upsert_is_allowed(w):
    a = person(w)
    repos = [f"org/r-{uuid.uuid4().hex[:6]}" for _ in range(3)]
    for repo in repos:
        assert a.c.post("/api/projects", json={"name": "r", "repo": repo}).status_code == 201
    r = a.c.post("/api/projects", json={"name": "r", "repo": "org/one-too-many"})
    assert r.status_code == 403
    assert r.json() == {"error": "repo_limit", "limit": 3, "used": 3, "plan": "hatchling", "options": ["upgrade"]}
    assert a.c.post("/api/projects", json={"name": "renamed", "repo": repos[0]}).status_code == 201

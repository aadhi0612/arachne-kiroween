"""Task 39: Service, the worker, MCP and the CLI on the storage ports.

The metering scenarios of test_metering_flow.py (which keeps its Postgres SQL probes), driven through the real Service,
Worker and pipeline (seeded repos, mock LLM) on every backend: the Postgres adapter, the in-memory item engine and
DynamoDB Local. The rulings this task closes are each pinned on the WIRED path, with the ledger state asserted (a settle
error is logged, not raised, so "no exception" proves nothing):
  - Ruling 23/28: settles use the allowance key stored on the job, so a deleted account's job still settles;
  - Ruling 25/27/28: the re-run's transfer carries the job's tenant, so the reaper's job check protects it;
  - Ruling 29: organisations made through create_org run jobs at once, bare tenant rows are frozen;
  - Ruling 30: the advisory-explanation cache is written through a SystemScope repo only, without tenant data, and MCP
    audits land on the person's chain;
  - settles act for the job's person, not the caller (a second member opens the PR; the submitter is charged).
"""
from __future__ import annotations

import ast
import datetime as dt
import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from remediation import obs
from remediation.agents.llm import MockLLM
from remediation.auth import AuthError, Principal
from remediation.metering.entitlements import Decision, Denied, Entitlements
from remediation.registry import MirrorMetaClient
from remediation.scm.local import LocalSCM
from remediation.service import NotApproved, NotFound, Service
from remediation.store import keys
from remediation.store.blobs import MemoryBlobStore
from remediation.store.errors import ScopeViolation
from remediation.store.factory import open_store
from remediation.store.item.jobs import ItemJobQueue
from remediation.store.memory_items import MemoryItemStore
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope
from remediation.worker import Worker
from conftest import KB, REPOS
from store_contract import SALT, Acc, ItemHooks, PostgresHooks

SRC = Path(__file__).resolve().parents[1] / "src" / "remediation"
UTC = dt.timezone.utc


# ---- harness -------------------------------------------------------------------------------------------------------
@pytest.fixture(params=["postgres", "memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def W(request, store, mirror, tmp_path, monkeypatch):
    """A metered Service on one backend. DynamoDB Local gets fresh tables per case (the worker claims across tenants,
    so cases must not see each other's queues); Postgres kills leftover jobs of the shared queue."""
    monkeypatch.setenv("PROFILE", "test")
    env = None
    if request.param == "postgres":
        from test_metering_flow import _kill_unfinished_jobs
        db, owner = request.getfixturevalue("db"), request.getfixturevalue("pg_urls")[0]
        _kill_unfinished_jobs(owner)
        ports = open_store("postgres", db=db, salt=SALT, backoff_base=0)
        hooks = PostgresHooks(db, owner)
    elif request.param == "memory":
        ports = open_store("memory", salt=SALT, backoff_base=0)
        hooks = ItemHooks("memory", ports)
    else:
        local = request.getfixturevalue("dynamodb_local")
        env = local.new_env()
        ports = open_store("dynamodb", client=local.client, env=env, salt=SALT, backoff_base=0)
        hooks = ItemHooks("dynamodb", ports)
    hooks.seed_plans()
    svc = Service(ports, store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"),
                  entitlements=Entitlements(ports))
    yield SimpleNamespace(backend=request.param, ports=ports, hooks=hooks, svc=svc, acc=Acc(ports),
                          items=getattr(ports, "items", None))
    if request.param == "postgres":
        _kill_unfinished_jobs(owner)
    elif env is not None:
        local.drop_env(env)


def person(W):
    email = f"p-{uuid.uuid4().hex[:10]}@example.com"
    a = W.acc.sign_in("github", uuid.uuid4().hex[:12], email, True, "P")
    tenant = W.ports.bind(PersonScope(a.id)).sessions.principal(a.id, None).tenant     # the personal organisation
    return SimpleNamespace(aid=a.id, tenant=tenant, email=email)


def org_with_member(W, role="member"):
    """An organisation owned by `owner` (create_org, Ruling 29) with `member` joined through a real invitation."""
    owner, member = person(W), person(W)
    org = W.acc.create_org(owner.aid, "org-" + uuid.uuid4().hex[:6])
    W.acc.accept_invite(member.aid, W.acc.invite(org, owner.aid, member.email, role))
    return org, owner, member


def project(W, tenant, aid=None, repo="py-yamlish"):
    return W.svc.add_project(tenant, "test", repo, f"org/{repo}-{uuid.uuid4().hex[:6]}", str(REPOS / repo), account_id=aid)


def submit(W, p, pid, key=None, tenant=None):
    return W.svc.submit(tenant or p.tenant, pid, "u", key or uuid.uuid4().hex, account_id=p.aid)[0]


def drain(W, tenant, jid):
    wk = Worker(W.svc, "wiring-worker", lease_seconds=60)
    for _ in range(20):
        j = W.svc.job(tenant, jid)
        if j["status"] in ("done", "dead"):
            return j
        wk.run_once()
    raise AssertionError("job did not finish")


def usage(W, aid):
    return W.ports.bind(PersonScope(aid)).ledger.status(aid)


def job_item(W, tenant, jid) -> dict:
    return W.ports.bind(SystemScope("probe")).jobs.get(tenant, jid)


def trail(W, tenant, jid) -> list[tuple[str, str | None]]:
    """The job's usage events (kind, reason) in lifecycle order, read by job (never through the live profile, which a
    deleted account no longer has): Postgres by job id, items under the job's stored email key."""
    if W.backend == "postgres":
        from sqlalchemy import create_engine, text
        e = create_engine(W.hooks.owner_url)
        try:
            with e.begin() as c:
                return [(r.kind, r.reason) for r in c.execute(
                    text("SELECT kind, reason FROM usage_events WHERE job_id = :j ORDER BY id"), {"j": jid})]
        finally:
            e.dispose()
    ek = job_item(W, tenant, jid)["email_key"]
    rank = {"reserve": 0, "consume": 1, "release": 1}
    evs = [i for i in W.hooks._all("ledger", f"U#E#{ek}", "EV#") if i.get("job_id") == jid]
    return [(i["kind"], i.get("reason")) for i in sorted(evs, key=lambda i: (i["ts"], rank[i["kind"]]))]


def reservation(W, tenant, jid) -> dict | None:
    """The job's reservation item (items only), by the job's stored email key."""
    return W.items.get(keys.reservation_key(job_item(W, tenant, jid)["email_key"], jid))


def counter(c, *labels):
    return c.labels(*labels)._value.get()


# ---- composition -----------------------------------------------------------------------------------------------------
def test_service_never_imports_db():
    """service.py, mcp/server.py and api/*.py reach storage only through the ports (no remediation.db, no SQL)."""
    files = [SRC / "service.py", SRC / "mcp" / "server.py", *sorted((SRC / "api").glob("*.py"))]
    for f in files:
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [("." * node.level) + (node.module or "")] + [f"{node.module}.{a.name}" for a in node.names]
            for m in mods:
                assert m not in ("remediation.db", "..db", ".db", "None.db") and not m.endswith("remediation.db"), (f, m)
                assert not m.startswith("sqlalchemy"), (f, m)
        assert ".db." not in f.read_text().replace("svc.db_last_sync", ""), f


def test_bootstrap_selects_one_shared_store_from_the_setting(tmp_path):
    """The split-brain guard is gone: REMEDIATION_STORE=memory builds a running service whose Service, Entitlements
    and billing all hold the SAME Store (the ledger the routes read is the one Service charges)."""
    from remediation import bootstrap
    (tmp_path / "account_identity_salt").write_text("s3cret-salt")
    env = {"SECRET_PROVIDER": "file", "SECRETS_DIR": str(tmp_path), "REMEDIATION_STORE": "memory", "PROFILE": "test",
           "SESSION_TTL_SECONDS": "120", "LOCAL_SCM_DIR": str(tmp_path / "scm")}
    svc = bootstrap.build_service(env)
    assert svc.metered and svc.storage.bind(PreAuthScope()).backend == "memory"
    assert svc.entitlements.store is svc.storage and svc.billing.store is svc.storage
    assert svc.storage.bind(PreAuthScope()).sessions.ttl_seconds == 120
    pats = bootstrap.build_pats(svc.storage)                                # PATs on the same store, any backend
    assert pats is not None and pats.store is svc.storage
    with pytest.raises(ValueError, match="REMEDIATION_STORE"):
        bootstrap.build_service({**env, "REMEDIATION_STORE": "sqlite"})
    with pytest.raises(ValueError, match="ARACHNE_ENV"):
        bootstrap.build_service({**env, "REMEDIATION_STORE": "dynamodb"})
    unmetered = bootstrap.build_service({**env, "SECRETS_DIR": str(tmp_path / "none")})
    assert not unmetered.metered and unmetered.storage.bind(PreAuthScope()).backend == "memory"


def test_prod_refuses_the_in_memory_store(tmp_path):
    """Memory is per process and lost on restart: the API, worker and MCP processes would each hold their own ledger
    and queue. Prod refuses to start on it; the dev/test profiles may use it."""
    from remediation import bootstrap
    from remediation.billing import ConfigError
    (tmp_path / "account_identity_salt").write_text("s3cret-salt")
    env = {"SECRET_PROVIDER": "file", "SECRETS_DIR": str(tmp_path), "REMEDIATION_STORE": "memory",
           "LOCAL_SCM_DIR": str(tmp_path / "scm")}
    for prod in ({**env, "PROFILE": "prod"}, env):                       # explicit prod, and unset (= prod)
        with pytest.raises(ConfigError, match="memory"):
            bootstrap.build_service(prod)
    for profile in ("dev", "test", "testbed"):
        assert bootstrap.build_service({**env, "PROFILE": profile}).storage.bind(PreAuthScope()).backend == "memory"


def test_browser_login_needs_a_stable_salt_and_restarts_keep_the_same_person(tmp_path, db, pg_urls):
    """No salt + browser login is refused in every profile (a per-process salt would make every restart sign the
    same person up again). With the configured salt, two fresh service instances over the same durable store resolve
    the returning person to the same account and the same allowance keys."""
    from remediation import bootstrap
    from remediation.billing import ConfigError
    nosalt = tmp_path / "nosalt"
    nosalt.mkdir()
    login = {"OIDC_CLIENT_ID": "web", "PROFILE": "dev", "SECRET_PROVIDER": "file", "LOCAL_SCM_DIR": str(tmp_path / "scm")}
    with pytest.raises(ConfigError, match="identity salt"):
        bootstrap.build_service({**login, "SECRETS_DIR": str(nosalt), "REMEDIATION_STORE": "memory"})
    sec = tmp_path / "sec"
    sec.mkdir()
    (sec / "account_identity_salt").write_text("restart-salt")
    (sec / "database_url").write_text(pg_urls[1])
    env = {**login, "SECRETS_DIR": str(sec), "REMEDIATION_STORE": "postgres"}
    sub, email = uuid.uuid4().hex[:12], f"back-{uuid.uuid4().hex[:8]}@example.com"
    seen = []
    for _ in range(2):                                                   # two process starts
        svc = bootstrap.build_service(env)
        acct = svc.storage.bind(PreAuthScope()).accounts.sign_in("cognito", sub, email, True, "Back")
        seen.append((acct.id, svc.storage.bind(SystemScope("probe")).ledger.keys_for(acct.id)))
    assert seen[0] == seen[1]


def test_worker_runs_job_on_memory_store(store, mirror, tmp_path, monkeypatch):
    monkeypatch.setenv("PROFILE", "test")
    ports = open_store("memory", salt=SALT, backoff_base=0)
    svc = Service(ports, store, MirrorMetaClient(mirror.url), mirror.url, KB, MockLLM(), LocalSCM(tmp_path / "scm"))
    a = Acc(ports).sign_in("github", "1", "worker@example.com", True, "W")
    org = Acc(ports).create_org(a.id, "w-org")
    pid = svc.add_project(org, "test", "py-yamlish", "org/py-yamlish", str(REPOS / "py-yamlish"))
    jid, created = svc.submit(org, pid, "u", "k1")
    assert created and svc.submit(org, pid, "u", "k1") == (jid, False)
    w = Worker(svc, "mem-worker", lease_seconds=60)
    assert w.run_once() is True and w.run_once() is False
    j = svc.job(org, jid)
    assert (j["status"], j["outcome"], j["attempts"]) == ("done", "verified", 1)
    assert svc.job_approvals(org, jid) == {"open_pr": "pending"} and svc.job_events(org, jid)


# ---- metering scenarios (test_metering_flow.py) on every backend -----------------------------------------------------
def test_quota_at_the_limit_idempotent_resubmit_and_metrics(W):
    a = person(W)
    pid = project(W, a.tenant, a.aid)
    ok0, ref0 = counter(obs.USAGE_RESERVATIONS, "ok"), counter(obs.QUOTA_REFUSALS, "quota_exhausted")
    ks = [uuid.uuid4().hex for _ in range(3)]
    jids = [submit(W, a, pid, k) for k in ks]
    assert W.svc.submit(a.tenant, pid, "u", ks[0], account_id=a.aid) == (jids[0], False)   # no second reservation
    with pytest.raises(Denied) as e:
        submit(W, a, pid)
    assert e.value.decision.code == "quota_exhausted"
    s = usage(W, a.aid)
    assert (s.allowance, s.reserved, s.consumed, s.remaining) == (3, 3, 0, 0)
    assert counter(obs.USAGE_RESERVATIONS, "ok") == ok0 + 3                # counted once per reservation
    assert counter(obs.QUOTA_REFUSALS, "quota_exhausted") == ref0 + 1


@pytest.mark.parametrize("repo,outcome", [("py-nofix", "no_fix_available"), ("py-red-baseline", "unverifiable")])
def test_job_without_pr_releases(W, repo, outcome):
    a = person(W)
    jid = submit(W, a, project(W, a.tenant, a.aid, repo))
    assert usage(W, a.aid).reserved == 1
    assert drain(W, a.tenant, jid)["outcome"] == outcome
    assert trail(W, a.tenant, jid) == [("reserve", None), ("release", outcome)]
    s = usage(W, a.aid)
    assert (s.reserved, s.consumed, s.remaining) == (0, 0, 3)


def test_dead_job_releases(W, monkeypatch):
    a = person(W)
    jid = submit(W, a, project(W, a.tenant, a.aid))
    monkeypatch.setattr(W.svc, "execute_job", lambda job: (_ for _ in ()).throw(ConnectionError("down")))
    j = drain(W, a.tenant, jid)
    assert (j["status"], j["attempts"]) == ("dead", 3)
    assert trail(W, a.tenant, jid)[-1] == ("release", "dead") and usage(W, a.aid).reserved == 0


def test_second_member_opens_the_pr_and_the_submitter_is_charged_once(W):
    """A (member) submits; B (the owner) opens the PR: the settles act for the job's person, so A's use
    is consumed exactly once and B's allowance is untouched."""
    org, b, a = org_with_member(W)
    pid = project(W, org, b.aid)
    jid = submit(W, a, pid, tenant=org)
    assert drain(W, org, jid)["outcome"] == "verified"
    assert trail(W, org, jid) == [("reserve", None)]                  # held for the human
    pr1 = W.svc.open_pr(org, jid, "b", account_id=b.aid)          # no separate approval: review happens on the git host
    assert W.svc.job_approvals(org, jid) == {"open_pr": "approved"}   # opening is recorded as the person's decision
    pr2 = W.svc.open_pr(org, jid, "b", account_id=b.aid)
    assert pr1.url == pr2.url and pr1.created and not pr2.created
    sa, sb = usage(W, a.aid), usage(W, b.aid)
    assert (sa.consumed, sa.reserved, sa.remaining) == (1, 0, 2) and (sb.consumed, sb.reserved) == (0, 0)
    assert [k for k, _ in trail(W, org, jid)] == ["reserve", "consume"]


def test_reject_open_pr_releases(W):
    a = person(W)
    jid = submit(W, a, project(W, a.tenant, a.aid))
    assert drain(W, a.tenant, jid)["outcome"] == "verified"
    W.svc.decide(a.tenant, jid, "open_pr", False, "human")
    assert trail(W, a.tenant, jid)[-1] == ("release", "rejected_open_pr") and usage(W, a.aid).reserved == 0


def test_major_bump_reject_releases_and_approved_rerun_is_one_use_held_with_its_tenant(W):
    a = person(W)
    pid = project(W, a.tenant, a.aid, "npm-http-major")
    rej = submit(W, a, pid)
    assert drain(W, a.tenant, rej)["outcome"] == "needs_approval"
    W.svc.decide(a.tenant, rej, "major_bump", False, "human")
    assert trail(W, a.tenant, rej)[-1] == ("release", "rejected_major_bump")

    jid = submit(W, a, pid)
    assert drain(W, a.tenant, jid)["outcome"] == "needs_approval"
    new = W.svc.decide(a.tenant, jid, "major_bump", True, "human")[0]
    assert new and new != jid and trail(W, a.tenant, jid)[-1] == ("release", "superseded")
    assert usage(W, a.aid).reserved == 1
    if W.items is not None:
        # Ruling 25/28: the transfer wrote the re-run's tenant on its reservation, so the reaper's ConditionCheck on
        # the job protects it even when no `keep` list is given (and with zero ages every reservation is old enough)
        assert reservation(W, a.tenant, new)["tenant_id"] == a.tenant
        assert W.ports.bind(SystemScope("reaper")).ledger.reap(keep=(), max_age=dt.timedelta(0),
                                                               hold_age=dt.timedelta(0)) == 0
        assert reservation(W, a.tenant, new)["state"] == "RESERVED"
    assert drain(W, a.tenant, new)["outcome"] == "verified"
    W.svc.decide(a.tenant, new, "open_pr", True, "human")
    W.svc.open_pr(a.tenant, new, "u", account_id=a.aid)
    s = usage(W, a.aid)
    assert (s.consumed, s.reserved) == (1, 0)


def test_approving_a_major_bump_at_the_limit_moves_the_use(W):
    a = person(W)
    pid = project(W, a.tenant, a.aid, "npm-http-major")
    jid = submit(W, a, pid)
    assert drain(W, a.tenant, jid)["outcome"] == "needs_approval"
    submit(W, a, project(W, a.tenant, a.aid)), submit(W, a, project(W, a.tenant, a.aid, "py-nofix"))
    assert usage(W, a.aid).remaining == 0
    new = W.svc.decide(a.tenant, jid, "major_bump", True, "human")[0]
    assert new and trail(W, a.tenant, jid)[-1] == ("release", "superseded")
    s = usage(W, a.aid)
    assert (s.reserved, s.remaining) == (3, 0)


def test_refused_rerun_leaves_the_approval_pending_and_the_use_held(W, monkeypatch):
    a = person(W)
    jid = submit(W, a, project(W, a.tenant, a.aid, "npm-http-major"))
    assert drain(W, a.tenant, jid)["outcome"] == "needs_approval"
    real = W.svc.require

    def frozen(account_id, action, tenant):
        raise Denied(Decision(False, "org_frozen", {}))
    monkeypatch.setattr(W.svc, "require", frozen)
    with pytest.raises(Denied):
        W.svc.decide(a.tenant, jid, "major_bump", True, "human")
    assert [x["kind"] for x in W.svc.approvals(a.tenant) if str(x["job_id"]) == jid] == ["major_bump"]
    assert [k for k, _ in trail(W, a.tenant, jid)] == ["reserve"]
    monkeypatch.setattr(W.svc, "require", real)
    assert W.svc.decide(a.tenant, jid, "major_bump", True, "human")[0]
    assert usage(W, a.aid).reserved == 1


def test_frozen_org_denies_writes_and_reserves_nothing(W):
    org, owner, member = org_with_member(W)
    pid = project(W, org, owner.aid)
    W.acc.delete_account(owner.aid)
    with pytest.raises(Denied) as e:
        submit(W, member, pid, tenant=org)
    assert e.value.decision.code == "org_frozen" and usage(W, member.aid).reserved == 0
    with pytest.raises(Denied):
        W.svc.open_pr(org, str(uuid.uuid4()), "u", account_id=member.aid)


def test_not_a_member_and_foreign_project_are_refused(W):
    a, b = person(W), person(W)
    pid = project(W, a.tenant, a.aid)
    with pytest.raises(Denied) as e:
        W.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex, account_id=b.aid)
    assert e.value.decision.code == "not_a_member"
    with pytest.raises(NotFound):                               # A's project id in B's organisation
        submit(W, b, pid)
    assert usage(W, b.aid).reserved == 0 and W.svc.job(b.tenant, str(uuid.uuid4())) is None


def test_reaper_releases_an_orphan_and_keeps_a_queued_job(W):
    a = person(W)
    pid = project(W, a.tenant, a.aid)
    orphan = str(uuid.uuid4())
    W.ports.bind(PersonScope(a.aid)).ledger.reserve(a.aid, orphan, dt.datetime.now(UTC) - dt.timedelta(hours=2))
    queued = submit(W, a, pid)                                     # never claimed: still queued
    assert W.svc.reap_usage() >= 1
    assert usage(W, a.aid).reserved == 1
    assert [k for k, _ in trail(W, a.tenant, queued)] == ["reserve"]


def test_scans_and_findings_are_free_and_listed_with_their_project(W):
    a = person(W)
    pid = project(W, a.tenant, a.aid)
    found = W.svc.find_affected(a.tenant, pid)
    assert any(f["package"] == "acme-yamlish" for f in found)
    rows = W.svc.findings(a.tenant)
    assert {(r["package"], r["project_id"], r["project_name"]) for r in rows} >= {("acme-yamlish", pid, "py-yamlish")}
    W.svc.find_affected(a.tenant, pid)                                     # re-scan: upsert, no duplicates
    assert len(W.svc.findings(a.tenant)) == len(rows)
    s = usage(W, a.aid)
    assert (s.reserved, s.consumed) == (0, 0)


def test_unmetered_only_without_a_person_outside_prod(W, monkeypatch):
    a = person(W)
    pid = project(W, a.tenant, a.aid)
    jid, created = W.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex)       # test profile: no person, no use
    assert created and usage(W, a.aid).reserved == 0 and W.svc.job(a.tenant, jid)["account_id"] is None
    monkeypatch.setenv("PROFILE", "prod")
    with pytest.raises(PermissionError, match="account required"):
        W.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex)
    jid = submit(W, a, pid)
    assert usage(W, a.aid).reserved == 1 and str(W.svc.job(a.tenant, jid)["account_id"]) == a.aid


def test_cli_reap_usage_runs_on_the_selected_backend(W, monkeypatch, capsys):
    from remediation import cli
    a = person(W)
    orphan = str(uuid.uuid4())
    W.ports.bind(PersonScope(a.aid)).ledger.reserve(a.aid, orphan, dt.datetime.now(UTC) - dt.timedelta(hours=2))
    monkeypatch.setattr("remediation.bootstrap.build_service", lambda env=None: W.svc)
    assert cli.main(["reap-usage"]) == 0
    assert int(capsys.readouterr().out.strip()) >= 1 and usage(W, a.aid).reserved == 0


def test_concurrent_submits_cannot_take_the_slot_a_rerun_frees(W):
    """The re-run's transfer releases and reserves in ONE transaction: submits hammering at the limit never win."""
    import threading
    a = person(W)
    pid = project(W, a.tenant, a.aid, "npm-http-major")
    jid = submit(W, a, pid)
    assert drain(W, a.tenant, jid)["outcome"] == "needs_approval"
    for _ in range(2):
        W.ports.bind(PersonScope(a.aid)).ledger.reserve(a.aid, str(uuid.uuid4()))
    assert usage(W, a.aid).remaining == 0
    stop, won, errors = threading.Event(), [], []

    def hammer():
        while not stop.is_set():
            try:
                W.svc.submit(a.tenant, pid, "u", uuid.uuid4().hex, account_id=a.aid)
                won.append(1)
            except Denied:
                pass
            except Exception as e:  # noqa: BLE001
                errors.append(repr(e))

    ts = [threading.Thread(target=hammer) for _ in range(4)]
    [t.start() for t in ts]
    try:
        new = W.svc.decide(a.tenant, jid, "major_bump", True, "human")
    finally:
        stop.set()
        [t.join() for t in ts]
    assert new and not won and not errors, (won, errors)
    s = usage(W, a.aid)
    assert (s.reserved, s.remaining) == (3, 0)


# ---- Ruling 23/28: a deleted account's job still settles, through the key stored on the job --------------------------
def test_deleted_account_jobs_still_settle_by_the_stored_key(W):
    """A (a member of B's organisation) submits three jobs and deletes their account. The worker's settle releases
    one, B's rejection releases another (release_usage) and B's PR consumes the third, all through the allowance key
    the job item stored at enqueue (the live profile, and so keys_for, are gone): none is left RESERVED, and the PR
    is consumed, not released."""
    org, b, a = org_with_member(W)
    verified, rejected = (submit(W, a, project(W, org, b.aid), tenant=org) for _ in range(2))
    for j in (verified, rejected):
        assert drain(W, org, j)["outcome"] == "verified"
    released = submit(W, a, project(W, org, b.aid, "py-nofix"), tenant=org)  # queued: runs only after the delete
    assert job_item(W, org, released)["status"] == "queued"
    if W.items is not None:
        assert job_item(W, org, verified)["email_key"] and reservation(W, org, verified)["awaiting_approval"] is True
    W.acc.delete_account(a.aid)
    with pytest.raises(LookupError):
        W.ports.bind(SystemScope("probe")).ledger.keys_for(a.aid)          # the live keys are gone
    assert drain(W, org, released)["outcome"] == "no_fix_available"          # Service._settle
    assert trail(W, org, released) == [("reserve", None), ("release", "no_fix_available")]
    W.svc.decide(org, rejected, "open_pr", False, "b")                       # Service.release_usage
    assert trail(W, org, rejected) == [("reserve", None), ("release", "rejected_open_pr")]
    W.svc.decide(org, verified, "open_pr", True, "b")
    assert W.svc.open_pr(org, verified, "b", account_id=b.aid).created      # Service._consume
    assert trail(W, org, verified) == [("reserve", None), ("consume", None)]
    if W.items is not None:
        assert [reservation(W, org, j)["state"] for j in (released, rejected, verified)] == ["RELEASED", "RELEASED",
                                                                                            "CONSUMED"]


def test_deleted_account_verified_job_is_held_by_the_stored_key(W):
    """The worker's SUCCESS settle (mark_awaiting) for a person deleted while the job was queued: the hold is set
    through the job's stored key (not keys_for, which is gone), so the use is kept for the approval hold age and the
    later PR consumes it."""
    org, b, a = org_with_member(W)
    jid = submit(W, a, project(W, org, b.aid), tenant=org)
    assert job_item(W, org, jid)["status"] == "queued"
    W.acc.delete_account(a.aid)
    assert drain(W, org, jid)["outcome"] == "verified"                       # Service._settle -> mark_awaiting
    if W.items is not None:
        r = reservation(W, org, jid)
        assert (r["state"], r["awaiting_approval"]) == ("RESERVED", True)
        # held for the approval hold age: a reaper with a zero job age and no keep list leaves it
        W.ports.bind(SystemScope("reaper")).ledger.reap(keep=(), max_age=dt.timedelta(0))
        assert reservation(W, org, jid)["state"] == "RESERVED"
    W.svc.decide(org, jid, "open_pr", True, "b")
    assert W.svc.open_pr(org, jid, "b", account_id=b.aid).created
    assert trail(W, org, jid) == [("reserve", None), ("consume", None)]


def test_find_affected_writes_the_inventory_the_advisory_fan_out_matches(W):
    """Ruling 30 end to end: the dependencies find_affected reads from a real repo are indexed so that a real synced
    advisory's package fans out to this project (without the inventory write the fan-out finds nothing)."""
    if W.items is None:
        pytest.skip("Postgres has no dependency inventory or advisory fan-out")
    a = person(W)
    pid = project(W, a.tenant, a.aid)
    sysrepo = W.ports.bind(SystemScope("sync")).advisories
    adv = W.svc.vulns.by_package("PyPI", "acme-yamlish")[0]
    sysrepo.put(adv, dt.datetime.now(UTC))                                  # the sync writer's own keying
    pkgs = [(af.ecosystem, af.name) for af in adv.affected]
    assert all((a.tenant, pid) not in sysrepo.affected_tenants(e, n) for e, n in pkgs)
    W.svc.find_affected(a.tenant, pid)
    assert any((a.tenant, pid) in sysrepo.affected_tenants(e, n) for e, n in pkgs)


def test_job_views_never_show_the_allowance_keys(W):
    """The job item keeps the person's salted allowance keys (Ruling 23); the API never shows them."""
    from remediation.api.app import create_app
    a = person(W)
    jid = submit(W, a, project(W, a.tenant, a.aid))
    v = Validator()
    h = v.issue(Principal(f"account:{a.aid}", a.tenant, frozenset({"jobs:read"}), {}, a.aid, "bearer"))
    c = TestClient(create_app(W.svc, v, "https://wb.test", None), raise_server_exceptions=False)
    one, listed = c.get(f"/api/jobs/{jid}", headers=h), c.get("/api/jobs", headers=h)
    assert one.status_code == 200 and listed.status_code == 200 and listed.json()[0]["id"] == jid
    for body in (one.json(), listed.json()[0]):
        assert not {"email_key", "identity_key", "result_ref"} & set(body)
    if W.items is not None:
        ek = job_item(W, a.tenant, jid)["email_key"]
        assert ek and ek not in one.text and ek not in listed.text


# ---- Ruling 29: real organisations run jobs, bare tenant rows do not ---------------------------------------------------
def test_create_org_tenant_runs_jobs_and_a_bare_tenant_is_frozen(W):
    a = person(W)
    org = W.acc.create_org(a.aid, "fresh")
    jid = submit(W, a, project(W, org, a.aid), tenant=org)
    assert job_item(W, org, jid)["status"] == "queued" and usage(W, a.aid).reserved == 1
    bare = W.ports.bind(SystemScope("test")).tenants.create_tenant("bare")
    pid = W.svc.add_project(bare, "test", "p", f"org/p-{uuid.uuid4().hex[:6]}", str(REPOS / "py-yamlish"))
    with pytest.raises(Denied) as e:                              # unmetered (no person): the port refuses it frozen
        W.svc.submit(bare, pid, "webhook", uuid.uuid4().hex)
    assert e.value.decision.code == "org_frozen"


# ---- Ruling 30 + MCP on the ports ------------------------------------------------------------------------------------
class Validator:
    issuer = "https://idp.test"

    def __init__(self):
        self.tokens: dict[str, Principal] = {}

    def issue(self, p: Principal) -> dict:
        tok = uuid.uuid4().hex
        self.tokens[tok] = p
        return {"Authorization": f"Bearer {tok}"}

    def validate(self, token):
        if token not in self.tokens:
            raise AuthError("invalid token")
        return self.tokens[token]


def mcp_for(W):
    from remediation.mcp.server import TOOLS, create_app
    v = Validator()
    return TestClient(create_app(W.svc, v, "https://mcp.test"), raise_server_exceptions=False), v, \
        frozenset(t["scope"] for t in TOOLS.values())


def mcp_call(c, h, name, **args):
    r = c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                        "params": {"name": name, "arguments": args}})
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return bool(res.get("isError")), json.loads(res["content"][0]["text"])


def test_mcp_tools_on_the_ports_are_metered_isolated_and_audited_on_the_person_chain(W):
    a, b = person(W), person(W)
    c, v, scopes = mcp_for(W)
    ha = v.issue(Principal(f"account:{a.aid}", a.tenant, scopes, {}, a.aid, "bearer"))
    hb = v.issue(Principal(f"account:{b.aid}", b.tenant, scopes, {}, b.aid, "bearer"))
    pid = project(W, a.tenant, a.aid)
    err, out = mcp_call(c, ha, "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex)
    assert not err and out["created"] and out["usage"]["reserved"] == 1
    jid = out["job_id"]
    assert drain(W, a.tenant, jid)["outcome"] == "verified"
    err, st = mcp_call(c, ha, "job_status", job_id=jid)
    assert not err and st["approvals"] == {"open_pr": "pending"} and st["status"] == "done"
    nf = (True, {"error": "not_found"})
    assert mcp_call(c, hb, "job_status", job_id=jid) == nf
    assert mcp_call(c, hb, "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex) == nf
    assert mcp_call(c, hb, "pr_open", job_id=jid) == nf
    err, pr = mcp_call(c, ha, "pr_open", job_id=jid)
    assert not err and pr["created"] and pr["usage"]["consumed"] == 1
    assert usage(W, b.aid).reserved == 0
    if W.items is not None:     # spec 2.7: MCP audits on the person chain A#a (tenant still recorded)
        log = W.ports.bind(SystemScope("probe")).audit
        mine = [e for e in log.entries(f"A#{a.aid}", limit=1000) if e["action"] == "mcp.call"]
        assert len(mine) == 3 and all(e["tenant_id"] == a.tenant for e in mine)   # A's three calls
        assert not [e for e in log.entries(f"T#{a.tenant}", limit=1000) if e["action"].startswith("mcp.")]


def mcp_rpc(c, h, method, params=None):
    return c.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def test_mcp_auth_on_the_ports_members_roles_deleted_accounts(W):
    """Membership and the LIVE role are read through the person-bound session repo on every backend: another
    organisation and a deleted account are 403 (never a 500), a viewer cannot act and reserves nothing, and the refusal
    is audited on the viewer's own chain."""
    c, v, scopes = mcp_for(W)
    org, owner, viewer = org_with_member(W, "viewer")
    other = person(W)
    pid = project(W, org, owner.aid)
    hv = v.issue(Principal(f"account:{viewer.aid}", org, scopes, {}, viewer.aid, "bearer"))
    tools = {t["name"] for t in mcp_rpc(c, hv, "tools/list").json()["result"]["tools"]}
    assert "fix_submit" not in tools and "job_status" in tools
    r = mcp_rpc(c, hv, "tools/call", {"name": "fix_submit", "arguments": {"project_id": pid, "idempotency_key": uuid.uuid4().hex}})
    assert r.status_code == 403 and usage(W, viewer.aid).reserved == 0 and usage(W, owner.aid).reserved == 0
    if W.items is not None:
        log = W.ports.bind(SystemScope("probe")).audit
        assert [e["action"] for e in log.entries(f"A#{viewer.aid}", limit=100) if e["action"].startswith("mcp.")] == ["mcp.denied"]
    foreign = v.issue(Principal(f"account:{other.aid}", org, scopes, {}, other.aid, "bearer"))     # not a member
    assert mcp_rpc(c, foreign, "tools/list").status_code == 403
    nowhere = v.issue(Principal(f"account:{other.aid}", str(uuid.uuid4()), scopes, {}, other.aid, "bearer"))
    assert mcp_rpc(c, nowhere, "tools/list").status_code == 403
    gone = person(W)
    hg = v.issue(Principal(f"account:{gone.aid}", gone.tenant, scopes, {}, gone.aid, "bearer"))
    assert mcp_rpc(c, hg, "tools/list").status_code == 200
    W.acc.delete_account(gone.aid)
    assert mcp_rpc(c, hg, "tools/list").status_code == 403


def test_mcp_claimless_token_signs_in_through_the_preauth_account_repo(W):
    """A verified token with sub + email but no account/tenant claims resolves through the pre-auth-bound AccountRepo
    (as bootstrap wires it): first call signs up, later calls are the same person in their personal organisation."""
    from remediation.mcp.server import TOOLS, create_app
    v = Validator()
    c = TestClient(create_app(W.svc, v, "https://mcp.test", accounts=W.ports.bind(PreAuthScope()).accounts),
                   raise_server_exceptions=False)
    scopes = frozenset(t["scope"] for t in TOOLS.values())
    sub, email = uuid.uuid4().hex[:12], f"mcp-{uuid.uuid4().hex[:8]}@example.com"
    p = Principal(sub, "", scopes, {"sub": sub, "email": email, "email_verified": True}, None, "bearer")
    h1, h2 = v.issue(p), v.issue(p)
    assert mcp_call(c, h1, "advisories_latest", limit=1)[0] is False
    acct = W.ports.bind(PreAuthScope()).accounts.account_by_email(email)
    assert acct is not None
    tenant = W.ports.bind(PersonScope(acct.id)).sessions.principal(acct.id, None).tenant
    pid = project(W, tenant, acct.id)
    err, out = mcp_call(c, h2, "fix_submit", project_id=pid, idempotency_key=uuid.uuid4().hex)
    assert not err and out["created"] and usage(W, acct.id).reserved == 1


def test_advisory_explain_cache_is_system_written_and_never_holds_tenant_data(W):
    a = person(W)
    pid = project(W, a.tenant, a.aid)
    W.svc.find_affected(a.tenant, pid)
    c, v, scopes = mcp_for(W)
    h = v.issue(Principal(f"account:{a.aid}", a.tenant, scopes, {}, a.aid, "bearer"))
    adv = W.svc.vulns.by_package("PyPI", "acme-yamlish")[0]
    err, first = mcp_call(c, h, "advisory_explain", advisory_id=adv.id, project_id=pid)
    assert not err and first["cached"] is False and first["project"]["findings"][0]["package"] == "acme-yamlish"
    err, second = mcp_call(c, h, "advisory_explain", advisory_id=adv.id)
    assert not err and "project" not in second
    if W.items is None:          # no shared cache on Postgres (no advisories table): always generated
        assert second["cached"] is False
        return
    assert second["cached"] is True and second["fix_guidance"] == first["fix_guidance"]
    stored = W.ports.bind(SystemScope("probe")).advisories.get_explanation(f"{adv.id}#template")
    assert "project" not in stored and pid not in json.dumps(stored) and a.tenant not in json.dumps(stored)
    with pytest.raises(ScopeViolation):          # a tenant scope can never write the shared cache
        W.ports.bind(TenantScope(a.tenant, a.aid)).advisories.put_explanation(f"{adv.id}#template", {"x": 1})
    W.svc.cache_explanation("NOSTAMP-1", {"version": None, "summary": "old"})    # no version: never a hit
    assert W.svc.cached_explanation("NOSTAMP-1", None) is None
    assert W.svc.cached_explanation(adv.id, "h:another-version") is None           # a changed advisory: regenerated


# ---- results that cannot be stored, per-attempt blobs ---------------------------------------------------------------
def test_unstorable_result_dead_letters_and_gives_the_held_use_back(W, monkeypatch):
    if W.items is None:
        pytest.skip("the item job carries at most 300 kB of result; Postgres has no such limit")
    a = person(W)
    jid = submit(W, a, project(W, a.tenant, a.aid))
    big = {"outcome": "verified", "gates": [], "blob": "x" * 400_000}
    monkeypatch.setattr("remediation.service.run_pipeline", lambda *a_, **k: big)
    j = drain(W, a.tenant, jid)
    assert j["status"] == "dead"
    assert trail(W, a.tenant, jid) == [("reserve", None), ("release", "dead")] and usage(W, a.aid).reserved == 0


def test_large_results_get_one_blob_per_attempt():
    """A stalled worker of an earlier attempt writes its own object, never the current holder's (Task 34 concern)."""
    from remediation.store.item.accounts import ItemAccountRepo
    items, blobs = MemoryItemStore(), MemoryBlobStore()
    t, j = "t1", str(uuid.uuid4())
    from remediation.store.items import Put
    meta = ItemAccountRepo._meta(t, "org", "2026-01-01T00:00:00.000000Z")
    meta.update(owner_count=1, max_concurrency=2)
    items.write(Put(keys.tenant_meta_key(t), meta))
    items.write(Put(keys.project_key(t, "p1"), {"type": "project", "project_id": "p1", "name": "p"}))
    q = ItemJobQueue(items, SystemScope("worker"), blobs=blobs, backoff_base=0)
    q.enqueue(t, "p1", "k", {}, job_id=j)
    big = {"outcome": "verified", "blob": "y" * 400_000}
    refs = []
    for attempt in (1, 2):
        claimed = q.claim("w", 60)
        assert claimed["attempts"] == attempt
        if attempt == 1:
            q.fail(t, j, "w", "retry me")
            continue
        assert q.complete(t, j, "w", "verified", big) is True
        refs.append(q.get(t, j)["result_ref"])
    assert refs == [f"s3://memory/{t}/{j}/2.json"] and q.get(t, j)["result"]["blob"] == big["blob"]


def test_a_rejected_fix_never_opens_a_pr(W):
    org, b, a = org_with_member(W)
    jid = submit(W, a, project(W, org, b.aid), tenant=org)
    assert drain(W, org, jid)["outcome"] == "verified"
    W.svc.decide(org, jid, "open_pr", False, "b")
    with pytest.raises(NotApproved):
        W.svc.open_pr(org, jid, "b", account_id=b.aid)

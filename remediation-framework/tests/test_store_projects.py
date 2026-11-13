"""TenantRepo, ProjectRepo, FindingRepo, SyncRunRepo and WebhookDeliveryRepo (Task 36): the shared contract
(store_contract.PROJECT_CASES) over Postgres, the in-memory item engine and DynamoDB Local, plus the item-only
mechanics: the `A#actor/LIMITS` serialisation of connects (spec 2.5), the findings severity index (GSI2 `T#t#FIND`),
forged list cursors, the `DEP#` inventory index, webhook-delivery TTL and the tenant meta a system-created tenant gets."""
import datetime as dt
import uuid

import pytest

from store_contract import PROJECT_CASES, run_projects_contract, store_backend  # noqa: F401  (store_backend is a fixture)


@pytest.mark.parametrize("name", sorted(PROJECT_CASES))
def test_projects_contract(store_backend, name):  # noqa: F811
    store, hooks = store_backend
    PROJECT_CASES[name](store, hooks)


def test_run_projects_contract_runs_every_case(store_backend):  # noqa: F811
    run_projects_contract(*store_backend)


# Item backends only -------------------------------------------------------------------------------------------------
from remediation.store import keys  # noqa: E402
from remediation.store.errors import ScopeViolation  # noqa: E402
from remediation.store.items import Add, Update  # noqa: E402
from remediation.store.scopes import SystemScope, TenantScope  # noqa: E402
from store_contract import SALT, _finding, _new_tenant, _projects  # noqa: E402


@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def item_store(request):
    from remediation.store.factory import open_store
    if request.param == "memory":
        return open_store("memory", salt=SALT)
    local = request.getfixturevalue("dynamodb_local")
    return open_store("dynamodb", client=local.client, env="local", salt=SALT)


def test_create_tenant_meta_shape(item_store):
    tid = item_store.bind(SystemScope("t")).tenants.create_tenant(f"org-{uuid.uuid4().hex[:8]}", max_concurrency=4)
    meta = item_store.items.get(keys.tenant_meta_key(tid))
    assert meta["GSI1PK"] == "TENANTS" and meta["GSI1SK"] == tid
    assert int(meta["running"]) == 0 and int(meta["max_concurrency"]) == 4 and int(meta["owner_count"]) == 0
    with pytest.raises(ValueError):
        item_store.bind(SystemScope("t")).tenants.create_tenant("x", max_concurrency=0)


def test_connect_interleaved_with_limits_bump_retries(item_store):
    """Another connect by the same person commits between this one's LIMITS read and its transaction: the v condition
    cancels the transaction and the connect re-reads (spec 2.5), rather than committing against a stale count."""
    tid, aid = _new_tenant(item_store), str(uuid.uuid4())
    items, real_get, reads = item_store.items, item_store.items.get, []
    lk = keys.limits_key(aid)

    def get(key, consistent=True):
        got = real_get(key, consistent)
        if key == lk:
            reads.append(got)
            if len(reads) == 1:
                items.write(Update(lk, [Add("v", 1)]))  # the racing connect's bump lands now
        return got

    items.get = get
    try:
        pid = _projects(item_store, tid, aid).add_project(tid, "web", "org/web")
    finally:
        del items.get
    assert len(reads) == 2  # the first attempt lost on LIMITS v and was retried
    assert int(real_get(lk)["v"]) == 2
    assert _projects(item_store, tid).get(tid, pid)["repo"] == "org/web"


def test_resave_does_not_bump_limits(item_store):
    tid, aid = _new_tenant(item_store), str(uuid.uuid4())
    pr = _projects(item_store, tid, aid)
    pr.add_project(tid, "web", "org/web")
    pr.add_project(tid, "web2", "org/web")
    assert int(item_store.items.get(keys.limits_key(aid))["v"]) == 1


def test_add_project_needs_existing_tenant(item_store):
    ghost = str(uuid.uuid4())
    with pytest.raises(LookupError):
        _projects(item_store, ghost).add_project(ghost, "web", "org/web")
    assert item_store.items.get(keys.repo_unique_key(ghost, "org/web")) is None


def test_new_project_defaults(item_store):
    tid = _new_tenant(item_store)
    pr = _projects(item_store, tid)
    got = pr.get(tid, pr.add_project(tid, "web", "org/web", local_path="/tmp/x", scm="gitlab"))
    assert got["mode"] == "suggest" and got["generate_tests"] is True
    assert got["scm_provider"] == "gitlab" and got["local_path"] == "/tmp/x" and got["params"] == {}


def test_findings_list_severity_desc_paginated(item_store):
    tid = _new_tenant(item_store)
    pid = _projects(item_store, tid).add_project(tid, "web", "org/web")
    other = _projects(item_store, tid).add_project(tid, "api", "org/api")
    fr = item_store.bind(TenantScope(tid)).findings
    sev = ["LOW", "CRITICAL", "MODERATE", "HIGH", "UNKNOWN", "CRITICAL", "HIGH"]
    for i, s in enumerate(sev):
        fr.upsert(tid, pid, _finding(adv=f"GHSA-{i}", severity=s))
        fr.upsert(tid, other, _finding(adv=f"GHSA-o{i}", severity=s))
    rank = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "LOW": 1, "UNKNOWN": 0}
    seen, cursor = [], None
    while True:
        rows, cursor = fr.list(tid, project_id=pid, limit=2, cursor=cursor)
        assert len(rows) <= 2 and all(r["project_id"] == pid for r in rows)
        seen += rows
        if cursor is None:
            break
    assert sorted(r["advisory"] for r in seen) == sorted(f"GHSA-{i}" for i in range(len(sev)))
    ranks = [rank[r["severity"]] for r in seen]
    assert ranks == sorted(ranks, reverse=True)
    rows, _ = fr.list(tid, severity_min="HIGH", limit=100)
    assert len(rows) == 8 and {r["severity"] for r in rows} == {"CRITICAL", "HIGH"}
    with pytest.raises(ValueError):
        fr.list(tid, severity_min="SEVERE")
    with pytest.raises(ValueError):
        fr.list(tid, limit=0)


def test_finding_upsert_keeps_severity_index(item_store):
    tid = _new_tenant(item_store)
    pid = _projects(item_store, tid).add_project(tid, "web", "org/web")
    fr = item_store.bind(TenantScope(tid)).findings
    f = _finding(severity="LOW")
    fr.upsert(tid, pid, f)
    fr.upsert(tid, pid, {**f, "severity": "CRITICAL", "kev": True})
    item = item_store.items.get(keys.finding_key(tid, pid, f["package"], f["version"], f["advisory"]))
    assert item["severity"] == "LOW" and item["GSI2SK"].startswith("1#") and item["kev"] is True
    assert item["GSI2PK"] == f"T#{tid}#FIND"


def test_findings_forged_cursor_refused(item_store):
    import base64
    import json
    a, b = _new_tenant(item_store), _new_tenant(item_store)
    pb = _projects(item_store, b).add_project(b, "web", "org/web")
    for i in range(3):
        item_store.bind(TenantScope(b)).findings.upsert(b, pb, _finding(adv=f"GHSA-{i}"))
    _, cursor = item_store.bind(TenantScope(b)).findings.list(b, limit=1)
    assert cursor is not None
    with pytest.raises(ScopeViolation):  # b's cursor replayed under a
        item_store.bind(TenantScope(a)).findings.list(a, cursor=cursor)
    start = json.loads(base64.urlsafe_b64decode(cursor))
    for forged in ({**start, "GSI2PK": f"T#{a}#FIND"}, {**start, "PK": f"T#{a}"}):
        c = base64.urlsafe_b64encode(json.dumps(forged).encode()).decode()
        with pytest.raises(ScopeViolation):
            item_store.bind(TenantScope(a)).findings.list(a, cursor=c)
    for junk in ("not-base64!", base64.urlsafe_b64encode(b"[1]").decode()):
        with pytest.raises(ScopeViolation):
            item_store.bind(TenantScope(a)).findings.list(a, cursor=junk)


def test_upsert_inventory_writes_dep_index(item_store):
    a, b = _new_tenant(item_store), _new_tenant(item_store)
    pa = _projects(item_store, a).add_project(a, "web", "org/web")
    item_store.bind(TenantScope(a)).findings.upsert_inventory(a, pa, "npm", "lodash", "4.17.20")
    item_store.bind(TenantScope(a)).findings.upsert_inventory(a, pa, "npm", "lodash", "4.17.21")
    item = item_store.items.get(keys.dependency_key(a, pa, "npm", "lodash"))
    assert item["version"] == "4.17.21" and item["GSI1PK"] == "DEP#npm#lodash" and item["GSI1SK"] == f"T#{a}#{pa}"
    with pytest.raises(ScopeViolation):
        item_store.bind(TenantScope(b)).findings.upsert_inventory(a, pa, "npm", "lodash", "1")
    with pytest.raises(ScopeViolation):
        item_store.bind(TenantScope(a)).findings.upsert_inventory(a, pa, "npm", "a#b", "1")
    with pytest.raises(LookupError):
        item_store.bind(TenantScope(a)).findings.upsert_inventory(a, str(uuid.uuid4()), "npm", "lodash", "1")
    for v in ("git+https://x/y.git#abc", None, ""):  # any declared version, pinned or not
        item_store.bind(TenantScope(a)).findings.upsert_inventory(a, pa, "npm", "lodash", v)
        assert item_store.items.get(keys.dependency_key(a, pa, "npm", "lodash"))["version"] == v


def test_finding_key_parts_cannot_cross_fields(item_store):
    tid = _new_tenant(item_store)
    pid = _projects(item_store, tid).add_project(tid, "web", "org/web")
    for bad in ({"package": "a#1"}, {"version": "1#2"}, {"advisory": "GHSA#x"}, {"package": ""}):
        with pytest.raises(ScopeViolation):
            item_store.bind(TenantScope(tid)).findings.upsert(tid, pid, _finding(**bad))


def test_webhook_delivery_ttl_30_days(item_store):
    t0 = dt.datetime(2026, 11, 10, tzinfo=dt.timezone.utc)
    from remediation.store.item import ItemBackedStore
    store = ItemBackedStore(item_store.items, SALT, backend=item_store.backend, clock=lambda: t0)
    tid = _new_tenant(store)
    assert store.bind(TenantScope(tid)).webhook_deliveries.first_seen(tid, "d-1")
    item = store.items.get(keys.webhook_delivery_key(tid, "d-1"))
    assert int(item["ttl"]) == int((t0 + dt.timedelta(days=30)).timestamp())

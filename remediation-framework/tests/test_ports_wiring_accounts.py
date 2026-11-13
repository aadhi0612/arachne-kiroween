"""Task 38: accounts, sessions, metering and billing callers on the storage ports.

Every case runs on each backend `store_backend` yields (Postgres adapter, in-memory items, DynamoDB Local). The callers
are the real ones: the `/v1/usage` routes (store taken from `app.state.store`), `Entitlements(store)` and
`BillingService(store, provider)`. Parity is asserted on behaviour (status codes, plans, counters, audit events), and
isolation on the wired path: a caller bound to one person never reads or writes another person's or tenant's data.
"""
from __future__ import annotations

import datetime as dt
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from remediation.accounts.store import Forbidden
from remediation.api.app import create_app
from remediation.auth import USAGE_ADMIN, AuthError, Principal
from remediation.billing.placeholder import PlaceholderProvider
from remediation.billing.service import BillingService, CheckoutUrls, UnknownPlan
from remediation.metering.entitlements import Entitlements
from remediation.store.errors import Busy, ScopeViolation, TransactionConflict
from remediation.store.factory import Repos, open_store
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope
from store_contract import SALT, Acc, Led, audit_events, store_backend  # noqa: F401  (fixture)

API = "https://wb.test"
UTC = dt.timezone.utc
NOW = dt.datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
T0 = dt.datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
SECRET = b"wiring-test-secret"


# ---- harness -------------------------------------------------------------------------------------------------------
class Validator:
    """Bearer tokens that stand for a fixed Principal (the token validator itself is tested elsewhere)."""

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


def person_p(aid, tenant="t", source="bearer"):
    return Principal(f"account:{aid}", tenant, frozenset(), {}, aid, source)


ADMIN = Principal("admin@example.com", "t", frozenset({USAGE_ADMIN}), {}, None, "bearer")


def app_for(store, billing=None):
    v = Validator()
    svc = SimpleNamespace(db=None, ledger=None, billing=billing)
    return TestClient(create_app(svc, v, API, None, store=store), base_url=API, raise_server_exceptions=False), v


@pytest.fixture()
def wired(store_backend):  # noqa: F811
    store, hooks = store_backend
    hooks.seed_plans()
    return SimpleNamespace(store=store, hooks=hooks, acc=Acc(store), led=Led(store))


def signup(w, email=None):
    email = email or f"w-{uuid.uuid4().hex[:10]}@example.com"
    return w.acc.sign_in("github", str(uuid.uuid4().int)[:12], email, True, "W")


def item_backend(w) -> bool:
    return w.store.bind(PreAuthScope()).backend != "postgres"


def chain_actions(store, chain) -> list[str]:
    return [e["action"] for e in store.bind(SystemScope("probe")).audit.entries(chain, limit=1000)]


class Recording:
    """A Store that records every scope it is bound to (and otherwise delegates)."""

    def __init__(self, store):
        self.inner, self.scopes = store, []

    def bind(self, scope):
        self.scopes.append(scope)
        return self.inner.bind(scope)


# ---- error mapping -------------------------------------------------------------------------------------------------
def test_busy_maps_to_503_retry_after():
    """A contended ledger (every transaction cancelled, 25 attempts) answers 503 busy with Retry-After, never 402."""
    store = open_store("memory", salt=SALT)
    store.bind(SystemScope("seed")).plans.seed_plans()
    a = Acc(store).sign_in("github", "1", "busy@example.com", True, "B")
    client, v = app_for(store)

    def cancelled(*_a, **_k):
        raise TransactionConflict(["TransactionConflict"])

    store.items.transact = cancelled
    store.items.transact_get = cancelled
    for r in (client.get("/v1/usage", headers=v.issue(person_p(a.id))),
              client.post("/v1/usage/requests", headers=v.issue(person_p(a.id)), json={"message": "more"})):
        assert r.status_code == 503 and r.json() == {"error": "busy"}
        assert r.headers["retry-after"] == "1"
    with pytest.raises(Busy):  # the submit check propagates Busy: never a quota decision
        Entitlements(store).can(a.id, "submit_job")


def test_busy_retry_after_carries_the_store_value():
    class BusyLedger:
        def status(self, *_a, **_k):
            raise Busy(7)

    class BusyStore:
        def bind(self, scope):
            return Repos(scope=scope, backend="stub", ledger=BusyLedger())

    client, v = app_for(BusyStore())
    r = client.get("/v1/usage", headers=v.issue(person_p(str(uuid.uuid4()))))
    assert (r.status_code, r.json(), r.headers["retry-after"]) == (503, {"error": "busy"}, "7")


def test_scope_violation_maps_to_404(wired):
    """An account id that could reach another key prefix is refused by the port (ScopeViolation) -> 404 not_found."""
    client, v = app_for(wired.store)
    for aid in ("a#b", "A#" + str(uuid.uuid4())):
        r = client.get("/v1/usage", headers=v.issue(person_p(aid)))
        assert (r.status_code, r.json()) == (404, {"error": "not_found"})


# ---- usage routes --------------------------------------------------------------------------------------------------
def test_usage_routes_request_grant_decline_parity_and_audited_once(wired):
    a = signup(wired)
    client, v = app_for(wired.store)
    me = v.issue(person_p(a.id))
    u = client.get("/v1/usage", headers=me).json()
    assert (u["allowance"], u["reserved"], u["consumed"], u["remaining"], u["plan"]) == (3, 0, 0, 3, "hatchling")
    r = client.post("/v1/usage/requests", headers=me, json={"message": "two more please"})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert client.post("/v1/usage/requests", headers=me, json={"message": "again"}).status_code == 409
    # only a bearer token carrying usage:admin reaches the admin queue (a session never does, nor a person)
    owner_session = Principal(f"account:{a.id}", "t", frozenset({USAGE_ADMIN}), {}, a.id, "session")
    for who in (me, v.issue(owner_session)):
        assert client.get("/v1/admin/usage/requests", headers=who).status_code == 403
        assert client.post(f"/v1/admin/usage/requests/{rid}/decide", headers=who, json={"granted_qty": 2}).status_code == 403
    adm = v.issue(ADMIN)
    pending = client.get("/v1/admin/usage/requests", headers=adm).json()
    assert [(x["id"], x["account_id"]) for x in pending if x["id"] == rid] == [(rid, a.id)]
    assert client.post(f"/v1/admin/usage/requests/{rid}/decide", headers=adm, json={"granted_qty": 2}).status_code == 200
    assert client.post(f"/v1/admin/usage/requests/{rid}/decide", headers=adm, json={"granted_qty": 2}).status_code == 404
    assert client.get("/v1/usage", headers=me).json()["allowance"] == 5
    r2 = client.post("/v1/usage/requests", headers=me, json={"message": "and more"}).json()["id"]
    d = client.post(f"/v1/admin/usage/requests/{r2}/decide", headers=adm, json={"granted_qty": 0, "decline": True})
    assert d.status_code == 200 and d.json() == {"id": r2, "status": "declined"}
    declined = client.get("/v1/admin/usage/requests?status=declined", headers=adm).json()
    assert any(x["id"] == r2 and x["decided_by"] == "admin@example.com" for x in declined)
    # each request / decision is audited exactly once (the ledger audits; the routes no longer do)
    mine = [act for act, _ in wired.hooks.audit_rows(f"account:{a.id}", [a.personal_tenant_id])]
    admins = [txt for act, txt in wired.hooks.audit_rows("admin@example.com", []) if rid in txt or r2 in txt]
    assert mine.count("usage.request") == 2
    assert sorted(t.split("{")[0] for t in admins) == ["usage.decline", "usage.grant"]
    assert any(f'"account_id": "{a.id}"' in t and '"granted_qty": 2' in t for t in admins)
    if item_backend(wired):  # the admin's decision lands on the requester's person chain
        assert chain_actions(wired.store, f"A#{a.id}").count("usage.grant") == 1


def test_usage_routes_bind_the_person_and_system_only_after_the_admin_check(wired):
    a = signup(wired)
    rec = Recording(wired.store)
    client, v = app_for(rec)
    client.get("/v1/usage", headers=v.issue(person_p(a.id)))
    rid = client.post("/v1/usage/requests", headers=v.issue(person_p(a.id)), json={"message": "m"}).json()["id"]
    client.get("/v1/admin/usage/requests", headers=v.issue(person_p(a.id)))  # refused before any bind
    client.post(f"/v1/admin/usage/requests/{rid}/decide", headers=v.issue(person_p(a.id)), json={"granted_qty": 1})
    assert rec.scopes == [PersonScope(a.id), PersonScope(a.id)]
    client.get("/v1/admin/usage/requests", headers=v.issue(ADMIN))
    assert rec.scopes[2:] and all(isinstance(s, SystemScope) for s in rec.scopes[2:])


def test_wired_usage_never_crosses_people(wired):
    a, b = signup(wired), signup(wired)
    client, v = app_for(wired.store)
    ha, hb = v.issue(person_p(a.id)), v.issue(person_p(b.id))
    wired.led.reserve(a.id, str(uuid.uuid4()))
    client.post("/v1/usage/requests", headers=ha, json={"message": "a's request"})
    assert client.get("/v1/usage", headers=ha).json()["reserved"] == 1
    ub = client.get("/v1/usage", headers=hb).json()
    assert (ub["reserved"], ub["remaining"]) == (0, 3)
    assert client.post("/v1/usage/requests", headers=hb, json={"message": "b's own"}).status_code == 201  # a's pending is a's
    owners = {x["account_id"] for x in client.get("/v1/admin/usage/requests", headers=v.issue(ADMIN)).json()}
    assert {a.id, b.id} <= owners
    with pytest.raises(ScopeViolation):  # a person-bound ledger never reads someone else
        wired.store.bind(PersonScope(a.id)).ledger.status(b.id)
    for action in ("connect_repo", "submit_job", "open_pr", "set_mode_auto", "invite_member"):
        assert Entitlements(wired.store).can(a.id, action, tenant_id=b.personal_tenant_id).code == "not_a_member"


# ---- entitlements --------------------------------------------------------------------------------------------------
def test_entitlements_bind_least_privilege(wired):
    """Person reads in the person's own scope; the freeze check only in the tenant's scope naming the person, and
    only once membership is confirmed; never SystemScope."""
    a, b = signup(wired), signup(wired)
    rec = Recording(wired.store)
    ent = Entitlements(rec)
    for action in ("submit_job", "connect_repo", "invite_member", "set_mode_auto", "open_pr"):
        rec.scopes.clear()
        assert ent.can(a.id, action, tenant_id=a.personal_tenant_id).code in ("ok", "seat_limit", "feature_locked")
        assert set(rec.scopes) == {PersonScope(a.id), TenantScope(a.personal_tenant_id, a.id)}
    rec.scopes.clear()
    assert ent.can(a.id, "submit_job", tenant_id=b.personal_tenant_id).code == "not_a_member"
    assert rec.scopes == [PersonScope(a.id)]  # B's tenant is never bound for A
    rec.scopes.clear()
    assert ent.is_frozen(a.personal_tenant_id) is False and rec.scopes == [TenantScope(a.personal_tenant_id)]


def test_entitlements_paying_overage_parity(wired):
    ent = Entitlements(wired.store, payments_enabled=True)
    a = signup(wired)
    wired.hooks.plant_subscription(a.id, "weaver", "active")
    for _ in range(25):
        j = str(uuid.uuid4()); wired.led.reserve(a.id, j, NOW); wired.led.consume(a.id, j, NOW)
    d = ent.can(a.id, "submit_job", now=NOW)
    assert d.allowed and d.detail == {"overage": True}
    wired.hooks.plant_subscription(a.id, "weaver", "past_due")
    assert ent.can(a.id, "submit_job", now=NOW).code == "quota_exhausted"
    wired.hooks.plant_subscription(a.id, "warden", "active")  # paying, but for another plan than the one held
    wired.hooks.plant_plan_only(a.id, "weaver")
    assert ent.can(a.id, "submit_job", now=NOW).code == "quota_exhausted"
    ent.payments_enabled = False
    assert ent.can(a.id, "submit_job", now=NOW).code == "payments_not_enabled"


# ---- billing -------------------------------------------------------------------------------------------------------
class Clock:
    def __init__(self, t): self.t = t
    def __call__(self): return self.t


def billing_for(w):
    clock = Clock(T0)
    prov = PlaceholderProvider(SECRET, clock=lambda: clock.t.timestamp())
    return BillingService(w.store, prov, clock=clock), prov, clock


def send(svc, prov, kind, aid, plan="weaver", at=None, eid=None):
    h, b = prov.simulate(kind, aid, plan, now=svc.clock(), event_id=eid, occurred_at=at)
    svc.apply_event(prov.parse_webhook(h, b))


def plan_of(w, aid):
    return w.store.bind(PersonScope(aid)).plans.account_plan(aid)[0]


def billing_audits(w, aid, action):
    return [t for act, t in w.hooks.audit_rows("billing:placeholder", []) if act == action and t.endswith(aid)]


def test_billing_webhook_processing_parity(wired):
    svc, prov, clock = billing_for(wired)
    a = signup(wired).id
    send(svc, prov, "checkout.completed", a, "warden", at=T0, eid=f"e1-{a[:8]}")
    assert plan_of(wired, a) == "warden" and wired.hooks.subscription(a)["status"] == "active"
    for _ in range(2):  # replays are no-ops
        send(svc, prov, "checkout.completed", a, "warden", at=T0, eid=f"e1-{a[:8]}")
    assert len(billing_audits(wired, a, "billing.subscription_changed")) == 1
    # out of order: the newer cancel stands, the older activation is stale
    send(svc, prov, "subscription.canceled", a, "warden", at=T0 + dt.timedelta(minutes=2), eid=f"e3-{a[:8]}")
    send(svc, prov, "checkout.completed", a, "warden", at=T0 + dt.timedelta(minutes=1), eid=f"e2-{a[:8]}")
    assert wired.hooks.subscription(a)["status"] == "canceled"
    assert any('"reason": "stale"' in t for t in billing_audits(wired, a, "billing.event_ignored"))
    # an unknown plan, an unknown person and a malformed id: ignored, marked processed, nothing changes
    for target, plan, eid in ((a, "no-such-plan", f"bp-{a[:8]}"), (str(uuid.uuid4()), "weaver", f"na-{a[:8]}"),
                              ("not-a-uuid", "weaver", f"bi-{a[:8]}")):
        send(svc, prov, "checkout.completed", target, plan, at=T0 + dt.timedelta(minutes=5), eid=eid)
        assert wired.hooks.event_processed("placeholder", eid) is True
    assert wired.hooks.subscription(a)["status"] == "canceled"
    if item_backend(wired):  # billing events about a person land on that person's chain, not the system chain
        assert chain_actions(wired.store, f"A#{a}").count("billing.subscription_changed") == 2


def test_billing_grace_then_sweep_parity(wired):
    svc, prov, clock = billing_for(wired)
    a = signup(wired).id
    send(svc, prov, "checkout.completed", a, "weaver", at=T0)
    send(svc, prov, "payment.failed", a, "weaver", at=T0 + dt.timedelta(days=1))
    assert plan_of(wired, a) == "weaver" and wired.hooks.subscription(a)["status"] == "past_due"
    clock.t = T0 + dt.timedelta(days=9)
    assert svc.sweep() >= 1
    assert plan_of(wired, a) == "hatchling"
    assert len(billing_audits(wired, a, "billing.plan_expired")) == 1
    if item_backend(wired):
        assert "billing.plan_expired" in chain_actions(wired.store, f"A#{a}")


def test_checkout_acts_on_the_person_only(wired):
    svc, prov, _ = billing_for(wired)
    a, b = signup(wired), signup(wired)
    urls = CheckoutUrls("https://x/ok", "https://x/cancel")
    assert svc.checkout(a.id, "weaver", urls).url.startswith("https://")
    svc.checkout(a.id, "warden", urls)
    cid = wired.store.bind(PersonScope(a.id)).billing.get_customer(a.id)
    assert cid and svc.portal(a.id, "https://x/").startswith("https://")
    assert wired.store.bind(PersonScope(a.id)).billing.get_customer(a.id) == cid  # created once
    assert wired.store.bind(PersonScope(b.id)).billing.get_customer(b.id) is None
    with pytest.raises(ScopeViolation):
        wired.store.bind(PersonScope(a.id)).billing.subscription(b.id)
    with pytest.raises(UnknownPlan):
        svc.checkout(a.id, "hatchling", urls)
    assert any(t.endswith(a.id) for act, t in wired.hooks.audit_rows(f"account:{a.id}", [])
               if act == "billing.checkout_started")


# ---- rulings 29 / 30 -----------------------------------------------------------------------------------------------
def test_create_org_tenant_can_enqueue_but_a_bare_tenant_cannot(wired):
    """Ruling 29: organisations are created through AccountRepo.create_org (owner counted), so they can run jobs
    at once; a tenant made by a bare create_tenant has no owner and is refused (fails closed)."""
    a = signup(wired)
    org = wired.acc.create_org(a.id, "acme")
    mine = wired.store.bind(TenantScope(org, a.id))
    pid = mine.projects.add_project(org, "p", f"org/{uuid.uuid4().hex[:8]}")
    jid, created = mine.jobs.enqueue(org, pid, uuid.uuid4().hex, account_id=a.id)
    assert created and str(mine.jobs.get(org, jid)["account_id"]) == a.id
    assert Entitlements(wired.store).can(a.id, "submit_job", tenant_id=org).allowed
    bare = wired.store.bind(SystemScope("admin")).tenants.create_tenant("bare")
    there = wired.store.bind(TenantScope(bare))
    bpid = there.projects.add_project(bare, "p", f"org/{uuid.uuid4().hex[:8]}")
    with pytest.raises(Forbidden):
        there.jobs.enqueue(bare, bpid, uuid.uuid4().hex)


@pytest.fixture(params=["memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def items_only(request):
    if request.param == "memory":
        store = open_store("memory", salt=SALT)
    else:
        store = open_store("dynamodb", client=request.getfixturevalue("dynamodb_local").client, env="local", salt=SALT)
    store.bind(SystemScope("seed")).plans.seed_plans()
    return SimpleNamespace(store=store, acc=Acc(store))


def test_inventory_entry_matches_synced_advisory_end_to_end(items_only):
    """Ruling 30: the dependency inventory and the advisory sync normalise ecosystem and package names the same way,
    so a project's inventory entry written with the ecosystem's other spellings is found by the advisory fan-out and
    yields a finding."""
    from remediation.vulndb.models import Advisory, Affected, affected_ranges
    store = items_only.store
    a = items_only.acc.sign_in("github", str(uuid.uuid4().int)[:12], f"r30-{uuid.uuid4().hex[:6]}@example.com", True, "R")
    t = a.personal_tenant_id
    tenant = store.bind(TenantScope(t, a.id))
    pid = tenant.projects.add_project(t, "p", f"org/{uuid.uuid4().hex[:8]}")
    pkg = f"Django_Rest.Framework{uuid.uuid4().hex[:6]}"
    tenant.findings.upsert_inventory(t, pid, "pypi", pkg, "3.0.0")  # as a lockfile parser spells it
    synced = pkg.lower().replace("_", "-").replace(".", "-")
    adv_id = f"GHSA-{uuid.uuid4().hex[:4]}-r30x-wxyz"
    advisory = Advisory(adv_id, [], "test", [Affected("PyPI", synced, [{"type": "ECOSYSTEM", "events": [
        {"introduced": "0"}, {"fixed": "3.1.0"}]}])], "HIGH", "osv", "CC-BY-4.0", "", "verified", "", "2026-11-01T00:00:00Z")
    system = store.bind(SystemScope("sync"))
    assert system.advisories.put(advisory, dt.datetime.now(UTC))
    hits = system.advisories.affected_tenants("PyPI", synced)  # the fan-out, keyed as the sync writer keys it
    assert (t, pid) in hits
    assert (t, pid) in system.advisories.affected_tenants("pypi", pkg)  # any spelling reaches the same index row
    for ht, hp in hits:
        if (ht, hp) != (t, pid):
            continue
        for adv in tenant.advisories.by_package("pypi", pkg):  # the inventory's own spelling
            for af in adv.affected:
                fix = affected_ranges(af, "3.0.0")
                if fix is not None:
                    tenant.findings.upsert(t, pid, {"package": af.name, "version": "3.0.0", "advisory": adv.id,
                                                    "fix_state": "fix_available", "fixed_versions": [fix["fixed"]]})
    rows, _ = tenant.findings.list(t, pid)
    assert [(r["package"], r["advisory"]) for r in rows] == [(synced, adv_id)]


# ---- composition -----------------------------------------------------------------------------------------------------
def test_session_ttl_is_threaded_to_every_backend(db):
    for store in (open_store("postgres", db=db, salt=SALT, session_ttl=60), open_store("memory", salt=SALT, session_ttl=60)):
        assert store.bind(PreAuthScope()).sessions.ttl_seconds == 60


def test_bootstrap_refuses_an_item_store_until_service_is_wired(db):
    from remediation.billing import ConfigError
    from remediation.bootstrap import build_store
    with pytest.raises(ConfigError, match="Task 39"):
        build_store(db, b"salt", {"REMEDIATION_STORE": "memory"})
    store = build_store(db, b"salt", {"SESSION_TTL_SECONDS": "120"})
    assert store.bind(PreAuthScope()).backend == "postgres"
    assert store.bind(PreAuthScope()).sessions.ttl_seconds == 120


# ---- fix round 1: unmetered billing, unstorable webhook ids, non-uuid ids on Postgres -------------------------------
def test_unmetered_billing_is_off_quietly(caplog):
    """No identity salt (unmetered dev) means no store: billing is off whatever the provider. The worker's sweep is a
    silent no-op and the webhook is 404, never an AttributeError / 500."""
    from fastapi import FastAPI
    from remediation.api.billing_routes import billing_router
    from remediation.billing import NullProvider
    from remediation.service import Service
    for provider in (NullProvider(), PlaceholderProvider(SECRET)):
        svc = BillingService(None, provider)
        assert svc.enabled is False and svc.sweep() == 0
        fake = SimpleNamespace(billing=svc, ledger=None)
        with caplog.at_level("ERROR"):
            assert Service.reap_usage(fake) == 0
        assert "billing sweep failed" not in caplog.text
        app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, API))
        h, b = PlaceholderProvider(SECRET).simulate("checkout.completed", str(uuid.uuid4()), "weaver")
        r = TestClient(app, raise_server_exceptions=False).post(f"/webhooks/billing/{provider.name}", content=b,
                                                                 headers=h)
        assert r.status_code == 404


def test_webhook_event_id_that_cannot_be_stored_is_400_not_500(wired):
    from fastapi import FastAPI
    from remediation.api.billing_routes import billing_router
    svc, prov, clock = billing_for(wired)
    a = signup(wired).id
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, API))
    c = TestClient(app, raise_server_exceptions=False)
    for eid in ("evt#1", "x" * 256):
        h, b = prov.simulate("checkout.completed", a, "weaver", now=clock.t, event_id=eid)
        r = c.post("/webhooks/billing/placeholder", content=b, headers=h)
        assert (r.status_code, r.json()) == (400, {"error": "invalid_event"})
    assert plan_of(wired, a) == "hatchling"
    # an event id that is not a uuid (but has no `#`) is an ordinary provider id: stored and applied
    h, b = prov.simulate("checkout.completed", a, "weaver", now=clock.t, event_id=f"evt_plain_{a[:8]}")
    assert c.post("/webhooks/billing/placeholder", content=b, headers=h).status_code == 200
    assert plan_of(wired, a) == "weaver"


def test_unknown_or_non_uuid_account_is_404_on_every_backend(wired):
    """An account id that is not a uuid (Postgres keys are uuids: refused before any SQL cast) or a uuid the store
    does not have (a deleted account's bearer token) is 404 not_found on every backend, never a 500."""
    client, v = app_for(wired.store)
    for aid in ("not-a-uuid", str(uuid.uuid4()), "urn:uuid:" + str(uuid.uuid4()), "{%s}" % uuid.uuid4(),
                uuid.uuid4().hex):
        h = v.issue(person_p(aid))
        for r in (client.get("/v1/usage", headers=h), client.post("/v1/usage/requests", headers=h, json={"message": "m"})):
            assert (r.status_code, r.json()) == (404, {"error": "not_found"}), (aid, r.status_code, r.text)


def test_empty_webhook_event_id_is_400(wired):
    """An empty event id can never be stored: InvalidEvent at the service, 400 at the endpoint (signed by the provider,
    so it is a permanent refusal, not a retryable 500)."""
    import json
    from fastapi import FastAPI
    from remediation.api.billing_routes import billing_router
    from remediation.billing import BillingEvent
    from remediation.billing.placeholder import SIG_HEADER, TS_HEADER
    from remediation.billing.service import InvalidEvent
    svc, prov, clock = billing_for(wired)
    a = signup(wired).id
    with pytest.raises(InvalidEvent):
        svc.apply_event(BillingEvent("", "checkout.completed", a, "weaver", "active", None, occurred_at=clock.t))
    body = json.dumps({"id": "", "type": "checkout.completed", "account_id": a, "plan_code": "weaver",
                       "status": "active", "occurred_at": clock.t.isoformat(), "period_end": None}).encode()
    ts = str(int(clock.t.timestamp() * 1000))
    app = FastAPI(); app.include_router(billing_router(svc, lambda r: None, API))
    r = TestClient(app, raise_server_exceptions=False).post(
        "/webhooks/billing/placeholder", content=body, headers={TS_HEADER: ts, SIG_HEADER: prov._sign(ts, body)})
    assert (r.status_code, r.json()) == (400, {"error": "invalid_event"})
    assert plan_of(wired, a) == "hatchling"

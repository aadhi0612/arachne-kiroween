"""The scheduled worker Lambda (remediation.lambda_worker, infra/mvp/worker.tf).

- Every unit runs on real work (an expired lease, a queued job, a stale reservation, an expired plan, an interrupted
  account deletion with a session and an MCP token, audit chains, stale hand-off parameters).
- A unit that fails does not stop the others; the invocation then raises once, after all of them ran.
- The Terraform schedules cover every unit; reserved concurrency and the async/no-retry settings are pinned.
No AWS call is made.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from types import SimpleNamespace

import pytest

from remediation.billing import NullProvider
from remediation.billing.service import BillingService
from remediation.dispatcher import CodeBuildDispatcher
from remediation.metering.entitlements import Entitlements
from remediation.service import Service
from remediation.store.factory import open_store
from remediation.store import keys as K
from remediation.store.item.accounts import iso
from remediation.store.items import Check, Delete, Put, Set, Update
from remediation.store.memory_items import MemoryItemStore
from remediation.store.scopes import PersonScope, SystemScope
from conftest import REPOS
from store_contract import SALT, Acc, ItemHooks, Led, _email, _sub
from test_codebuild_dispatch import INFRA, PROJECT, FakeCodeBuild, _fresh_worker_module, worker_env  # noqa: F401
from test_store_accounts import _crash_cleanup

UTC = dt.timezone.utc
KINDS = {Put: "PutItem", Update: "UpdateItem", Delete: "DeleteItem", Check: "ConditionCheckItem"}


class Recording(MemoryItemStore):
    """Records (unit, action, table, partition key, index) while `unit` is set."""
    def __init__(self):
        super().__init__()
        self.rec, self.unit = [], None

    def _r(self, op, table, pk, index=None):
        if self.unit:
            self.rec.append((self.unit, op, table, pk, index))

    def get(self, key, consistent=True):
        self._r("GetItem", key.table, key.pk)
        return super().get(key, consistent)

    def transact_get(self, ks):
        for k in ks:
            self._r("GetItem", k.table, k.pk)
        return super().transact_get(ks)

    def query(self, table, pk, **kw):
        self._r("Query", table, pk, kw.get("index"))
        return super().query(table, pk, **kw)

    def write(self, a):
        self._r(KINDS[type(a)], a.key.table, a.key.pk)
        return super().write(a)

    def transact(self, actions, token=None):
        for a in actions:
            self._r(KINDS[type(a)], a.key.table, a.key.pk)
        return super().transact(actions, token)


class Blobs:
    def __init__(self):
        self.put_calls = {}

    def put(self, key, body, tenant_id=None):
        self.put_calls[key] = body


@pytest.fixture
def world(worker_env, monkeypatch):
    """A metered memory-store Service with work waiting for every unit, and the worker module wired to it."""
    now = [dt.datetime.now(UTC)]
    items = Recording()
    ports = open_store("memory", salt=SALT, backoff_base=0, items=items, clock=lambda: now[0])
    ItemHooks("memory", ports).seed_plans()
    svc = Service(ports, None, None, None, None, None, None, entitlements=Entitlements(ports))
    svc.billing = BillingService(ports, NullProvider())
    acc = Acc(ports)
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    t = ports.bind(PersonScope(a.id)).sessions.principal(a.id, None).tenant
    pid = svc.add_project(t, "test", "py-yamlish", "org/py-yamlish", str(REPOS / "py-yamlish"), account_id=a.id)
    q = ports.bind(SystemScope("test")).jobs
    # reap_jobs: a job whose lease runs out
    leased, _ = svc.submit(t, pid, "u", "k-leased", account_id=a.id)
    assert q.claim("codebuild-" + "1" * 32, 60)["id"] == leased
    # dispatch: two queued jobs, the second one's StartBuild fails on its last attempt (dead + usage release)
    queued, _ = svc.submit(t, pid, "u", "k-queued", account_id=a.id)
    doomed, _ = svc.submit(t, pid, "u", "k-doomed", account_id=a.id)
    items.write(Update(K.job_key(t, doomed), [Set("attempts", 2), Set("max_attempts", 3)]))
    # usage_reaper: someone else's reservation whose job no longer exists
    c = acc.sign_in("github", _sub(), _email(), True, "C")
    Led(ports).reserve(c.id, str(uuid.uuid4()))
    # billing_sweep: a canceled plan whose paid period ended yesterday
    assert ports.bind(SystemScope("test")).billing.apply_subscription(
        a.id, "none", "evt_1", now[0] - dt.timedelta(days=40), "weaver", "canceled", now[0] - dt.timedelta(days=1),
        lambda sub: "weaver") == "applied"
    # finish_deletions: a member with a session and an MCP token whose deletion cleanup crashed
    b = acc.sign_in("github", _sub(), _email(), True, "B")
    acc.accept_invite(b.id, acc.invite(t, a.id, ports.bind(PersonScope(b.id)).accounts.get(b.id).email, "member"))
    ports.bind(PersonScope(b.id)).sessions.create(b.id)
    ports.bind(PersonScope(b.id)).pats.create(b.id, t, "ci")
    crashed = _crash_cleanup(ports)
    with pytest.raises(Exception):
        acc.delete_account(b.id)
    assert crashed
    del ports.items.transact                                   # back to the class method
    now[0] += dt.timedelta(hours=2)                            # the lease and the reservation are now stale
    items.flush_indexes()
    # the worker module, on this store
    monkeypatch.setenv("FIX_JOB_PROJECT", PROJECT)
    mod = _fresh_worker_module()

    class CB(FakeCodeBuild):
        def start_build(self, **kw):
            self.calls.append(kw)
            jid = {e["name"]: e["value"] for e in kw["environmentVariablesOverride"]}["JOB_ID"]
            if jid == doomed:
                raise RuntimeError("AccountLimitExceededException")
            return {"build": {"id": "b"}}
    cb = CB()
    mod.dispatcher = CodeBuildDispatcher(svc, PROJECT, codebuild=cb)
    svc.blobs = Blobs()
    return SimpleNamespace(mod=mod, svc=svc, items=items, ports=ports, t=t, a=a.id, b=b.id, leased=leased,
                           queued=queued, doomed=doomed, cb=cb, now=now)


def run_units(world, units, **event):
    """Invoke the handler once per unit with the recorder labelled by unit."""
    out = {}
    for u in units:
        world.items.unit = u
        try:
            out[u] = world.mod.handler({"units": [u], **event}, None)["units"][u]
        finally:
            world.items.unit = None
    return out


def _place(W, job_id, ts: str):
    """Pin a queued job's claim order: claim() walks the queue index by `<run_after>#<job_id>`, and every job in the
    fixture is submitted at the same frozen instant, so without this the random job ids decide the order."""
    W.items.write(Update(K.job_key(W.t, job_id), [Set("run_after", ts), Set("GSI1SK", f"{ts}#{job_id}")]))
    W.items.flush_indexes()


def _doomed_at(W, pos):
    """Put the doomed job before ("first") or after ("last") the other two queued jobs."""
    base = dt.datetime.strptime(W.items.get(K.job_key(W.t, W.queued))["run_after"], "%Y-%m-%dT%H:%M:%S.%fZ")
    _place(W, W.doomed, iso(base.replace(tzinfo=UTC) + dt.timedelta(seconds=-1 if pos == "first" else 1)))


def _max_concurrency(W, n):
    W.items.write(Update(K.tenant_meta_key(W.t), [Set("max_concurrency", n)]))


def _usage(W):
    """The doomed job's use: reserved while it waits, released (never consumed) once it is dead."""
    return Led(W.ports).status(W.a)


@pytest.mark.parametrize("pos", ["first", "last"])
def test_every_scheduled_unit_does_its_work(world, pos):
    W = world
    out = run_units(W, ["reap_jobs"])
    assert out["reap_jobs"] == 1 and W.svc.job(W.t, W.leased)["status"] == "queued"
    _max_concurrency(W, 3)            # three jobs of one tenant: give each a slot (the cap has its own test below)
    _doomed_at(W, pos)
    before = _usage(W)
    for _ in range(2):                # a StartBuild failure ends a pass (doomed first): the next tick dispatches the rest
        run_units(W, ["dispatch"], max_jobs=5)
    assert W.cb.calls and W.svc.job(W.t, W.queued)["status"] == "running"
    assert W.svc.job(W.t, W.leased)["status"] == "running"
    assert W.svc.job(W.t, W.doomed)["status"] == "dead" and W.svc.job(W.t, W.doomed)["attempts"] == 3
    after = _usage(W)
    assert after.reserved == before.reserved - 1 and after.consumed == before.consumed      # released, not consumed
    out.update(run_units(W, ["usage_reaper", "billing_sweep", "finish_deletions", "audit_anchor"]))
    assert out["usage_reaper"] >= 1
    assert out["billing_sweep"] == 1
    assert out["finish_deletions"] == 1
    assert out["audit_anchor"] >= 1 and W.svc.blobs.put_calls


def test_a_failed_start_requeues_behind_the_backlog_and_dead_letters_at_max_attempts(world):
    """A job whose StartBuild keeps failing, at the HEAD of the queue with attempts to spare, costs the other jobs at
    most the rest of one pass: fail() requeues it at run_after >= now, behind the older backlog."""
    W = world
    run_units(W, ["reap_jobs"])
    _max_concurrency(W, 3)
    W.items.write(Update(K.job_key(W.t, W.doomed), [Set("attempts", 0)]))
    _doomed_at(W, "first")
    before = _usage(W)
    run_units(W, ["dispatch"], max_jobs=5)
    assert W.svc.job(W.t, W.doomed)["status"] == "queued" and W.svc.job(W.t, W.doomed)["attempts"] == 1
    W.items.flush_indexes()
    run_units(W, ["dispatch"], max_jobs=5)    # the next tick: the healthy jobs first, then the doomed one again
    assert W.svc.job(W.t, W.queued)["status"] == "running" and W.svc.job(W.t, W.leased)["status"] == "running"
    for _ in range(3):
        W.items.flush_indexes()
        run_units(W, ["dispatch"], max_jobs=5)
    assert W.svc.job(W.t, W.doomed)["status"] == "dead" and W.svc.job(W.t, W.doomed)["attempts"] == 3
    after = _usage(W)
    assert after.reserved == before.reserved - 1 and after.consumed == before.consumed


def test_a_job_behind_a_full_tenant_waits_for_a_slot_then_dead_letters(world):
    """The flake this file used to have: with the default per-tenant cap (2), the doomed job claimed LAST never gets
    a slot, so it stays queued with its attempts untouched and its use still reserved; it is not lost or stuck."""
    W = world
    run_units(W, ["reap_jobs"])
    assert W.items.get(K.tenant_meta_key(W.t))["max_concurrency"] == 2
    _doomed_at(W, "last")
    before = _usage(W)
    for _ in range(3):
        run_units(W, ["dispatch"], max_jobs=5)
    assert W.svc.job(W.t, W.queued)["status"] == "running" and W.svc.job(W.t, W.leased)["status"] == "running"
    assert W.svc.job(W.t, W.doomed)["status"] == "queued" and W.svc.job(W.t, W.doomed)["attempts"] == 2
    assert _usage(W).reserved == before.reserved
    _max_concurrency(W, 3)                    # a slot frees up
    run_units(W, ["dispatch"], max_jobs=5)
    assert W.svc.job(W.t, W.doomed)["status"] == "dead" and W.svc.job(W.t, W.doomed)["attempts"] == 3
    after = _usage(W)
    assert after.reserved == before.reserved - 1 and after.consumed == before.consumed


def test_the_audit_anchor_is_skipped_without_a_blob_store(world):
    world.svc.blobs = None
    assert run_units(world, ["audit_anchor"])["audit_anchor"].startswith("skipped: no blob store")


def test_billing_sweep_is_skipped_when_billing_is_not_configured(world):
    world.svc.billing = None
    assert run_units(world, ["billing_sweep"])["billing_sweep"].startswith("skipped")


def test_a_failing_unit_does_not_stop_the_others(world, monkeypatch):
    W = world
    lw = W.mod
    ran = []
    for name in lw.UNITS:
        real = W.mod.RUNNERS[name]
        def wrapped(event, context, _n=name, _real=real):
            ran.append(_n)
            if _n in ("reap_jobs", "billing_sweep"):
                raise ConnectionError("dynamodb unreachable")
            return _real(event, context)
        monkeypatch.setitem(W.mod.RUNNERS, name, wrapped)
    with pytest.raises(W.mod.UnitsFailed) as e:
        W.mod.handler({"units": list(lw.UNITS) + ["no_such_unit"]}, None)
    assert ran == list(lw.UNITS)                               # every unit ran, in order, despite the failures
    assert str(e.value) == "worker units failed: reap_jobs, billing_sweep, no_such_unit"
    assert W.cb.calls                                          # dispatch still ran after reap_jobs failed
    assert run_units(W, ["finish_deletions"])["finish_deletions"] == 0   # already finished by the pass above


def test_default_event_is_the_tick(world):
    out = world.mod.handler({}, None)
    assert set(out["units"]) == {"reap_jobs", "dispatch"} and out["jobs_dispatched"] == out["units"]["dispatch"]


# ---- Terraform: schedules, concurrency, async settings --------------------------------------------------------------
def _schedules(tf: str) -> dict[str, tuple[str, list[str]]]:
    block = tf[tf.index("worker_schedules = {"):]
    block = block[:block.index("\n  }\n")]
    return {m.group(1): (m.group(2), re.findall(r'"(\w+)"', m.group(3)))
            for m in re.finditer(r'(\w+)\s*=\s*\{\s*expression\s*=\s*"([^"]+)",\s*units\s*=\s*\[([^\]]*)\]', block)}


def test_terraform_schedules_every_unit_exactly_once(worker_env, monkeypatch):
    monkeypatch.setenv("FIX_JOB_PROJECT", PROJECT)
    lw = _fresh_worker_module()
    tf = (INFRA / "worker.tf").read_text()
    sched = _schedules(tf)
    units = [u for _, us in sched.values() for u in us]
    assert sorted(units) == sorted(lw.UNITS) and len(units) == len(set(units))
    assert sched["tick"] == ("rate(1 minute)", list(lw.TICK))
    assert sched["anchor"][0].startswith("cron(") and " * * ? *)" in sched["anchor"][0]     # hourly
    assert sched["advisory"] == ("rate(6 hours)", ["advisory_sync"])                            # news stays fresh: every 6 hours
    assert "ADVISORY_BUCKET" in tf and "var.worker_timeout_seconds" in tf and "var.worker_memory_mb" in tf
    assert re.search(r'command\s*=\s*\["remediation\.lambda_worker\.handler"\]', tf)
    assert re.search(r"reserved_concurrent_executions\s*=\s*var\.worker_reserved_concurrency", tf)
    assert re.search(r'variable "worker_reserved_concurrency"[^}]*default\s*=\s*1\b', (INFRA / "variables.tf").read_text(), re.S)
    assert re.search(r"maximum_retry_attempts\s*=\s*0", tf)          # a failed pass is not replayed
    assert re.search(r"for_each\s*=\s*local\.worker_schedules", tf)
    assert 'input    = jsonencode({ units = each.value.units })' in tf
    assert "aws_lambda_function.worker.arn" in tf and '"lambda:InvokeFunction"' in tf


def test_advisory_sync_is_skipped_without_a_bucket(world, monkeypatch):
    monkeypatch.delenv("ADVISORY_BUCKET", raising=False)
    assert run_units(world, ["advisory_sync"])["advisory_sync"] == "skipped: ADVISORY_BUCKET unset"


def test_advisory_sync_unit_publishes_through_the_feed_writer(world, monkeypatch):
    """The unit wires env -> S3Objects(bucket) -> run_feed_sync with the invocation's time budget; no AWS, no network."""
    import remediation.aws as aws
    import remediation.sync.advisory_feed as af
    seen = {}
    monkeypatch.setenv("ADVISORY_BUCKET", "bk"); monkeypatch.setenv("ADVISORY_ECOSYSTEMS", "PyPI, npm")
    monkeypatch.setattr(aws, "client", lambda svc: ("client", svc))
    monkeypatch.setattr(af, "run_feed_sync", lambda objects, http, **kw: seen.update(objects=objects, **kw) or {"ok": True})

    class Ctx:
        def get_remaining_time_in_millis(self): return 600_000
    assert world.mod.handler({"units": ["advisory_sync"]}, Ctx())["units"]["advisory_sync"] == {"ok": True}
    assert seen["objects"].bucket == "bk" and seen["objects"].client == ("client", "s3")
    assert seen["ecosystems"] == ["PyPI", "npm"] and 500 < seen["time_left"]() <= 570


def test_the_worker_never_executes_a_job():
    from pathlib import Path
    import remediation
    src = (Path(remediation.__file__).parent / "lambda_worker.py").read_text()
    assert "execute_job(" not in src and "run_claimed" not in src and "Worker(" not in src

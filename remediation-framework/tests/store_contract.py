"""Port contract suite: the same behavioural cases run against every storage backend (spec 3.3, 7.1).

`store_backend` is a fixture parametrised `postgres | memory | dynamodb` (DynamoDB Local in Docker; that half skips
when Docker is unavailable). It yields `(store, hooks)`: `store` is a `remediation.store.factory.Store`, `hooks` is
the backend's probe surface (`AccountHooks`): what a test needs to observe or arrange that no port method offers (raw
membership rows, planting an old tombstone, expiring an invitation). The cases themselves only call port methods
through `store.bind(scope)`.

`ACCOUNT_CASES` (name -> callable(store, hooks)) lets a test module parametrise over cases; `run_accounts_contract(store,
hooks)` runs them all. The case names are those of `test_account_store.py` (the 30 legacy behaviours, re-expressed
without SQL where they probed SQL mechanics) plus the cases Task 28 adds. `SESSION_CASES` / `run_sessions_contract`
(Task 29) do the same for SessionRepo and RateLimiter (`store.bind(scope).sessions`, `.rate_limits`). The Postgres-only mechanics (SECURITY DEFINER
functions called raw, RLS hiding tables) stay in `test_account_store.py`.
"""
from __future__ import annotations

import calendar
import datetime as dt
import hashlib
import json
import threading
import uuid
from collections.abc import Callable

import pytest

from remediation.accounts.identity import identity_key_hash
from remediation.accounts.store import AccountError, Forbidden, InviteInvalid, SignInRefused
from remediation.store import keys
from remediation.store.errors import ScopeViolation
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope

SALT = b"test-salt"
UTC = dt.timezone.utc


# Backend hooks -------------------------------------------------------------------------------------------------------
class AccountHooks:
    """What a case may observe or arrange outside the port. Periods are `yyyy-mm` strings."""

    name = "?"
    link_owner: type  # the class whose `_link(self, aid, provider, subject) -> bool` a race test may patch
    eager_purge = False  # purge_expired_tombstones deletes old periods now (Postgres) rather than via TTL (items)
    byte_ordered_identities = False  # identities() returns the store's own order, which is byte order

    def role(self, tid: str, aid: str) -> str | None: ...
    def memberships(self, aid: str) -> dict[str, str]: ...
    def tenant_members(self, tid: str) -> set[str]: ...
    def identities(self, aid: str) -> list[tuple[str, str]]: ...
    def account_row(self, aid: str) -> dict: ...  # email, email_norm, display_name, deleted (bool)
    def invitations(self, tid: str) -> list[dict]: ...  # accepted (bool), text (every stored value, joined)
    def expire_invites(self, tid: str) -> None: ...
    def tombstone_periods(self, key_hash: str) -> set[str]: ...
    def plant_tombstone(self, key_hash: str, period: str) -> None: ...
    def audit_rows(self, actor: str, tenants: list[str]) -> list[tuple[str, str]]: ...  # (action, full text)
    def add_project(self, tid: str) -> None: ...
    def limits_version(self, aid: str) -> int | None: ...  # A#a/LIMITS v on items; None where there is none
    # sessions and rate limits (Task 29)
    def with_clock(self, clock) -> object: ...  # the same data, opened as a new store with an injected clock
    def session_stored(self, aid: str, id_hash: str) -> bool: ...  # any stored row/item for that session hash
    def session_text(self, aid: str) -> str: ...  # every stored value of that person's sessions, joined
    def session_ttls(self, id_hash: str) -> list[int] | None: ...  # TTL of both items (None: no TTL on this backend)
    def expire_sessions_db_side(self, aid: str) -> None: ...  # Postgres compares with SQL now(), not the clock
    def ttl_sweep(self, epoch_s: float) -> None: ...  # what DynamoDB's TTL sweep would have deleted by then
    def rate_limit_ttl(self, aid: str, bucket: str) -> int | None: ...
    # usage ledger (Task 30)
    future_clock = False  # the ledger's "not in the future" guard uses an injectable clock (items) or SQL now()
    no_reservation_error: type = LookupError  # consume of a job this person never reserved
    future_error: type = ValueError  # reserve with a time more than 5 minutes ahead
    def seed_plans(self) -> None: ...  # plans the ledger reads (Hatchling: 3 included uses)
    def reservation(self, aid: str, job: str) -> dict | None: ...  # state, period, reason, awaiting, reap_after
    def reservation_states(self, aid: str) -> list[str]: ...  # state of every reservation the person holds
    def usage_kinds(self, aid: str, job: str) -> list[str]: ...  # the job's append-only usage events, in order
    def counters(self, aid: str, period: str) -> dict | None: ...  # items: the E/I/P counters; None elsewhere
    # usage ledger (Task 31): reaper, requests, grants, overage
    def reserve_for_job(self, led, aid: str, job: str, tenant: str, now) -> None: ...  # reserve tied to a job's tenant
    def plant_job(self, tenant: str, job: str, status: str, lease_until=None) -> None: ...  # a job in that state
    def live_ids(self) -> list[str]: ...  # the reaper's `keep` (Postgres: live_job_ids(); items: [], unused there)
    def plant_subscription(self, aid: str, plan: str, status: str) -> None: ...  # person's plan + subscription
    def plant_plan_only(self, aid: str, plan: str) -> None: ...  # person's plan, subscription left as it is
    # job queue and approvals (Task 32)
    project_missing_error: type = LookupError  # enqueue against a project the tenant does not have
    def plant_project(self, tid: str) -> str: ...  # a project of the tenant; returns its id
    def make_due(self, tid: str, jid: str) -> None: ...  # a queued job's run_after moved into the past
    def running(self, tid: str) -> int | None: ...  # the tenant's stored running counter (None: not stored)
    def job_reservation(self, aid: str, tid: str, jid: str) -> dict | None: ...  # as reservation(), via the job
    # plans and billing (Task 33)
    def subscription(self, aid: str) -> dict | None: ...  # plan_code, status, grace_until (aware datetime or None)
    def event_processed(self, provider: str, event_id: str) -> bool | None: ...  # None: never recorded
    def invoice(self, aid: str, provider_invoice_id: str) -> dict | None: ...  # amount_minor, currency, status, url
    def usage_report_qty(self, key: str) -> int | None: ...  # qty of the stored report, None if none
    # entitlements (Task 38)
    def set_seat_limit(self, code: str, n: int) -> None: ...  # change one plan's seat_limit in the catalog


class PostgresHooks(AccountHooks):
    name = "postgres"
    eager_purge = True

    def __init__(self, db, owner_url=None):
        from remediation.accounts.store import AccountStore
        self.db, self.link_owner, self.owner_url = db, AccountStore, owner_url

    def _owner(self, sql, **p):
        """Writes rem_app may not make (plans, subscriptions, raw jobs), as the schema owner."""
        from sqlalchemy import create_engine, text
        e = create_engine(self.owner_url)
        try:
            with e.begin() as c:
                c.execute(text(sql), p)
        finally:
            e.dispose()

    def _q(self, scope, sql, **p):
        from sqlalchemy import text
        with scope as c:
            return c.execute(text(sql), p).all()

    def role(self, tid, aid):
        rows = self._q(self.db.tenant(tid), "SELECT role FROM memberships WHERE account_id=:a", a=aid)
        return rows[0][0] if rows else None

    def memberships(self, aid):
        return {str(r[0]): r[1] for r in self._q(self.db.account(aid), "SELECT tenant_id, role FROM memberships")}

    def tenant_members(self, tid):
        return {str(r[0]) for r in self._q(self.db.tenant(tid), "SELECT account_id FROM memberships")}

    def identities(self, aid):
        return [(r[0], r[1]) for r in self._q(self.db.account(aid), "SELECT provider, subject FROM identities ORDER BY provider, subject")]

    def account_row(self, aid):
        r = self._q(self.db.account(aid), "SELECT email, email_norm, display_name, deleted_at FROM accounts")[0]
        return {"email": r[0], "email_norm": r[1], "display_name": r[2], "deleted": r[3] is not None}

    def invitations(self, tid):
        rows = self._q(self.db.tenant(tid), "SELECT row_to_json(i)::text, accepted_at FROM invitations i")
        return [{"accepted": r[1] is not None, "text": r[0]} for r in rows]

    def expire_invites(self, tid):
        self._q(self.db.tenant(tid), "UPDATE invitations SET expires_at = now() - interval '1 second' "
                                     "WHERE accepted_at IS NULL RETURNING id")

    def tombstone_periods(self, key_hash):
        rows = self._q(self.db.system(), "SELECT period FROM identity_tombstones WHERE key_hash=:k", k=key_hash)
        return {r[0].strftime("%Y-%m") for r in rows}

    def plant_tombstone(self, key_hash, period):
        self._q(self.db.system(), "INSERT INTO identity_tombstones(key_hash, period) VALUES (:k, CAST(:p AS date)) "
                                  "RETURNING key_hash", k=key_hash, p=f"{period}-01")

    def audit_rows(self, actor, tenants):
        out = []
        for scope in [self.db.system()] + [self.db.tenant(t) for t in tenants]:
            out += [(r[0], r[1]) for r in self._q(scope, "SELECT action, action || detail::text || coalesce(resource,'') "
                                                         "FROM audit_log WHERE actor=:a", a=actor)]
        return out

    def add_project(self, tid):
        self.db.add_project(tid, f"p-{uuid.uuid4().hex[:6]}", f"org/{uuid.uuid4().hex[:8]}")

    def limits_version(self, aid):
        return None

    def with_clock(self, clock):
        from remediation.store.factory import open_store
        return open_store("postgres", db=self.db, salt=SALT, clock=clock)

    def session_stored(self, aid, id_hash):
        return bool(self._q(self.db.account(aid), "SELECT count(*) FROM sessions WHERE id_hash=:h", h=id_hash)[0][0])

    def session_text(self, aid):
        return " ".join(r[0] for r in self._q(self.db.account(aid), "SELECT row_to_json(s)::text FROM sessions s"))

    def session_ttls(self, id_hash):
        return None

    def expire_sessions_db_side(self, aid):
        self._q(self.db.account(aid), "UPDATE sessions SET expires_at = now() - interval '1 second' RETURNING id_hash")

    def ttl_sweep(self, epoch_s):
        pass

    def rate_limit_ttl(self, aid, bucket):
        return None

    # usage ledger: the usage_events rows of migration 0004 (one reserve row, at most one terminal row per job)
    @property
    def no_reservation_error(self):
        from sqlalchemy.exc import DBAPIError
        return DBAPIError

    future_error = no_reservation_error

    def seed_plans(self):
        pass  # migration 0004 seeds them

    def reservation(self, aid, job):
        rows = self._q(self.db.account(aid), "SELECT kind, reason, awaiting_approval, to_char(period, 'YYYY-MM') "
                                             "FROM usage_events WHERE job_id = CAST(:j AS uuid) ORDER BY id", j=job)
        if not rows:
            return None
        terminal = [r for r in rows if r[0] in ("consume", "release")]
        state = {"consume": "CONSUMED", "release": "RELEASED"}[terminal[0][0]] if terminal else "RESERVED"
        return {"state": state, "period": rows[0][3], "reason": terminal[0][1] if terminal else None,
                "awaiting": bool(rows[0][2]), "reap_after": None}

    def reservation_states(self, aid):
        rows = self._q(self.db.account(aid), "SELECT r.job_id, (SELECT x.kind FROM usage_events x WHERE x.job_id = r.job_id "
                                             "AND x.kind IN ('consume','release')) FROM usage_events r "
                                             "WHERE r.kind = 'reserve' AND r.account_id = :a", a=aid)
        return [{"consume": "CONSUMED", "release": "RELEASED", None: "RESERVED"}[r[1]] for r in rows]

    def usage_kinds(self, aid, job):
        return [r[0] for r in self._q(self.db.account(aid), "SELECT kind FROM usage_events WHERE job_id = CAST(:j AS uuid) "
                                                            "ORDER BY id", j=job)]

    def counters(self, aid, period):
        return None

    def reserve_for_job(self, led, aid, job, tenant, now):
        led.reserve(aid, job, now)  # the reaper's keep list (live_job_ids) finds the job by id alone

    def plant_job(self, tenant, job, status, lease_until=None):
        self._owner("INSERT INTO tenants(id, name) VALUES (CAST(:t AS uuid), :t) ON CONFLICT DO NOTHING", t=tenant)
        self._owner("INSERT INTO projects(id, tenant_id, name, repo) VALUES (CAST(:t AS uuid), CAST(:t AS uuid), 'p', :t) "
                    "ON CONFLICT DO NOTHING", t=tenant)
        self._owner("INSERT INTO jobs(id, tenant_id, project_id, idempotency_key, status, locked_until) VALUES "
                    "(CAST(:j AS uuid), CAST(:t AS uuid), CAST(:t AS uuid), :j, :s, :l)",
                    j=job, t=tenant, s=status, l=lease_until)

    def live_ids(self):
        from remediation.queue import Queue
        return Queue(self.db).live_ids()

    def plant_plan_only(self, aid, plan):
        self._owner("INSERT INTO account_plans(account_id, plan_code) VALUES (CAST(:a AS uuid), :p) "
                    "ON CONFLICT (account_id) DO UPDATE SET plan_code = excluded.plan_code", a=aid, p=plan)

    def plant_subscription(self, aid, plan, status):
        self.plant_plan_only(aid, plan)
        self._owner("INSERT INTO subscriptions(account_id, plan_code, status, provider_event_ts, last_event_id) "
                    "VALUES (CAST(:a AS uuid), :p, :s, now(), 'e') ON CONFLICT (account_id) DO UPDATE SET "
                    "plan_code = excluded.plan_code, status = excluded.status", a=aid, p=plan, s=status)

    # job queue and approvals
    @property
    def project_missing_error(self):
        from sqlalchemy.exc import DBAPIError
        return DBAPIError  # the composite foreign key jobs(tenant_id, project_id) -> projects

    def plant_project(self, tid):
        return self.db.add_project(tid, f"p-{uuid.uuid4().hex[:6]}", f"org/{uuid.uuid4().hex[:8]}")

    def make_due(self, tid, jid):
        self._q(self.db.tenant(tid), "UPDATE jobs SET run_after = now() - interval '1 second' WHERE id = CAST(:j AS uuid) "
                                     "RETURNING id", j=jid)

    def running(self, tid):
        return None  # Postgres counts running jobs on demand

    def job_reservation(self, aid, tid, jid):
        return self.reservation(aid, jid)

    # plans and billing: rem_app cannot read the webhook inbox or usage reports, so these read as the schema owner
    def _owner_row(self, sql, **p):
        from sqlalchemy import create_engine, text
        e = create_engine(self.owner_url)
        try:
            with e.begin() as c:
                r = c.execute(text(sql), p).first()
                return tuple(r) if r else None
        finally:
            e.dispose()

    def subscription(self, aid):
        r = self._owner_row("SELECT plan_code, status, grace_until FROM subscriptions WHERE account_id = CAST(:a AS uuid)",
                            a=aid)
        return {"plan_code": r[0], "status": r[1], "grace_until": r[2]} if r else None

    def event_processed(self, provider, event_id):
        r = self._owner_row("SELECT processed_at IS NOT NULL FROM billing_events WHERE provider = :p AND event_id = :e",
                            p=provider, e=event_id)
        return r[0] if r else None

    def invoice(self, aid, provider_invoice_id):
        r = self._owner_row("SELECT amount_minor, currency, status, url FROM invoices WHERE account_id = CAST(:a AS uuid) "
                            "AND provider_invoice_id = :i", a=aid, i=provider_invoice_id)
        return dict(zip(("amount_minor", "currency", "status", "url"), r)) if r else None

    def usage_report_qty(self, key):
        r = self._owner_row("SELECT qty FROM billing_usage_reports WHERE idempotency_key = :k", k=key)
        return r[0] if r else None

    def set_seat_limit(self, code, n):
        self._owner("UPDATE plans SET seat_limit = :n WHERE code = :c", n=n, c=code)


def audit_events(store) -> list[dict]:
    """Every audit entry of an item-backed store, from its durable chains (open_store wires the AuditSink); falls back
    to an in-process RecordingAudit's events for stores built with one."""
    events = getattr(store.audit, "events", None)
    if events is not None:
        return list(events)
    log, out = store.bind(SystemScope("probe")).audit, []
    for chain in log.chains():
        after = 0
        while True:
            page = log.entries(chain, after=after, limit=1000)
            out += page
            if len(page) < 1000:
                break
            after = page[-1]["seq"]
    return out


class ItemHooks(AccountHooks):
    """Probes over the ItemStore the item-backed store was opened on (memory or DynamoDB Local)."""

    byte_ordered_identities = True

    def __init__(self, name, store):
        from remediation.store.item.accounts import ItemAccountRepo
        self.name, self.store, self.items, self.link_owner = name, store, store.items, ItemAccountRepo

    def _all(self, table, pk, prefix=None):
        out, start = [], None
        while True:
            page = self.items.query(table, pk, sk_prefix=prefix, start=start)
            out += page.items
            if page.next is None:
                return out
            start = page.next

    def role(self, tid, aid):
        item = self.items.get(keys.membership_tenant_key(tid, aid))
        return item["role"] if item else None

    def memberships(self, aid):
        return {i["tenant_id"]: i["role"] for i in self._all("main", keys.account_partition(aid), keys.SK_MEMBERSHIP)}

    def tenant_members(self, tid):
        return {i["account_id"] for i in self._all("main", keys.tenant_partition(tid), keys.SK_MEMBERSHIP)}

    def identities(self, aid):
        return [(i["provider"], i["subject"]) for i in self._all("main", keys.account_partition(aid), keys.SK_IDENTITY)]

    def account_row(self, aid):
        p = self.items.get(keys.account_profile_key(aid))
        return {"email": p["email"], "email_norm": p["email_norm"], "display_name": p.get("display_name"),
                "deleted": "deleted_at" in p}

    def _invites(self, tid):
        for inv in self._all("main", keys.tenant_partition(tid), keys.SK_INVITE):
            yield inv, self.items.get(keys.invite_token_key(inv["token_sha256"]))

    def invitations(self, tid):
        return [{"accepted": "accepted_at" in inv or (tok is not None and "accepted_at" in tok),
                 "text": json.dumps([inv, tok], default=str)} for inv, tok in self._invites(tid)]

    def expire_invites(self, tid):
        from remediation.store.items import Set, Update
        past = "2000-01-01T00:00:00.000000Z"
        for inv, tok in list(self._invites(tid)):
            if "accepted_at" in inv:
                continue
            self.items.write(Update(keys.invitation_key(tid, inv["invite_id"]), [Set("expires_at", past)]))
            if tok is not None:
                self.items.write(Update(keys.invite_token_key(inv["token_sha256"]), [Set("expires_at", past)]))

    def tombstone_periods(self, key_hash):
        return {i["SK"].removeprefix("P#") for i in self._all("main", f"TOMB#{key_hash}", "P#")}

    def plant_tombstone(self, key_hash, period):
        from remediation.store.items import Put
        self.items.write(Put(keys.tombstone_key(key_hash, period), {"type": "tombstone"}))

    def audit_rows(self, actor, tenants):
        return [(e["action"], e["action"] + json.dumps(e["detail"], sort_keys=True) + (e["resource"] or ""))
                for e in audit_events(self.store) if e["actor"] == actor]

    def add_project(self, tid):
        from remediation.store.items import Put
        self.items.write(Put(keys.project_key(tid, str(uuid.uuid4())), {"type": "project", "repo": "org/x"}))

    def limits_version(self, aid):
        item = self.items.get(keys.limits_key(aid))
        return int(item["v"]) if item else 0

    def with_clock(self, clock):
        from remediation.store.item import ItemBackedStore
        return ItemBackedStore(self.items, SALT, backend=self.store.backend, clock=clock, audit=self.store.audit)

    def session_stored(self, aid, id_hash):
        return self.items.get(keys.session_key(id_hash)) is not None

    def session_text(self, aid):
        person = self._all("main", keys.account_partition(aid), keys.SK_SESSION)
        sessions = [self.items.get(keys.session_key(i["SK"].removeprefix(keys.SK_SESSION))) for i in person]
        return json.dumps([person, sessions], default=str)

    def session_ttls(self, id_hash):
        s = self.items.get(keys.session_key(id_hash))
        p = self.items.get(keys.session_person_key(s["account_id"], id_hash))
        return [int(s["ttl"]), int(p["ttl"])]

    def expire_sessions_db_side(self, aid):
        pass  # the item backends compare expires_at with the injected clock

    def ttl_sweep(self, epoch_s):
        purge = getattr(self.items, "purge_expired", None)
        if purge is not None:  # memory engine; DynamoDB Local has TTL off (a real sweep is lazy anyway)
            purge(epoch_s)

    def rate_limit_ttl(self, aid, bucket):
        item = self.items.get(keys.rate_limit_key(aid, bucket))
        return int(item["ttl"]) if item else None

    # usage ledger
    future_clock = True

    def seed_plans(self):
        """The plans of migrations 0004/0005 through PlanRepo.seed_plans (idempotent)."""
        from remediation.store.item.billing import PLANS
        self.store.bind(SystemScope("seed")).plans.seed_plans(PLANS)

    def _keys(self, aid):
        return self.store.bind(SystemScope("probe")).ledger.keys_for(aid)

    def reservation(self, aid, job):
        item = self.items.get(keys.reservation_key(self._keys(aid)[0], job))
        if item is None or item["account_id"] != aid:
            return None
        return {"state": item["state"], "period": item["period"], "reason": item.get("reason"),
                "awaiting": bool(item.get("awaiting_approval")), "reap_after": item.get("reap_after"), "item": item}

    def reservation_states(self, aid):
        return [i["state"] for i in self._all("ledger", f"U#E#{self._keys(aid)[0]}", "R#") if i["account_id"] == aid]

    def usage_kinds(self, aid, job):
        # events of one job at the same instant sort by kind in the SK; order them by lifecycle instead
        rank = {"reserve": 0, "consume": 1, "release": 1}
        evs = [i for i in self._all("ledger", f"U#E#{self._keys(aid)[0]}", "EV#") if i.get("job_id") == job]
        return [i["kind"] for i in sorted(evs, key=lambda i: (i["ts"], rank[i["kind"]]))]

    def counters(self, aid, period):
        ek, ik = self._keys(aid)
        out = {}
        for name, item in zip("EIP", self.items.transact_get(list(keys.counter_keys(ek, ik, period)))):
            item = item or {}
            out[name] = {f: int(item.get(f, 0)) for f in ("consumed", "reserved", "granted", "v")}
        return out

    def reserve_for_job(self, led, aid, job, tenant, now):
        led.reserve(aid, job, now, tenant_id=tenant)  # the reaper ConditionChecks job_key(tenant, job)

    def plant_job(self, tenant, job, status, lease_until=None):
        from remediation.store.item.accounts import iso
        from remediation.store.items import Put
        item = {"type": "job", "status": status, "tenant_id": tenant, "job_id": job}
        if lease_until is not None:
            item["lease_until"] = iso(lease_until)
        self.items.write(Put(keys.job_key(tenant, job), item))

    def live_ids(self):
        return []  # items ignore `keep` for jobs with a tenant: the job ConditionCheck alone must keep them

    def plant_plan_only(self, aid, plan):
        from remediation.store.items import Put
        cur = self.items.get(keys.account_plan_key(aid))
        v = int(cur["v"]) + 1 if cur else 1
        self.items.write(Put(keys.account_plan_key(aid), {"type": "account_plan", "plan_code": plan, "v": v}))

    def plant_subscription(self, aid, plan, status):
        from remediation.store.items import Put
        self.plant_plan_only(aid, plan)
        cur = self.items.get(keys.subscription_key(aid))
        v = int(cur["v"]) + 1 if cur else 1
        self.items.write(Put(keys.subscription_key(aid), {"type": "subscription", "plan_code": plan, "status": status,
                                                         "v": v}))

    # job queue and approvals
    def plant_project(self, tid):
        from remediation.store.items import Put
        pid = str(uuid.uuid4())
        self.items.write(Put(keys.project_key(tid, pid), {"type": "project", "project_id": pid, "name": f"p-{pid[:6]}",
                                                          "repo": f"org/{pid[:8]}"}))
        return pid

    def make_due(self, tid, jid):
        from remediation.store.item.accounts import iso
        from remediation.store.items import Set, Update
        past = iso(dt.datetime.now(UTC) - dt.timedelta(seconds=1))
        self.items.write(Update(keys.job_key(tid, jid), [Set("run_after", past), Set("GSI1SK", f"{past}#{jid}")]))

    def running(self, tid):
        return int(self.items.get(keys.tenant_meta_key(tid))["running"])

    def job_reservation(self, aid, tid, jid):
        job = self.items.get(keys.job_key(tid, jid))
        item = self.items.get(keys.reservation_key(job["email_key"], jid))
        if item is None or item["account_id"] != aid:
            return None
        return {"state": item["state"], "period": item["period"], "reason": item.get("reason"),
                "awaiting": bool(item.get("awaiting_approval")), "reap_after": item.get("reap_after"), "item": item}

    # plans and billing
    def subscription(self, aid):
        s = self.items.get(keys.subscription_key(aid))
        if s is None:
            return None
        g = s.get("grace_until")
        return {"plan_code": s["plan_code"], "status": s["status"],
                "grace_until": dt.datetime.fromisoformat(g.replace("Z", "+00:00")) if g else None}

    def event_processed(self, provider, event_id):
        e = self.items.get(keys.billing_event_key(provider, event_id))
        return None if e is None else "processed_at" in e

    def invoice(self, aid, provider_invoice_id):
        i = self.items.get(keys.invoice_key(aid, provider_invoice_id))
        return None if i is None else {"amount_minor": int(i["amount_minor"]), "currency": i["currency"],
                                       "status": i["status"], "url": i.get("url")}

    def usage_report_qty(self, key):
        r = self.items.get(keys.usage_report_key(key))
        return None if r is None else int(r["qty"])

    def set_seat_limit(self, code, n):
        from remediation.store.item.billing import PLANS
        plans = [{**p, "seat_limit": n} if p["code"] == code else p for p in PLANS]
        self.store.bind(SystemScope("seed")).plans.seed_plans(plans)


@pytest.fixture(params=["postgres", "memory", pytest.param("dynamodb", marks=pytest.mark.needs_docker)])
def store_backend(request):
    """(store, hooks) for one backend. Postgres and DynamoDB Local are shared per session; every case uses fresh
    random ids, so cases never see each other's data."""
    from remediation.store.factory import open_store
    if request.param == "postgres":
        db = request.getfixturevalue("db")
        return open_store("postgres", db=db, salt=SALT), PostgresHooks(db, request.getfixturevalue("pg_urls")[0])
    if request.param == "memory":
        store = open_store("memory", salt=SALT)
        return store, ItemHooks("memory", store)
    local = request.getfixturevalue("dynamodb_local")
    store = open_store("dynamodb", client=local.client, env="local", salt=SALT)
    return store, ItemHooks("dynamodb", store)


# Scope-binding helper ------------------------------------------------------------------------------------------------
class Acc:
    """AccountRepo calls, each bound to the narrowest scope that may make it."""

    def __init__(self, store):
        self.store = store

    def preauth(self):
        return self.store.bind(PreAuthScope()).accounts

    def person(self, aid):
        return self.store.bind(PersonScope(aid)).accounts

    def tenant(self, tid, aid=None):
        return self.store.bind(TenantScope(tid, aid)).accounts

    def sign_in(self, provider, subject, email, verified, name):
        return self.preauth().sign_in(provider, subject, email, verified, name)

    def get(self, aid):
        return self.person(aid).get(aid)

    def create_org(self, aid, name):
        return self.person(aid).create_org(aid, name)

    def is_frozen(self, tid):
        return self.tenant(tid).is_frozen(tid)

    def invite(self, tid, inviter, email, role):
        return self.tenant(tid, inviter).invite(tid, inviter, email, role)

    def accept_invite(self, aid, token):
        return self.person(aid).accept_invite(aid, token)

    def set_role(self, tid, actor, target, role):
        return self.tenant(tid, actor).set_role(tid, actor, target, role)

    def delete_account(self, aid):
        return self.person(aid).delete_account(aid)

    def purge_expired_tombstones(self, now):
        return self.store.bind(SystemScope("tombstones")).accounts.purge_expired_tombstones(now)


class Led:
    """UsageLedger calls with the legacy Ledger shape, each bound to the person's own scope (system for the admin
    and reaper calls)."""

    def __init__(self, store):
        self.store = store

    def person(self, aid):
        return self.store.bind(PersonScope(str(aid))).ledger

    def system(self):
        return self.store.bind(SystemScope("ledger-admin")).ledger

    def reserve(self, aid, job, now=None):
        return self.person(aid).reserve(aid, job, now)

    def consume(self, aid, job, now=None):
        return self.person(aid).consume(aid, job, now)

    def release(self, aid, job, reason):
        return self.person(aid).release(aid, job, reason)

    def status(self, aid, now=None):
        return self.person(aid).status(aid, now)

    def request_more(self, aid, message):
        return self.person(aid).request_more(aid, message)


def _email(tag="u"):
    return f"{tag}-{uuid.uuid4().hex[:10]}@example.com"


def _sub():
    return str(uuid.uuid4().int)[:12]


def _period(ts: dt.datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m")


def _first_of_next_month(now):
    return (now.replace(day=28) + dt.timedelta(days=4)).replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _org_with(acc, roles):
    """Owner + one account per extra role, joined through real invitations."""
    owner = acc.sign_in("github", _sub(), _email("own"), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    people = []
    for r in roles:
        e = _email(r)
        p = acc.sign_in("github", _sub(), e, True, r)
        acc.accept_invite(p.id, acc.invite(t, owner.id, e, r))
        people.append(p.id)
    return t, owner.id, people


def _raises(exc, fn, *a):
    with pytest.raises(exc):
        fn(*a)


# ---- sign-in ---------------------------------------------------------------------------------------------------------
def test_same_email_two_providers_one_account(store, h):
    acc, e = Acc(store), _email()
    a = acc.sign_in("github", _sub(), e, True, "A")
    b = acc.sign_in("google", _sub(), e.upper(), True, "A")
    assert a.id == b.id
    assert {p for p, _ in h.identities(a.id)} == {"github", "google"}
    assert len(h.memberships(a.id)) == 1  # linking does not create a second personal org


def test_linking_uses_exact_email_case_insensitive(store, h):
    acc, local = Acc(store), f"jo{uuid.uuid4().hex[:8]}"
    a = acc.sign_in("github", _sub(), f"{local}@gmail.com", True, "J")
    assert acc.sign_in("google", _sub(), f" {local.upper()}@Gmail.com ", True, "J").id == a.id
    # dedup variants are different mailboxes for linking purposes
    assert acc.sign_in("google", _sub(), f"{local[0]}.{local[1:]}@gmail.com", True, "J").id != a.id
    assert acc.sign_in("gitlab", _sub(), f"{local}+x@googlemail.com", True, "J").id != a.id


def test_plus_tag_does_not_link_or_accept_but_shares_allowance_key(store, h):
    acc, base = Acc(store), f"bob{uuid.uuid4().hex[:8]}"
    bob = acc.sign_in("github", _sub(), f"{base}@corp.com", True, "Bob")
    tagged = acc.sign_in("google", _sub(), f"{base}+x@corp.com", True, "Bob")
    assert tagged.id != bob.id
    assert tagged.email_norm == bob.email_norm  # same dedup key
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    tok = acc.invite(owner.personal_tenant_id, owner.id, f"{base}@corp.com", "member")
    _raises(InviteInvalid, acc.accept_invite, tagged.id, tok)
    assert h.role(owner.personal_tenant_id, tagged.id) is None
    assert acc.accept_invite(bob.id, tok) == owner.personal_tenant_id
    # deleting bob@ tombstones the dedup email key, which blocks a fresh bob+y@ sign-up this month
    acc.delete_account(bob.id)
    assert acc.sign_in("gitlab", _sub(), f"{base}+y@corp.com", True, "Bob").reset_blocked_until is not None


def test_same_identity_signs_in_to_same_account(store, h):
    acc, s, e = Acc(store), _sub(), _email()
    assert acc.sign_in("github", s, e, True, "A").id == acc.sign_in("github", s, e, True, "A").id


def test_unverified_email_refused(store, h):
    _raises(SignInRefused, Acc(store).sign_in, "github", _sub(), _email(), False, "A")


def test_disposable_email_refused(store, h):
    _raises(SignInRefused, Acc(store).sign_in, "github", _sub(), "x@mailinator.com", True, "A")


def test_malformed_email_refused(store, h):
    for email in ["@example.com", "+tag@example.com", "no-at-sign", "", "a@"]:
        _raises(SignInRefused, Acc(store).sign_in, "github", _sub(), email, True, "A")


def test_first_login_creates_personal_org(store, h):
    acc = Acc(store)
    a = acc.sign_in("github", _sub(), _email(), True, "Ada")
    assert a.reset_blocked_until is None
    ms = h.memberships(a.id)
    assert list(ms.values()) == ["owner"]
    assert a.personal_tenant_id == next(iter(ms))
    assert h.tenant_members(a.personal_tenant_id) == {a.id}
    assert not acc.is_frozen(a.personal_tenant_id)
    assert "account.created" in [act for act, _ in h.audit_rows(f"account:{a.id}", [a.personal_tenant_id])]


def test_audit_never_holds_email_or_token(store, h):
    acc, e = Acc(store), _email("secretmail")
    a = acc.sign_in("github", _sub(), e, True, "A")
    acc.sign_in("google", _sub(), e, True, "A")  # link event (no tenant)
    tok = acc.invite(a.personal_tenant_id, a.id, _email("secretmail"), "member")
    acc.delete_account(a.id)
    rows = [txt for _, txt in h.audit_rows(f"account:{a.id}", [a.personal_tenant_id])]
    assert len(rows) >= 5 and not any("secretmail" in r or tok in r for r in rows)


# ---- orgs and roles --------------------------------------------------------------------------------------------------
def test_create_org_owner_membership(store, h):
    acc = Acc(store)
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    t = acc.create_org(a.id, f"org-{uuid.uuid4()}")
    assert h.role(t, a.id) == "owner"
    assert len(h.memberships(a.id)) == 2
    assert not acc.is_frozen(t)


def test_org_names_are_per_owner_labels(store, h):
    acc = Acc(store)
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    b = acc.sign_in("github", _sub(), _email(), True, "B")
    ta, tb = acc.create_org(a.id, "Acme"), acc.create_org(b.id, "Acme")
    assert ta != tb
    assert acc.create_org(a.id, "Acme") != ta  # the same owner may reuse a label too
    assert tb not in h.memberships(a.id) and ta not in h.memberships(b.id)
    assert h.tenant_members(ta) == {a.id} and h.tenant_members(tb) == {b.id}


def test_last_owner_cannot_be_demoted(store, h):
    acc = Acc(store)
    t, owner, (admin,) = _org_with(acc, ["admin"])
    _raises(Forbidden, acc.set_role, t, owner, owner, "admin")
    assert h.role(t, owner) == "owner"
    acc.set_role(t, owner, admin, "owner")
    acc.set_role(t, owner, owner, "member")  # now there is another owner
    assert h.role(t, owner) == "member"
    _raises(Forbidden, acc.set_role, t, admin, admin, "viewer")  # the remaining sole owner
    assert not acc.is_frozen(t)


def test_set_role_requires_admin(store, h):
    acc = Acc(store)
    t, owner, (admin, member) = _org_with(acc, ["admin", "member"])
    _raises(Forbidden, acc.set_role, t, member, admin, "viewer")
    _raises(Forbidden, acc.set_role, t, member, member, "admin")  # no self-promotion
    _raises(Forbidden, acc.set_role, t, admin, owner, "member")  # admins cannot touch owners
    _raises(Forbidden, acc.set_role, t, admin, member, "owner")  # nor create them
    acc.set_role(t, admin, member, "viewer")
    assert h.role(t, member) == "viewer"
    assert h.memberships(member)[t] == "viewer"  # both sides of the membership change together
    _raises(AccountError, acc.set_role, t, owner, member, "root")


def test_outsider_cannot_set_role_or_invite(store, h):
    acc = Acc(store)
    t, owner, (member,) = _org_with(acc, ["member"])
    outsider = acc.sign_in("github", _sub(), _email(), True, "X")
    _raises(Forbidden, acc.set_role, t, outsider.id, member, "viewer")
    _raises(Forbidden, acc.invite, t, outsider.id, _email(), "member")
    _raises(Forbidden, acc.invite, t, member, _email(), "member")


# ---- invitations -----------------------------------------------------------------------------------------------------
def test_invite_token_single_use_and_expires(store, h):
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("inv")
    bob = acc.sign_in("google", _sub(), e, True, "Bob")
    tok = acc.invite(t, owner.id, e, "member")
    invs = h.invitations(t)  # stored as hash only
    assert len(invs) == 1 and tok not in invs[0]["text"]
    assert hashlib.sha256(tok.encode()).hexdigest() in invs[0]["text"]
    assert acc.accept_invite(bob.id, tok) == t
    assert h.role(t, bob.id) == "member"
    _raises(InviteInvalid, acc.accept_invite, bob.id, tok)  # single use

    e2 = _email("late")
    carol = acc.sign_in("google", _sub(), e2, True, "Carol")
    tok2 = acc.invite(t, owner.id, e2, "viewer")
    h.expire_invites(t)
    _raises(InviteInvalid, acc.accept_invite, carol.id, tok2)
    assert h.role(t, carol.id) is None


def test_invite_bound_to_invited_email(store, h):
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("right")
    tok = acc.invite(t, owner.id, e, "admin")
    mallory = acc.sign_in("github", _sub(), _email("wrong"), True, "M")
    _raises(InviteInvalid, acc.accept_invite, mallory.id, tok)
    assert h.role(t, mallory.id) is None
    right = acc.sign_in("github", _sub(), e, True, "R")
    assert acc.accept_invite(right.id, tok) == t  # mismatch did not burn the token
    assert h.role(t, right.id) == "admin"


def test_invite_does_not_demote_existing_member(store, h):
    acc = Acc(store)
    t, owner, (admin,) = _org_with(acc, ["admin"])
    e = acc.get(admin).email
    acc.accept_invite(admin, acc.invite(t, owner, e, "viewer"))
    assert h.role(t, admin) == "admin"
    assert all(i["accepted"] for i in h.invitations(t))  # the token is still consumed


def test_invite_bad_role_refused(store, h):
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    _raises(AccountError, acc.invite, owner.personal_tenant_id, owner.id, _email(), "owner")


# ---- deletion and tombstones -----------------------------------------------------------------------------------------
def test_delete_then_resignup_keeps_tombstone(store, h):
    acc, s, e = Acc(store), _sub(), _email("del")
    a = acc.sign_in("github", s, e, True, "A")
    acc.delete_account(a.id)
    now = dt.datetime.now(UTC)
    for k in (identity_key_hash("github", s, "", SALT), identity_key_hash("email", "", e.lower(), SALT)):
        assert _period(now) in h.tombstone_periods(k)
    b = acc.sign_in("github", s, e, True, "A")
    assert b.id != a.id
    assert b.reset_blocked_until == _first_of_next_month(now)
    # same email via another provider is also caught
    c2 = acc.sign_in("google", _sub(), e, True, "A")
    assert c2.id == b.id and c2.reset_blocked_until == _first_of_next_month(now)


def test_delete_tombstone_by_email_alone(store, h):
    acc, e = Acc(store), _email("em")
    a = acc.sign_in("github", _sub(), e, True, "A")
    acc.delete_account(a.id)
    assert acc.sign_in("gitlab", _sub(), e, True, "A").reset_blocked_until is not None


def test_delete_scrubs_account_and_freezes_sole_owner_orgs(store, h):
    acc = Acc(store)
    t, owner, (member,) = _org_with(acc, ["member"])
    personal = list(h.memberships(owner))
    acc.delete_account(owner)
    row = h.account_row(owner)
    assert row["deleted"] and "@" not in row["email_norm"] and row["email"] == "" and row["display_name"] is None
    assert h.identities(owner) == [] and h.memberships(owner) == {}
    assert owner not in h.tenant_members(t)
    assert set(personal) >= {t}
    assert acc.is_frozen(t)
    _raises(Forbidden, acc.invite, t, member, _email(), "member")  # frozen: the remaining member cannot invite
    _raises(Forbidden, acc.set_role, t, member, member, "owner")
    _raises(AccountError, acc.delete_account, owner)  # already deleted
    _raises(AccountError, acc.get, owner)


def test_delete_keeps_org_with_other_owner_live(store, h):
    acc = Acc(store)
    t, owner, (co,) = _org_with(acc, ["admin"])
    acc.set_role(t, owner, co, "owner")
    acc.delete_account(owner)
    assert not acc.is_frozen(t)
    acc.invite(t, co, _email(), "member")


def test_purge_expired_tombstones(store, h):
    """Postgres deletes months before the current one; the item backends leave that to TTL (spec 1.3) and return 0.
    Either way an old period's tombstone no longer blocks and the current month's ones stay."""
    acc, s = Acc(store), _sub()
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    acc.delete_account(a.id)
    old = identity_key_hash("github", s, "", SALT)
    h.plant_tombstone(old, "2000-01")
    now = dt.datetime.now(UTC)
    n = acc.purge_expired_tombstones(now)
    if h.eager_purge:
        assert n >= 1 and h.tombstone_periods(old) == set()
    else:
        assert n == 0
    assert acc.sign_in("github", s, _email(), True, "B").reset_blocked_until is None
    assert _period(now) in h.tombstone_periods(identity_key_hash("email", "", a.email_norm, SALT))


def test_stale_tombstone_refreshed_on_new_deletion(store, h):
    acc, s, e = Acc(store), _sub(), _email("stale")
    k = identity_key_hash("github", s, "", SALT)
    h.plant_tombstone(k, "2000-01")
    a = acc.sign_in("github", s, e, True, "A")
    assert a.reset_blocked_until is None  # an old month's tombstone does not block
    acc.delete_account(a.id)
    assert _period(dt.datetime.now(UTC)) in h.tombstone_periods(k)
    assert acc.sign_in("github", s, e, True, "A").reset_blocked_until is not None


# ---- pre-auth lookups and scope binding (SECURITY DEFINER contracts, re-expressed) ------------------------------------
def test_lookup_functions_return_only_live_ids(store, h):
    acc, s, e = Acc(store), _sub(), _email()
    a = acc.sign_in("github", s, e, True, "A")
    pre = acc.preauth()
    assert pre.account_by_identity("github", s).id == a.id
    assert pre.account_by_email(e).id == a.id
    assert pre.account_by_email(f"  {e.upper()} ").id == a.id  # exact form: trim + lower
    assert pre.account_by_identity("github", "nope") is None
    assert pre.account_by_email("nobody@x.io") is None
    acc.delete_account(a.id)
    assert pre.account_by_email(e) is None
    assert pre.account_by_identity("github", s) is None


def test_accept_invitation_requires_matching_account_scope(store, h):
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email()
    victim = acc.sign_in("github", _sub(), e, True, "V")
    tok = acc.invite(t, owner.id, e, "member")
    attacker = acc.sign_in("github", _sub(), _email(), True, "X")
    for scope in (PersonScope(attacker.id), PreAuthScope(), SystemScope("x"), TenantScope(t, attacker.id), TenantScope(t)):
        _raises(ScopeViolation, store.bind(scope).accounts.accept_invite, victim.id, tok)
    assert h.role(t, victim.id) is None
    assert acc.accept_invite(victim.id, tok) == t


def test_create_account_function_refuses_mismatched_scope(store, h):
    e = _email()
    for scope in (PersonScope(str(uuid.uuid4())), TenantScope(str(uuid.uuid4()))):
        _raises(ScopeViolation, store.bind(scope).accounts.sign_in, "github", _sub(), e, True, "X")
    assert Acc(store).preauth().account_by_email(e) is None


def test_purge_function_cannot_delete_current_month(store, h):
    k = f"cur-{uuid.uuid4()}"
    today = _period(dt.datetime.now(UTC))
    h.plant_tombstone(k, today)
    Acc(store).purge_expired_tombstones(dt.datetime(2999, 1, 1, tzinfo=UTC))
    assert h.tombstone_periods(k) == {today}


def test_accept_invitation_refused_for_frozen_org(store, h):
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("frz")
    tok = acc.invite(t, owner.id, e, "admin")
    joiner = acc.sign_in("github", _sub(), e, True, "J")
    acc.delete_account(owner.id)
    assert acc.is_frozen(t)
    _raises(InviteInvalid, acc.accept_invite, joiner.id, tok)
    assert h.role(t, joiner.id) is None


def test_link_racing_delete_re_resolves(store, h):
    acc, e = Acc(store), _email("race")
    victim = acc.sign_in("github", _sub(), e, True, "V")
    owner = h.link_owner
    real_link, calls = owner._link, []

    def link_after_delete(self, aid, provider, subject):  # the account is deleted between lookup and link
        if not calls:
            acc.delete_account(aid)
        calls.append(aid)
        return real_link(self, aid, provider, subject)

    owner._link = link_after_delete
    try:
        s = _sub()
        fresh = acc.sign_in("google", s, e, True, "V")
    finally:
        owner._link = real_link
    assert calls == [victim.id]  # link refused once, then a new account was created rather than resurrecting
    assert fresh.id != victim.id and fresh.reset_blocked_until is not None
    assert h.identities(victim.id) == []
    assert h.identities(fresh.id) == [("google", s)]


# ---- added by Task 28 ------------------------------------------------------------------------------------------------
def test_identity_sk_order_is_byte_order(store, h):
    """keys_for picks the first identity by SK order, which is UTF-8 byte order on the item backends (spec 1.3):
    `B` (0x42) sorts before `a` (0x61), unlike a case-insensitive collation."""
    if not h.byte_ordered_identities:
        return  # Postgres orders by its collation; the legacy ORDER BY is pinned in test_account_store / the ledger
    acc, e = Acc(store), _email()
    idents = [("github", "a"), ("github", "B"), ("gitlab", "9"), ("gitlab", "10"), ("git", "z"), ("github", "é")]
    aid = {acc.sign_in(p, s, e, True, "A").id for p, s in idents}
    assert len(aid) == 1
    got = h.identities(aid.pop())
    assert got == sorted(idents, key=lambda ps: f"{ps[0]}#{ps[1]}".encode("utf-8"))
    assert got.index(("github", "B")) < got.index(("github", "a")) < got.index(("github", "é"))
    assert got.index(("gitlab", "10")) < got.index(("gitlab", "9"))


def test_accept_invite_on_frozen_org_does_not_burn_token(store, h):
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    e = _email("frz")
    tok = acc.invite(t, owner.id, e, "member")
    joiner = acc.sign_in("github", _sub(), e, True, "J")
    acc.delete_account(owner.id)
    _raises(InviteInvalid, acc.accept_invite, joiner.id, tok)
    assert [i["accepted"] for i in h.invitations(t)] == [False]  # the whole accept was cancelled
    assert h.memberships(joiner.id) == {joiner.personal_tenant_id: "owner"}


def _race(fns):
    """Run the callables at once (barrier start); return (results, errors) in order."""
    barrier = threading.Barrier(len(fns))
    results, errors = [None] * len(fns), [None] * len(fns)

    def run(i, fn):
        barrier.wait()
        try:
            results[i] = fn()
        except Exception as ex:  # collected and asserted by the caller
            errors[i] = ex

    threads = [threading.Thread(target=run, args=(i, fn)) for i, fn in enumerate(fns)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    return results, errors


def test_link_vs_delete_race_one_wins(store, h):
    """A second identity linking to an account while that account is deleted: either the link lands first (and the
    delete removes it with the rest) or the delete does (and sign-in creates a fresh account). Never a link to a
    deleted account, never a live sentinel pointing at it."""
    acc, pre = Acc(store), Acc(store).preauth()
    for _ in range(4):
        e, s = _email("lvd"), _sub()
        victim = acc.sign_in("github", _sub(), e, True, "V")
        (fresh, _), errors = _race([lambda: acc.sign_in("google", s, e, True, "V"), lambda: acc.delete_account(victim.id)])
        assert errors == [None, None], errors
        _raises(AccountError, acc.get, victim.id)
        assert h.identities(victim.id) == [] and h.memberships(victim.id) == {}
        by_ident, by_email = pre.account_by_identity("google", s), pre.account_by_email(e)
        if fresh.id == victim.id:  # link won, then the delete removed it
            assert by_ident is None and by_email is None
        else:  # delete won, sign-in created a fresh account
            assert by_ident.id == fresh.id and by_email.id == fresh.id
            assert h.identities(fresh.id) == [("google", s)]
        again = acc.sign_in("google", s, e, True, "V")  # nothing left behind blocks the identity
        assert acc.get(again.id).id == again.id and again.id != victim.id


def test_concurrent_invites_same_actor_serialised(store, h):
    """Invites by one person serialise on `A#<actor>/LIMITS` (spec 2.5): every concurrent invite lands exactly once
    and each bumps the version once (on the item backends; Postgres has no such item)."""
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email(), True, "O")
    t = acc.create_org(owner.id, f"org-{uuid.uuid4()}")
    before = h.limits_version(owner.id)
    n = 5
    tokens, errors = _race([lambda: acc.invite(t, owner.id, _email("ci"), "member") for _ in range(n)])
    assert errors == [None] * n, errors
    assert len(set(tokens)) == n and len(h.invitations(t)) == n
    if before is not None:
        assert h.limits_version(owner.id) == before + n


def test_stale_tombstone_ignored(store, h):
    """A tombstone item from an older `P#` period is still present (TTL deletion is lazy) and must not block."""
    acc, s, e = Acc(store), _sub(), _email("old")
    last_month = _period(dt.datetime.now(UTC).replace(day=1) - dt.timedelta(days=1))
    h.plant_tombstone(identity_key_hash("github", s, "", SALT), last_month)
    h.plant_tombstone(identity_key_hash("email", "", e, SALT), last_month)
    assert h.tombstone_periods(identity_key_hash("github", s, "", SALT)) >= {last_month}
    assert acc.sign_in("github", s, e, True, "A").reset_blocked_until is None
    s2 = _sub()  # the current period does block
    h.plant_tombstone(identity_key_hash("github", s2, "", SALT), _period(dt.datetime.now(UTC)))
    assert acc.sign_in("github", s2, _email(), True, "A").reset_blocked_until is not None


def test_scope_violations_refused(store, h):
    acc = Acc(store)
    t, owner, (member,) = _org_with(acc, ["member"])
    other = acc.sign_in("github", _sub(), _email(), True, "Z")
    before = (h.memberships(owner), h.memberships(member), h.tenant_members(t))
    b = lambda scope: store.bind(scope).accounts  # noqa: E731
    refused = [
        (b(PersonScope(other.id)).get, owner),
        (b(TenantScope(t, member)).get, owner),
        (b(PersonScope(owner)).sign_in, "github", _sub(), _email(), True, "X"),
        (b(SystemScope("x")).create_org, owner, "x"),
        (b(PreAuthScope()).create_org, owner, "x"),
        (b(PersonScope(other.id)).create_org, owner, "x"),
        (b(TenantScope(other.personal_tenant_id, owner)).invite, t, owner, _email(), "member"),
        (b(TenantScope(t, other.id)).invite, t, owner, _email(), "member"),
        (b(PersonScope(owner)).invite, t, owner, _email(), "member"),
        (b(PersonScope(owner)).set_role, t, owner, member, "admin"),
        (b(TenantScope(t, member)).set_role, t, owner, member, "admin"),
        # a tenant scope with no person attached cannot act as an arbitrary member (Ruling 22)
        (b(TenantScope(t)).invite, t, owner, _email(), "member"),
        (b(TenantScope(t)).set_role, t, owner, member, "admin"),
        (b(PersonScope(owner)).finish_deletions,),
        (b(TenantScope(t, owner)).finish_deletions,),
        (b(TenantScope(t)).delete_account, member),
        (b(PersonScope(other.id)).delete_account, member),
        (b(PersonScope(owner)).purge_expired_tombstones, dt.datetime.now(UTC)),
        (b(PreAuthScope()).purge_expired_tombstones, dt.datetime.now(UTC)),
        (b(PersonScope(owner)).is_frozen, t),
        (b(TenantScope(other.personal_tenant_id)).is_frozen, t),
        (b(PersonScope(owner)).account_by_email, "x@example.com"),
        (b(TenantScope(t)).account_by_identity, "github", "x"),
        (b(PersonScope(other.id)).is_member, owner, t),
        (b(PersonScope(other.id)).owned_tenants, owner),
        (b(PersonScope(other.id)).count_owned, owner),
        (b(TenantScope(t, member)).seats, owner),
        # ids never reach another key prefix
        (b(PreAuthScope()).sign_in, "git#hub", _sub(), _email(), True, "X"),
        (b(PreAuthScope()).account_by_identity, "github#1", "2"),
        (b(PersonScope(f"{owner}#MEM#{t}")).get, f"{owner}#MEM#{t}"),
        (b(TenantScope(f"{t}#X", owner)).invite, f"{t}#X", owner, _email(), "member"),
        (b(PersonScope("")).get, ""),
    ]
    for fn, *args in refused:
        _raises(ScopeViolation, fn, *args)
    assert (h.memberships(owner), h.memberships(member), h.tenant_members(t)) == before
    assert acc.get(member).id == member


def test_entitlement_queries(store, h):
    """is_member / owned_tenants / count_owned / seats: the per-person counts Entitlements needs (spec 1.3)."""
    acc = Acc(store)
    t, owner, (member,) = _org_with(acc, ["member"])
    o = acc.get(owner)
    outsider = acc.sign_in("github", _sub(), _email(), True, "X")
    p = acc.person(owner)
    assert p.is_member(owner, t) and p.is_member(owner, o.personal_tenant_id)
    assert acc.tenant(t).is_member(member, t)
    assert not acc.person(outsider.id).is_member(outsider.id, t)
    assert set(p.owned_tenants(owner)) == {t, o.personal_tenant_id}
    assert acc.person(member).owned_tenants(member) == [acc.get(member).personal_tenant_id]
    assert p.count_owned(owner) == 0
    h.add_project(t)
    h.add_project(t)
    h.add_project(o.personal_tenant_id)
    assert p.count_owned(owner) == 3
    assert acc.person(member).count_owned(member) == 0
    # seats: distinct live members across owned orgs (owner counted once) + pending invites not already members
    assert p.seats(owner) == 2
    acc.invite(t, owner, _email("pend"), "viewer")
    acc.invite(o.personal_tenant_id, owner, acc.get(member).email, "viewer")  # already a member elsewhere: not extra
    assert p.seats(owner) == 3
    h.expire_invites(t)
    assert p.seats(owner) == 2
    assert acc.person(member).seats(member) == 1


def test_delete_account_with_many_organisations(store, h):
    """Deleting a person who owns 35 organisations and belongs to another (over 100 item writes on the item
    backends) completes: every membership is gone, every solely owned organisation is frozen, the shared one stays
    live, and the identity and email are free again (Ruling 22: no fail-closed ceiling)."""
    acc = Acc(store)
    t, other_owner, (victim_id,) = _org_with(acc, ["member"])
    victim = acc.get(victim_id)
    owned = [victim.personal_tenant_id] + [acc.create_org(victim_id, f"o{i}") for i in range(35)]
    assert len(h.memberships(victim_id)) == 37
    acc.delete_account(victim_id)
    _raises(AccountError, acc.get, victim_id)
    assert h.memberships(victim_id) == {} and h.identities(victim_id) == []
    assert all(acc.is_frozen(o) and victim_id not in h.tenant_members(o) for o in owned)
    assert not acc.is_frozen(t) and victim_id not in h.tenant_members(t)
    assert sorted(a for a, _ in h.audit_rows(f"account:{victim_id}", owned) if a == "org.frozen") == ["org.frozen"] * 36
    assert acc.preauth().account_by_email(victim.email) is None
    again = acc.sign_in("github", _sub(), victim.email, True, "V")
    assert again.id != victim_id and again.reset_blocked_until is not None


def test_finish_deletions_is_system_only_and_idempotent(store, h):
    acc = Acc(store)
    a = acc.sign_in("github", _sub(), _email(), True, "A")
    acc.delete_account(a.id)
    sysrepo = store.bind(SystemScope("deletions")).accounts
    assert sysrepo.finish_deletions() >= 0
    assert sysrepo.finish_deletions() >= 0  # nothing left for this account; never fails
    assert h.memberships(a.id) == {}
    _raises(AccountError, acc.delete_account, a.id)  # deleting twice is still "account not found"


ACCOUNT_CASES: dict[str, Callable] = {
    name: fn for name, fn in globals().items() if name.startswith("test_") and callable(fn) and fn.__module__ == __name__
}


def run_accounts_contract(store, hooks: AccountHooks) -> None:
    for case in ACCOUNT_CASES.values():
        case(store, hooks)


# =====================================================================================================================
# SessionRepo and RateLimiter (Task 29). Session behaviours moved from test_sessions_api.py (which keeps the HTTP flow
# against Postgres); the limiter replaces the in-process per-key bucket with a per-person one.
# =====================================================================================================================
from remediation.accounts.sessions import Session, hash_session_id  # noqa: E402
from remediation.auth import ROLE_SCOPES, AuthError  # noqa: E402

SESSION_TTL = dt.timedelta(hours=8)


class Clock:
    """Starts at real now (so periods and SQL now() agree with it) and only moves when a case advances it."""

    def __init__(self, at: dt.datetime | None = None):
        self.t = at or dt.datetime.now(UTC)

    def __call__(self) -> dt.datetime:
        return self.t

    def advance(self, **kw) -> None:
        self.t += dt.timedelta(**kw)


class Ses:
    """SessionRepo / RateLimiter calls, each bound to the narrowest scope that may make it."""

    def __init__(self, store):
        self.store = store

    def create(self, aid):
        return self.store.bind(PersonScope(aid)).sessions.create(aid)

    def lookup(self, raw):
        return self.store.bind(PreAuthScope()).sessions.lookup(raw)

    def revoke(self, raw):
        return self.store.bind(PreAuthScope()).sessions.revoke(raw)

    def revoke_all(self, aid):
        return self.store.bind(PersonScope(aid)).sessions.revoke_all(aid)

    def memberships(self, aid):
        return self.store.bind(PersonScope(aid)).sessions.memberships(aid)

    def principal(self, aid, header):
        return self.store.bind(PersonScope(aid)).sessions.principal(aid, header)

    def take(self, aid, bucket, per_minute, per_day=None):
        return self.store.bind(PersonScope(aid)).rate_limits.take(aid, bucket, per_minute, per_day)


def _person(store):
    return Acc(store).sign_in("github", _sub(), _email("ses"), True, "S")


def test_session_store_hash_only(store, h):
    """Only the SHA-256 of the cookie value is stored; lookup returns the account and its CSRF token; revoke is
    single-shot."""
    ses, a = Ses(store), _person(store)
    raw, csrf = ses.create(a.id)
    assert len(raw) >= 32 and len(csrf) >= 32 and raw != csrf
    assert h.session_stored(a.id, hashlib.sha256(raw.encode()).hexdigest()) and not h.session_stored(a.id, raw)
    assert raw not in h.session_text(a.id) and csrf in h.session_text(a.id)
    assert ses.lookup(raw) == Session(a.id, csrf)
    assert ses.revoke(raw) is True and ses.lookup(raw) is None and ses.revoke(raw) is False


def test_unknown_session_is_none(store, h):
    ses = Ses(store)
    for raw in ("forged", "", hash_session_id("forged")):
        assert ses.lookup(raw) is None and ses.revoke(raw) is False


def test_logout_revokes_only_that_session(store, h):
    ses, a = Ses(store), _person(store)
    (r1, c1), (r2, c2) = ses.create(a.id), ses.create(a.id)
    assert c1 != c2
    assert ses.revoke(r1) is True
    assert ses.lookup(r1) is None and ses.lookup(r2) == Session(a.id, c2)


def test_expired_session_not_returned_before_ttl_delete(store, h):
    """Expiry is decided by `expires_at` on every read; the TTL (expires + 1 day) only tidies up later, so an
    expired session whose item still exists is refused."""
    clock = Clock()
    st = h.with_clock(clock)
    ses, a = Ses(st), _person(st)
    raw, csrf = ses.create(a.id)
    hsh = hash_session_id(raw)
    expires = clock() + SESSION_TTL
    ttls = h.session_ttls(hsh)
    if ttls is not None:
        assert ttls == [calendar.timegm(expires.utctimetuple()) + 86400] * 2
    clock.advance(hours=7, minutes=59)
    assert ses.lookup(raw) == Session(a.id, csrf)
    clock.advance(minutes=1, seconds=1)
    h.expire_sessions_db_side(a.id)
    h.ttl_sweep(clock().timestamp())  # nothing is due yet: the item outlives its expiry by a day
    assert h.session_stored(a.id, hsh)
    assert ses.lookup(raw) is None
    assert ses.revoke(raw) is True  # as legacy: an expired but unrevoked session can still be revoked once


def test_deleted_account_session_is_none(store, h):
    acc, ses, a = Acc(store), Ses(store), _person(store)
    raw, _ = ses.create(a.id)
    acc.delete_account(a.id)
    assert ses.lookup(raw) is None
    _raises(AccountError, ses.create, a.id)


def test_revoke_all_on_account_delete(store, h):
    """Account deletion drops every session of the person, both items (the same removal revoke_all does)."""
    acc, ses, a = Acc(store), Ses(store), _person(store)
    raws = [ses.create(a.id)[0] for _ in range(3)]
    ses.revoke(raws[0])
    acc.delete_account(a.id)
    for raw in raws:
        assert ses.lookup(raw) is None
    for raw in raws[1:]:
        assert not h.session_stored(a.id, hash_session_id(raw))


def test_revoke_all(store, h):
    """Returns how many sessions could still authenticate; removes them all; the account stays live."""
    acc, ses, a = Acc(store), Ses(store), _person(store)
    other = _person(store)
    keep, _ = ses.create(other.id)
    raws = [ses.create(a.id)[0] for _ in range(3)]
    assert ses.revoke(raws[0]) is True
    assert ses.revoke_all(a.id) == 2
    assert all(ses.lookup(r) is None for r in raws) and not any(h.session_stored(a.id, hash_session_id(r)) for r in raws[1:])
    assert ses.revoke_all(a.id) == 0
    assert store.bind(SystemScope("logout-everywhere")).sessions.revoke_all(a.id) == 0
    assert ses.lookup(keep) is not None and acc.get(a.id).id == a.id
    raw, _ = ses.create(a.id)
    assert store.bind(SystemScope("logout-everywhere")).sessions.revoke_all(a.id) == 1 and ses.lookup(raw) is None


def test_session_memberships(store, h):
    acc, ses = Acc(store), Ses(store)
    t, owner, (member,) = _org_with(acc, ["viewer"])
    m = acc.get(member)
    assert ses.memberships(member) == sorted([{"tenant_id": m.personal_tenant_id, "role": "owner"},
                                              {"tenant_id": t, "role": "viewer"}], key=lambda r: r["tenant_id"])
    acc.set_role(t, owner, member, "member")
    assert {"tenant_id": t, "role": "member"} in ses.memberships(member)


def test_session_principal(store, h):
    """The personal tenant by default, or the `x-tenant-id` tenant where the person is a member; scopes from the
    role; anything else is 403 insufficient_scope."""
    acc, ses = Acc(store), Ses(store)
    t, owner, (member,) = _org_with(acc, ["viewer"])
    o = acc.get(owner)
    p = ses.principal(owner, None)
    assert (p.sub, p.tenant, p.scopes, p.account_id, p.source) == (
        f"account:{owner}", o.personal_tenant_id, ROLE_SCOPES["owner"], owner, "session")
    p = ses.principal(member, t)
    assert (p.tenant, p.scopes) == (t, ROLE_SCOPES["viewer"])
    acc.set_role(t, owner, member, "member")
    assert ses.principal(member, t.upper()).scopes == ROLE_SCOPES["member"]  # header normalised like a UUID
    outsider = _person(store)
    for aid, header in [(outsider.id, t), (outsider.id, "not-a-uuid"), (outsider.id, str(uuid.uuid4()))]:
        with pytest.raises(AuthError) as e:
            ses.principal(aid, header)
        assert (e.value.status, e.value.error) == (403, "insufficient_scope")
    acc.delete_account(member)
    for header in (None, t):
        with pytest.raises(AuthError):
            ses.principal(member, header)


def test_session_scope_violations_refused(store, h):
    ses, a, other = Ses(store), _person(store), _person(store)
    raw, _ = ses.create(a.id)
    t = a.personal_tenant_id
    b = lambda scope: store.bind(scope)  # noqa: E731
    refused = [
        (b(PersonScope(other.id)).sessions.create, a.id),
        (b(PreAuthScope()).sessions.create, a.id),
        (b(TenantScope(t)).sessions.create, a.id),
        (b(PersonScope(a.id)).sessions.lookup, raw),
        (b(TenantScope(t, a.id)).sessions.revoke, raw),
        (b(PersonScope(other.id)).sessions.revoke_all, a.id),
        (b(PreAuthScope()).sessions.revoke_all, a.id),
        (b(TenantScope(t)).sessions.revoke_all, a.id),
        (b(PersonScope(other.id)).sessions.memberships, a.id),
        (b(PreAuthScope()).sessions.principal, a.id, None),
        (b(PersonScope(other.id)).sessions.principal, a.id, t),
        (b(PersonScope(f"{a.id}#MEM#{t}")).sessions.memberships, f"{a.id}#MEM#{t}"),
        (b(PersonScope("")).sessions.create, ""),
        (b(PersonScope(other.id)).rate_limits.take, a.id, "mcp", 10),
        (b(PreAuthScope()).rate_limits.take, a.id, "mcp", 10),
        (b(TenantScope(t, other.id)).rate_limits.take, a.id, "mcp", 10),
        (b(TenantScope(t)).rate_limits.take, a.id, "mcp", 10),
        (b(PersonScope(a.id)).rate_limits.take, a.id, "mcp#D#2026-01-01", 10),
        (b(PersonScope(a.id)).rate_limits.take, a.id, "", 10),
    ]
    for fn, *args in refused:
        _raises(ScopeViolation, fn, *args)
    assert ses.lookup(raw) is not None and ses.revoke_all(a.id) == 1
    assert store.bind(SystemScope("interceptor")).rate_limits.take(a.id, "mcp", 10) is True
    assert store.bind(TenantScope(t, a.id)).rate_limits.take(a.id, "mcp", 10) is True  # acting as that person


def test_rate_limiter_refills_per_minute(store, h):
    """A token bucket of `per_minute` tokens refilling one every 60/per_minute seconds: 60/min allows 60 at once,
    refuses the 61st, allows one more after 1 s, and never holds more than 60."""
    clock = Clock()
    st = h.with_clock(clock)
    ses, a = Ses(st), _person(st)
    assert all(ses.take(a.id, "mcp", 60) for _ in range(60))
    assert ses.take(a.id, "mcp", 60) is False
    clock.advance(seconds=1)
    assert ses.take(a.id, "mcp", 60) is True and ses.take(a.id, "mcp", 60) is False
    clock.advance(seconds=0.5)
    assert ses.take(a.id, "mcp", 60) is False
    clock.advance(minutes=10)
    assert sum(ses.take(a.id, "mcp", 60) for _ in range(70)) == 60
    ttl = h.rate_limit_ttl(a.id, "mcp")
    if ttl is not None:  # TTL 1 h after the last take: an idle bucket is full long before it disappears
        assert ttl == calendar.timegm(clock().utctimetuple()) + 3600


def test_rate_limiter_per_person_isolated(store, h):
    clock = Clock()
    st = h.with_clock(clock)
    ses, a, b = Ses(st), _person(st), _person(st)
    assert sum(ses.take(a.id, "mcp", 5) for _ in range(9)) == 5
    assert sum(ses.take(b.id, "mcp", 5) for _ in range(9)) == 5  # another person has their own bucket
    assert sum(ses.take(a.id, "explain", 5) for _ in range(9)) == 5  # and so has another bucket
    assert ses.take(a.id, "mcp", 5) is False


def test_rate_limiter_per_day_cap(store, h):
    """`per_day` caps a UTC day; a refusal by the day cap does not spend a minute token; the next day starts afresh."""
    start = dt.datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    clock = Clock(start)
    st = h.with_clock(clock)
    ses, a = Ses(st), _person(st)
    assert sum(ses.take(a.id, "explain", 10, 15) for _ in range(12)) == 10
    clock.advance(minutes=1)
    assert sum(ses.take(a.id, "explain", 10, 15) for _ in range(12)) == 5
    clock.advance(hours=1)
    assert ses.take(a.id, "explain", 10, 15) is False
    assert sum(ses.take(a.id, "explain", 10) for _ in range(12)) == 10  # the minute bucket was not drained
    clock.t = start.replace(hour=0) + dt.timedelta(days=1)
    assert sum(ses.take(a.id, "explain", 10, 15) for _ in range(12)) == 10


def test_rate_limiter_concurrent_takes_admit_exactly_the_limit(store, h):
    """Concurrent takes on one bucket (atomic conditional adds, no lost updates): exactly `per_minute` succeed, and
    with a smaller `per_day` exactly that many."""
    clock = Clock()
    st = h.with_clock(clock)
    ses, a = Ses(st), _person(st)
    results, errors = _race([lambda: ses.take(a.id, "burst", 10) for _ in range(20)])
    assert errors == [None] * 20, errors
    assert results.count(True) == 10
    results, errors = _race([lambda: ses.take(a.id, "daily", 10, 7) for _ in range(20)])
    assert errors == [None] * 20, errors
    assert results.count(True) == 7


def test_rate_limiter_rejects_bad_limits(store, h):
    ses, a = Ses(store), _person(store)
    for per_minute, per_day in [(0, None), (-1, None), (10, 0), (True, None), (1.5, None)]:
        _raises(ValueError, ses.take, a.id, "mcp", per_minute, per_day)
    assert ses.take(a.id, "mcp", 1) is True


SESSION_CASES: dict[str, Callable] = {
    name: fn for name, fn in globals().items()
    if name.startswith("test_") and callable(fn) and fn.__module__ == __name__ and name not in ACCOUNT_CASES
}


def run_sessions_contract(store, hooks: AccountHooks) -> None:
    for case in SESSION_CASES.values():
        case(store, hooks)


# =====================================================================================================================
# UsageLedger (Task 30): reserve, consume, release, transfer, mark_awaiting, status. One PR = one use, 3 free uses per
# person per UTC calendar month, counted over every account sharing the person's email key OR identity key. Moved
# from test_ledger_concurrency.py / test_usage_sql.py (which keep the SQL mechanics against Postgres). Fixed times are
# in the PAST: the ledger refuses a reserve time more than 5 minutes ahead of its clock (SQL now() on Postgres).
# =====================================================================================================================
from remediation import obs  # noqa: E402
from remediation.metering.ledger import JobAlreadySettled, NoPendingRequest, QuotaExhausted, RequestPending  # noqa: E402
from remediation.store.errors import Busy  # noqa: E402

LNOW = dt.datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


def _job():
    return str(uuid.uuid4())


def _led(store, aid):
    """The person's own ledger port."""
    return store.bind(PersonScope(aid)).ledger


def _payer(store, h, email=None, provider="github"):
    h.seed_plans()
    return Acc(store).sign_in(provider, _sub(), email or _email("led"), True, "L").id


def test_ledger_three_free_then_quota_exhausted(store, h):
    aid = _payer(store, h)
    led = _led(store, aid)
    for _ in range(3):
        led.reserve(aid, _job(), LNOW)
    with pytest.raises(QuotaExhausted) as ei:
        led.reserve(aid, _job(), LNOW)
    assert ei.value.resets_at == dt.datetime(2026, 11, 1, tzinfo=UTC)
    s = led.status(aid, LNOW)
    assert (s.allowance, s.consumed, s.reserved, s.remaining, s.plan) == (3, 0, 3, 0, "hatchling")
    assert s.resets_at == dt.datetime(2026, 11, 1, tzinfo=UTC)
    assert sorted(h.reservation_states(aid)) == ["RESERVED"] * 3


def test_fifty_parallel_reserves_exactly_three_win(store, h):
    """50 concurrent reserves for one person: exactly 3 win; the rest are refused (QuotaExhausted, or Busy when the
    optimistic retry budget runs out, never a fourth use)."""
    aid = _payer(store, h)
    led = _led(store, aid)
    jobs = [_job() for _ in range(50)]
    results, errors = _race([lambda j=j: led.reserve(aid, j, LNOW) for j in jobs])
    wins = [j for j, e in zip(jobs, errors) if e is None]
    assert len(wins) == 3, errors
    assert all(isinstance(e, (QuotaExhausted, Busy)) for e in errors if e is not None), errors
    s = led.status(aid, LNOW)
    assert (s.reserved, s.consumed, s.remaining) == (3, 0, 0)
    assert sorted(h.reservation_states(aid)) == ["RESERVED"] * 3  # no fourth reservation exists
    assert all(h.reservation(aid, j) is None for j in jobs if j not in wins)
    c = h.counters(aid, "2026-10")
    if c is not None:
        assert (c["E"]["reserved"], c["I"]["reserved"], c["P"]["reserved"]) == (3, 3, 3)


def test_parallel_reserves_by_two_accounts_sharing_a_key(store, h):
    """bob@ and bob+x@ are separate accounts with one allowance (shared email key): racing reserves from both never
    exceed it."""
    tag = uuid.uuid4().hex[:8]
    a, b = _payer(store, h, f"bob{tag}@example.com"), _payer(store, h, f"bob{tag}+x@example.com")
    la, lb = _led(store, a), _led(store, b)
    results, errors = _race([lambda i=i: (la if i % 2 else lb).reserve(a if i % 2 else b, _job(), LNOW)
                             for i in range(12)])
    assert errors.count(None) == 3, errors
    assert all(isinstance(e, (QuotaExhausted, Busy)) for e in errors if e is not None), errors
    assert la.status(a, LNOW).reserved == 3 == lb.status(b, LNOW).reserved


def test_month_boundary_counts_in_reserve_month(store, h):
    """The period is fixed at reserve time: reserved 23:59:59 on 31 December, consumed after midnight -> December's
    use. (Postgres compares with SQL now(), so it runs the same case a year earlier.)"""
    if h.future_clock:
        dec, jan = dt.datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC), dt.datetime(2027, 1, 1, 0, 0, 5, tzinfo=UTC)
        store = h.with_clock(Clock(jan + dt.timedelta(seconds=1)))
    else:
        dec, jan = dt.datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC), dt.datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC)
    aid = _payer(store, h)
    led, j = _led(store, aid), _job()
    led.reserve(aid, j, dec)
    assert led.consume(aid, j, jan) is True
    sd, sj = led.status(aid, dec), led.status(aid, jan)
    assert (sd.consumed, sd.reserved, sd.remaining) == (1, 0, 2)
    assert (sj.consumed, sj.reserved, sj.remaining) == (0, 0, 3)
    assert sj.resets_at == jan.replace(month=2, day=1, hour=0, minute=0, second=0)
    assert h.reservation(aid, j)["period"] == f"{dec.year}-12"


def test_union_counting_shared_key(store, h):
    """Two accounts sharing an email key (bob@ / bob+x@) share one allowance; their identity keys differ, so the
    union is E + I - P (inclusion-exclusion) for each of them."""
    tag = uuid.uuid4().hex[:8]
    a, b = _payer(store, h, f"bob{tag}@example.com"), _payer(store, h, f"bob{tag}+x@example.com")
    la, lb = _led(store, a), _led(store, b)
    for _ in range(2):
        j = _job()
        la.reserve(a, j, LNOW)
        assert la.consume(a, j, LNOW) is True
    lb.reserve(b, _job(), LNOW)
    with pytest.raises(QuotaExhausted):
        lb.reserve(b, _job(), LNOW)
    sa, sb = la.status(a, LNOW), lb.status(b, LNOW)
    assert (sa.consumed, sa.reserved, sa.remaining) == (2, 1, 0) == (sb.consumed, sb.reserved, sb.remaining)
    ca, cb = h.counters(a, "2026-10"), h.counters(b, "2026-10")
    if ca is not None:
        assert ca["E"] == cb["E"] and (ca["E"]["consumed"], ca["E"]["reserved"]) == (2, 1)
        assert (ca["I"]["consumed"], ca["I"]["reserved"]) == (2, 0) == (ca["P"]["consumed"], ca["P"]["reserved"])
        assert (cb["I"]["consumed"], cb["I"]["reserved"]) == (0, 1) == (cb["P"]["consumed"], cb["P"]["reserved"])


def test_two_persons_are_independent(store, h):
    a, b = _payer(store, h), _payer(store, h)
    la, lb = _led(store, a), _led(store, b)
    for _ in range(3):
        la.reserve(a, _job(), LNOW)
    with pytest.raises(QuotaExhausted):
        la.reserve(a, _job(), LNOW)
    for _ in range(3):
        lb.reserve(b, _job(), LNOW)
    assert lb.status(b, LNOW).reserved == 3 and la.status(a, LNOW).reserved == 3


def test_retry_same_job_ok_other_state_raises_settled(store, h):
    """A retried reserve of the person's own live reservation is idempotent; a settled job (consumed or released) or
    another account's job (same allowance key) raises JobAlreadySettled and changes nothing."""
    tag = uuid.uuid4().hex[:8]
    aid, other = _payer(store, h, f"r{tag}@example.com"), _payer(store, h, f"r{tag}+x@example.com")
    led, lo = _led(store, aid), _led(store, other)
    j = _job()
    led.reserve(aid, j, LNOW)
    led.reserve(aid, j, LNOW)
    assert led.status(aid, LNOW).reserved == 1 and h.usage_kinds(aid, j) == ["reserve"]
    done, gone, theirs = j, _job(), _job()
    assert led.consume(aid, done, LNOW) is True
    led.reserve(aid, gone, LNOW)
    led.release(aid, gone, "pr failed")
    lo.reserve(other, theirs, LNOW)
    before = led.status(aid, LNOW)
    for job in (done, gone, theirs):
        with pytest.raises(JobAlreadySettled):
            led.reserve(aid, job, LNOW)
    assert led.status(aid, LNOW) == before
    assert h.reservation(other, theirs)["state"] == "RESERVED"


def test_consume_after_release_returns_false(store, h):
    aid = _payer(store, h)
    led, j = _led(store, aid), _job()
    led.reserve(aid, j, LNOW)
    led.release(aid, j, "reaped")
    before = obs.USAGE_LOST_CONSUME._value.get()
    assert led.consume(aid, j, LNOW) is False
    assert obs.USAGE_LOST_CONSUME._value.get() == before + 1
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved, s.remaining) == (0, 0, 3)
    assert h.usage_kinds(aid, j) == ["reserve", "release"]


def test_consume_twice_and_release_after_consume_are_noops(store, h):
    aid = _payer(store, h)
    led, j1, j2 = _led(store, aid), _job(), _job()
    led.reserve(aid, j1, LNOW)
    assert led.consume(aid, j1, LNOW) is True
    assert led.consume(aid, j1, LNOW) is True
    led.release(aid, j1, "late")
    led.reserve(aid, j2, LNOW)
    led.release(aid, j2, "failed")
    led.release(aid, j2, "failed")  # idempotent
    led.release(aid, _job(), "never reserved")  # no-op
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved, s.remaining) == (1, 0, 2)
    assert h.usage_kinds(aid, j1) == ["reserve", "consume"] and h.usage_kinds(aid, j2) == ["reserve", "release"]
    assert h.reservation(aid, j2)["reason"] == "failed"


def test_consume_without_reservation_raises(store, h):
    tag = uuid.uuid4().hex[:8]
    aid, other = _payer(store, h, f"c{tag}@example.com"), _payer(store, h, f"c{tag}+x@example.com")
    with pytest.raises(h.no_reservation_error):
        _led(store, aid).consume(aid, _job(), LNOW)
    theirs = _job()
    _led(store, other).reserve(other, theirs, LNOW)
    with pytest.raises(h.no_reservation_error):  # another account's reservation (same allowance key) is not yours
        _led(store, aid).consume(aid, theirs, LNOW)
    assert h.reservation(other, theirs)["state"] == "RESERVED"


def test_release_after_pr_failure_restores_slot(store, h):
    aid = _payer(store, h)
    led, js = _led(store, aid), [_job() for _ in range(3)]
    for j in js:
        led.reserve(aid, j, LNOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), LNOW)
    led.release(aid, js[0], "pr failed")
    assert led.status(aid, LNOW).remaining == 1
    led.reserve(aid, _job(), LNOW)


def test_transfer_same_period_net_zero(store, h):
    """At the limit, a re-run takes over the held use in one step: the old job is released (`superseded`), the new
    one reserved, the person's count unchanged, and the freed slot is never available to anyone else."""
    aid = _payer(store, h)
    led, (old, b, c), new = _led(store, aid), [_job() for _ in range(3)], _job()
    for j in (old, b, c):
        led.reserve(aid, j, LNOW)
    c0 = h.counters(aid, "2026-10")
    led.transfer(aid, old, new, "superseded", LNOW)
    assert (h.reservation(aid, old)["state"], h.reservation(aid, old)["reason"]) == ("RELEASED", "superseded")
    assert h.reservation(aid, new)["state"] == "RESERVED"
    s = led.status(aid, LNOW)
    assert (s.reserved, s.consumed, s.remaining) == (3, 0, 0)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), LNOW)
    c1 = h.counters(aid, "2026-10")
    if c0 is not None:  # net zero on every counter, but each version moved (concurrent reserves must re-read)
        for k in "EIP":
            assert c1[k]["reserved"] == c0[k]["reserved"] == 3 and c1[k]["v"] > c0[k]["v"]
    led.transfer(aid, old, new, "superseded", LNOW)  # a retry after it landed is a no-op
    assert led.status(aid, LNOW).reserved == 3 and h.usage_kinds(aid, new) == ["reserve"]
    with pytest.raises(JobAlreadySettled):
        led.transfer(aid, new, new, "superseded", LNOW)
    assert h.reservation(aid, new)["state"] == "RESERVED"


def test_transfer_across_period_quota_exhausted_keeps_old(store, h):
    """A use held since September, approved in October when October is full: the transfer is refused as a whole and
    the old reservation stays held. Once October has room, the old one is released on September's counters and the
    new one reserved in October."""
    aid = _payer(store, h)
    led, old, new = _led(store, aid), _job(), _job()
    sep = dt.datetime(2026, 9, 30, 23, 50, tzinfo=UTC)
    led.reserve(aid, old, sep)
    octs = [_job() for _ in range(3)]
    for j in octs:
        led.reserve(aid, j, LNOW)
    with pytest.raises(QuotaExhausted) as ei:
        led.transfer(aid, old, new, "superseded", LNOW)
    assert ei.value.resets_at == dt.datetime(2026, 11, 1, tzinfo=UTC)
    assert h.reservation(aid, old)["state"] == "RESERVED" and h.reservation(aid, new) is None
    assert led.status(aid, sep).reserved == 1
    led.release(aid, octs[0], "pr failed")
    led.transfer(aid, old, new, "superseded", LNOW)
    assert h.reservation(aid, old)["state"] == "RELEASED" and h.reservation(aid, new)["period"] == "2026-10"
    assert led.status(aid, sep).reserved == 0
    s = led.status(aid, LNOW)
    assert (s.reserved, s.remaining) == (3, 0)


def test_transfer_from_settled_job_reserves_with_full_check(store, h):
    aid = _payer(store, h)
    led, old = _led(store, aid), _job()
    led.reserve(aid, old, LNOW)
    assert led.consume(aid, old, LNOW) is True
    a, b = _job(), _job()
    led.transfer(aid, old, a, "superseded", LNOW)  # old already consumed: plain reserve of the new job
    led.transfer(aid, _job(), b, "superseded", LNOW)  # old unknown: likewise
    assert h.reservation(aid, old)["state"] == "CONSUMED"
    with pytest.raises(QuotaExhausted):
        led.transfer(aid, old, _job(), "superseded", LNOW)
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved, s.remaining) == (1, 2, 0)


def test_mark_awaiting_sets_hold_reap_after(store, h):
    """A verified fix waiting for a human keeps its reservation for the 7-day hold; terminal or unknown jobs are
    left alone."""
    aid = _payer(store, h)
    led, j, done = _led(store, aid), _job(), _job()
    led.reserve(aid, j, LNOW)
    r0 = h.reservation(aid, j)
    assert r0["awaiting"] is False
    led.mark_awaiting(aid, j)
    r = h.reservation(aid, j)
    assert r["state"] == "RESERVED" and r["awaiting"] is True
    if r0["reap_after"] is not None:
        assert r0["reap_after"] == "2026-10-15T12:40:00.000000Z"
        assert r["reap_after"] == "2026-10-22T12:00:00.000000Z"
        assert r["item"]["GSI1SK"] == f"2026-10-22T12:00:00.000000Z#{j}"
        assert r["item"]["GSI1PK"] == f"REAP#{keys.shard(j)}"
    led.reserve(aid, done, LNOW)
    led.consume(aid, done, LNOW)
    led.mark_awaiting(aid, done)
    led.mark_awaiting(aid, _job())
    assert h.reservation(aid, done)["awaiting"] is False and h.reservation(aid, done)["state"] == "CONSUMED"
    assert led.consume(aid, j, LNOW) is True


def test_reservation_metrics(store, h):
    aid = _payer(store, h)
    led = _led(store, aid)
    ok0 = obs.USAGE_RESERVATIONS.labels("ok")._value.get()
    ex0 = obs.USAGE_RESERVATIONS.labels("exhausted")._value.get()
    for _ in range(3):
        led.reserve(aid, _job(), LNOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), LNOW)
    assert obs.USAGE_RESERVATIONS.labels("ok")._value.get() == ok0 + 3
    assert obs.USAGE_RESERVATIONS.labels("exhausted")._value.get() == ex0 + 1


def test_reserve_refuses_future_time(store, h):
    aid = _payer(store, h)
    led = _led(store, aid)
    with pytest.raises(h.future_error):
        led.reserve(aid, _job(), dt.datetime.now(UTC) + dt.timedelta(days=20))
    with pytest.raises(h.future_error):
        led.transfer(aid, _job(), _job(), "superseded", dt.datetime.now(UTC) + dt.timedelta(days=20))
    assert led.status(aid, dt.datetime.now(UTC)).reserved == 0
    led.reserve(aid, _job(), dt.datetime.now(UTC) + dt.timedelta(minutes=1))  # clock skew tolerated
    assert led.status(aid, dt.datetime.now(UTC) + dt.timedelta(minutes=1)).reserved == 1


def test_ledger_keys(store, h):
    """keys_for: never constant across people, stable when a later-sorting identity is linked, and refused for a
    deleted account."""
    e = _email("keys")
    a, b = _payer(store, h, e), _payer(store, h)
    la = _led(store, a)
    (ea, ia), (eb, ib) = la.keys_for(a), _led(store, b).keys_for(b)
    assert ea != eb and ia != ib
    Acc(store).sign_in("gitlab", _sub(), e, True, "L")  # links a second identity ("gitlab" sorts after "github")
    assert la.keys_for(a) == (ea, ia)
    Acc(store).delete_account(a)
    with pytest.raises(LookupError):
        la.keys_for(a)


def test_ledger_scope_violations_refused(store, h):
    a, b = _payer(store, h), _payer(store, h)
    j = _job()
    _led(store, b).reserve(b, j, LNOW)
    la = _led(store, a)
    for call in (lambda: la.reserve(b, _job(), LNOW), lambda: la.consume(b, j, LNOW), lambda: la.release(b, j, "x"),
                 lambda: la.mark_awaiting(b, j), lambda: la.status(b, LNOW), lambda: la.keys_for(b),
                 lambda: la.transfer(b, j, _job(), "superseded", LNOW)):
        with pytest.raises(ScopeViolation):
            call()
    with pytest.raises(ScopeViolation):
        store.bind(PreAuthScope()).ledger.status(b, LNOW)
    with pytest.raises(ScopeViolation):
        store.bind(TenantScope(str(uuid.uuid4()))).ledger.reserve(b, _job(), LNOW)
    assert h.reservation(b, j)["state"] == "RESERVED" and _led(store, b).status(b, LNOW).reserved == 1


# Task 31: reaper, "request more uses", grants, metered overage -------------------------------------------------------
REAPED_AT = LNOW + dt.timedelta(minutes=41)  # past the 40-minute max age of a reservation made at LNOW
ADMIN = "ops@admin"


def _sysled(store):
    return store.bind(SystemScope("reaper")).ledger


def _reap(store, h, now, **kw):
    return _sysled(store).reap(now=now, keep=h.live_ids(), **kw)


def _reserved_in(store, h, aid, tenant, status=None, lease_until=None, now=LNOW):
    j = _job()
    h.reserve_for_job(_led(store, aid), aid, j, tenant, now)
    if status is not None:
        h.plant_job(tenant, j, status, lease_until)
    return j


def test_reap_releases_stale_reservation_without_live_lease(store, h):
    """Stale reservations whose job is finished, missing, or running on an expired lease are released (reason
    `reaped`, the slot comes back); a fresh one stays; a consume after the reap is a lost consume (False)."""
    aid, t = _payer(store, h), str(uuid.uuid4())
    h.plant_plan_only(aid, "weaver")  # room for four held uses
    led = _led(store, aid)
    done = _reserved_in(store, h, aid, t, "done")
    missing = _reserved_in(store, h, aid, t)
    expired = _reserved_in(store, h, aid, t, "running", lease_until=LNOW)  # long gone, by any clock
    fresh = _reserved_in(store, h, aid, t, now=LNOW + dt.timedelta(minutes=5))
    assert _reap(store, h, REAPED_AT) >= 3
    for j in (done, missing, expired):
        r = h.reservation(aid, j)
        assert (r["state"], r["reason"]) == ("RELEASED", "reaped")
    assert h.reservation(aid, fresh)["state"] == "RESERVED"
    s = led.status(aid, LNOW)
    assert (s.consumed, s.reserved, s.remaining) == (0, 1, 24)
    assert led.consume(aid, done, REAPED_AT) is False
    assert h.usage_kinds(aid, done) == ["reserve", "release"]


def test_reap_keeps_running_job_with_live_lease(store, h):
    aid, t = _payer(store, h), str(uuid.uuid4())
    live = _reserved_in(store, h, aid, t, "running", lease_until=dt.datetime.now(UTC) + dt.timedelta(hours=1))
    _reap(store, h, REAPED_AT)
    assert h.reservation(aid, live)["state"] == "RESERVED"
    assert _led(store, aid).consume(aid, live, REAPED_AT) is True


def test_reap_keeps_queued_job(store, h):
    aid, t = _payer(store, h), str(uuid.uuid4())
    queued = _reserved_in(store, h, aid, t, "queued")
    _reap(store, h, LNOW + dt.timedelta(days=20))
    assert h.reservation(aid, queued)["state"] == "RESERVED"
    assert _led(store, aid).status(aid, LNOW).reserved == 1


def test_reap_awaiting_uses_hold_age(store, h):
    """A verified fix awaiting approval keeps its use for the 7-day hold, then is reaped like any other."""
    aid, t = _payer(store, h), str(uuid.uuid4())
    led = _led(store, aid)
    j = _reserved_in(store, h, aid, t, "done")
    led.mark_awaiting(aid, j)
    _reap(store, h, LNOW + dt.timedelta(hours=2))
    assert h.reservation(aid, j)["state"] == "RESERVED"
    _reap(store, h, LNOW + dt.timedelta(days=6, hours=23))
    assert h.reservation(aid, j)["state"] == "RESERVED"
    _reap(store, h, LNOW + dt.timedelta(days=8))
    assert (h.reservation(aid, j)["state"], h.reservation(aid, j)["reason"]) == ("RELEASED", "reaped")


def test_reap_honours_the_ages_it_is_given(store, h):
    """max_age / hold_age are the caller's (the SQL's p_max_age / p_hold_age), compared strictly with created_at."""
    aid, t = _payer(store, h), str(uuid.uuid4())
    led = _led(store, aid)
    short, held = _reserved_in(store, h, aid, t, "done"), _reserved_in(store, h, aid, t, "done")
    led.mark_awaiting(aid, held)
    now = LNOW + dt.timedelta(minutes=15)
    _reap(store, h, now, max_age=dt.timedelta(minutes=15), hold_age=dt.timedelta(minutes=10))
    assert h.reservation(aid, short)["state"] == "RESERVED"  # exactly 15 minutes old: not older than max_age
    assert h.reservation(aid, held)["state"] == "RELEASED"
    _reap(store, h, now, max_age=dt.timedelta(minutes=14))
    assert h.reservation(aid, short)["state"] == "RELEASED"


def test_reap_keep_list_is_honoured(store, h):
    """`keep` (the legacy live_job_ids) is never reaped, whatever the job item says."""
    aid, t = _payer(store, h), str(uuid.uuid4())
    kept, old = _reserved_in(store, h, aid, t), _reserved_in(store, h, aid, t)
    _sysled(store).reap(now=REAPED_AT, keep=[kept])
    assert h.reservation(aid, kept)["state"] == "RESERVED" and h.reservation(aid, old)["state"] == "RELEASED"


def test_reap_refused_from_person_scope_and_future(store, h):
    aid = _payer(store, h)
    j = _job()
    _led(store, aid).reserve(aid, j, LNOW)
    with pytest.raises(ScopeViolation):
        _led(store, aid).reap(now=REAPED_AT)
    with pytest.raises(ScopeViolation):
        store.bind(TenantScope(str(uuid.uuid4()))).ledger.reap(now=REAPED_AT)
    with pytest.raises(h.future_error):
        _sysled(store).reap(now=dt.datetime.now(UTC) + dt.timedelta(days=40))
    assert h.reservation(aid, j)["state"] == "RESERVED"


def _pending(store, rid):
    return next((r for r in _sysled(store).list_requests("pending") if r["id"] == rid), None)


def test_one_pending_request_per_person_either_key(store, h):
    """At most one pending "request more uses" per person: a +tag account (same email key) and a re-sign-up with the
    same identity (same identity key) are the same person; a decided request frees the slot."""
    e, sub = _email("req"), _sub()
    h.seed_plans()
    a = Acc(store).sign_in("github", sub, e, True, "A").id
    rid = _led(store, a).request_more(a, "more please")
    variant = Acc(store).sign_in("gitlab", _sub(), e.replace("@", "+x@"), True, "V").id
    assert variant != a
    with pytest.raises(RequestPending):
        _led(store, variant).request_more(variant, "me too")
    with pytest.raises(RequestPending):
        _led(store, a).request_more(a, "again")
    Acc(store).delete_account(a)
    again = Acc(store).sign_in("github", sub, _email("other"), True, "B").id  # same identity, new email
    assert again != a
    with pytest.raises(RequestPending):
        _led(store, again).request_more(again, "new me")
    _sysled(store).decline(rid, ADMIN)
    rid2 = _led(store, again).request_more(again, "please")
    rid3 = _led(store, variant).request_more(variant, "please")  # shares no key with `again`
    assert len({rid, rid2, rid3}) == 3
    assert _pending(store, rid2)["account_id"] == again and _pending(store, rid3)["account_id"] == variant


def test_request_message_is_bounded(store, h):
    aid = _payer(store, h)
    with pytest.raises(h.future_error):
        _led(store, aid).request_more(aid, "x" * 2001)
    rid = _led(store, aid).request_more(aid, "x" * 2000)
    assert _pending(store, rid)["message"] == "x" * 2000


def test_grant_raises_allowance_this_period_only(store, h):
    aid = _payer(store, h)
    led = _led(store, aid)
    for _ in range(3):
        j = _job()
        led.reserve(aid, j, LNOW)
        led.consume(aid, j, LNOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), LNOW)
    rid = led.request_more(aid, "more please")
    _sysled(store).grant(rid, 2, ADMIN, LNOW)
    assert led.status(aid, LNOW).allowance == 5
    led.reserve(aid, _job(), LNOW)
    led.reserve(aid, _job(), LNOW)
    with pytest.raises(QuotaExhausted):
        led.reserve(aid, _job(), LNOW)
    nov = led.status(aid, dt.datetime(2026, 11, 3, tzinfo=UTC))
    assert (nov.allowance, nov.consumed, nov.reserved, nov.remaining) == (3, 0, 0, 3)


def test_grant_marks_the_request_granted_and_lists_it(store, h):
    aid = _payer(store, h)
    led, sysled = _led(store, aid), _sysled(store)
    rid = led.request_more(aid, "for the release")
    p = _pending(store, rid)
    assert (p["account_id"], p["message"], p["status"], p["decided_by"], p["granted_qty"]) == (
        aid, "for the release", "pending", None, None)
    assert isinstance(p["created_at"], str)
    sysled.grant(rid, 4, ADMIN, LNOW)
    assert _pending(store, rid) is None
    g = next(r for r in sysled.list_requests("granted") if r["id"] == rid)
    assert (g["status"], g["granted_qty"], g["decided_by"]) == ("granted", 4, ADMIN)
    assert led.status(aid, LNOW).allowance == 7


def test_grant_needs_a_pending_request(store, h):
    """A grant is minted only against a recorded pending request: an unknown id, a replay of a granted one, or a
    declined one is refused, and the allowance moves exactly once."""
    aid = _payer(store, h)
    led, sysled = _led(store, aid), _sysled(store)
    with pytest.raises(NoPendingRequest):
        sysled.grant(str(uuid.uuid4()), 2, ADMIN, LNOW)
    rid = led.request_more(aid, "more")
    sysled.grant(rid, 2, ADMIN, LNOW)
    with pytest.raises(NoPendingRequest):
        sysled.grant(rid, 2, ADMIN, LNOW)  # already granted: cannot be replayed
    with pytest.raises(NoPendingRequest):
        sysled.decline(rid, ADMIN)
    assert led.status(aid, LNOW).allowance == 5


def test_grant_refused_from_person_scope(store, h):
    aid = _payer(store, h)
    led = _led(store, aid)
    rid = led.request_more(aid, "more")
    for call in (lambda: led.grant(rid, 50, "me", LNOW), lambda: led.decline(rid, "me"),
                 lambda: led.list_requests("pending")):
        with pytest.raises(ScopeViolation):
            call()
    with pytest.raises(ScopeViolation):
        store.bind(TenantScope(str(uuid.uuid4()))).ledger.grant(rid, 50, "me", LNOW)
    with pytest.raises(ScopeViolation):
        _led(store, _payer(store, h)).request_more(aid, "for someone else")
    assert led.status(aid, LNOW).allowance == 3 and _pending(store, rid) is not None


def test_grant_refuses_future_time_and_bad_arguments(store, h):
    aid = _payer(store, h)
    rid = _led(store, aid).request_more(aid, "more")
    sysled = _sysled(store)
    for call in (lambda: sysled.grant(rid, 2, ADMIN, dt.datetime.now(UTC) + dt.timedelta(days=40)),
                 lambda: sysled.grant(rid, 0, ADMIN, LNOW), lambda: sysled.grant(rid, -1, ADMIN, LNOW),
                 lambda: sysled.grant(rid, 2, "", LNOW), lambda: sysled.decline(rid, "")):
        with pytest.raises(h.future_error):
            call()
    assert _pending(store, rid) is not None and _led(store, aid).status(aid, LNOW).allowance == 3


def test_decline_request(store, h):
    """Declining records the admin, grants nothing, and lets the person file again; a replay is refused."""
    aid = _payer(store, h)
    led, sysled = _led(store, aid), _sysled(store)
    rid = led.request_more(aid, "more")
    sysled.decline(rid, ADMIN)
    d = next(r for r in sysled.list_requests("declined") if r["id"] == rid)
    assert (d["status"], d["decided_by"], d["granted_qty"]) == ("declined", ADMIN, None)
    with pytest.raises(NoPendingRequest):
        sysled.decline(rid, ADMIN)
    with pytest.raises(NoPendingRequest):
        sysled.grant(rid, 3, ADMIN, LNOW)
    assert led.status(aid, LNOW).allowance == 3
    rid2 = led.request_more(aid, "please, really")
    assert _pending(store, rid2) is not None


def _use_up(led, aid, n):
    for _ in range(n):
        led.reserve(aid, _job(), LNOW)


def test_metered_plan_with_active_subscription_continues_as_overage(store, h):
    """Ruling 19: a metered plan with an active (or trialing) subscription on that plan goes past the allowance; the
    use is flagged overage on its reservation and its consume, and is_overage reports it only once consumed."""
    for status in ("active", "trialing"):
        aid = _payer(store, h)
        h.plant_subscription(aid, "weaver", status)
        led = _led(store, aid)
        inside = _job()
        led.reserve(aid, inside, LNOW)
        _use_up(led, aid, 24)
        j = _job()
        led.reserve(aid, j, LNOW)  # the 26th: past the allowance
        assert led.is_overage(aid, j) is False  # a reservation is not yet a consumed use
        assert led.consume(aid, j, LNOW) is True
        assert led.is_overage(aid, j) is True
        assert led.consume(aid, j, LNOW) is True and led.is_overage(aid, j) is True  # idempotent
        assert h.usage_kinds(aid, j) == ["reserve", "consume"]
        led.consume(aid, inside, LNOW)
        assert led.is_overage(aid, inside) is False
        s = led.status(aid, LNOW)
        assert (s.allowance, s.consumed, s.reserved, s.remaining, s.plan) == (25, 2, 24, 0, "weaver")


def test_overage_needs_metered_plan_and_paying_subscription(store, h):
    """No overage without an active/trialing subscription on the person's (metered) plan: past_due, canceled, no
    subscription, or a subscription on another plan stop at the allowance; free users never overage."""
    for status in ("past_due", "canceled", None, "other_plan"):
        aid = _payer(store, h)
        if status == "other_plan":
            h.plant_subscription(aid, "warden", "active")
            h.plant_plan_only(aid, "weaver")
        elif status is not None:
            h.plant_subscription(aid, "weaver", status)
        else:
            h.plant_plan_only(aid, "weaver")
        led = _led(store, aid)
        _use_up(led, aid, 25)
        with pytest.raises(QuotaExhausted):
            led.reserve(aid, _job(), LNOW)
    free = _payer(store, h)
    _use_up(_led(store, free), free, 3)
    with pytest.raises(QuotaExhausted):
        _led(store, free).reserve(free, _job(), LNOW)


def test_is_overage_reads_consumed_reservation(store, h):
    aid = _payer(store, h)
    led = _led(store, aid)
    j = _job()
    led.reserve(aid, j, LNOW)
    assert led.is_overage(aid, j) is False
    led.consume(aid, j, LNOW)
    assert led.is_overage(aid, j) is False
    assert led.is_overage(aid, _job()) is False
    with pytest.raises(ScopeViolation):
        _led(store, _payer(store, h)).is_overage(aid, j)


LEDGER_CASES: dict[str, Callable] = {
    name: fn for name, fn in globals().items()
    if name.startswith("test_") and callable(fn) and fn.__module__ == __name__
    and name not in ACCOUNT_CASES and name not in SESSION_CASES
}


def run_ledger_contract(store, hooks: AccountHooks) -> None:
    for case in LEDGER_CASES.values():
        case(store, hooks)


# =====================================================================================================================
# JobQueue and ApprovalRepo (Task 32): the lease-condition versions of test_db_queue.py's behaviours (that file keeps
# the SKIP LOCKED / RLS mechanics against Postgres). Queue reads and writes go through TenantScope(t[, person]); claim,
# reap and live_ids are system calls. Claim and reap span every tenant and the Postgres / DynamoDB Local stores are
# shared across cases, so claim() callers skip jobs of other cases and reap counts are lower bounds.
# =====================================================================================================================
from remediation.queue import backoff  # noqa: E402


def _jobs(store, tid, aid=None):
    return store.bind(TenantScope(tid, aid)).jobs


def _worker(store):
    return store.bind(SystemScope("worker")).jobs


def _approvals(store, tid, aid=None):
    return store.bind(TenantScope(tid, aid)).approvals


def _qorg(store, h):
    """A fresh organisation (max_concurrency 2) with one project; returns (tenant, owner, project)."""
    h.seed_plans()
    acc = Acc(store)
    owner = acc.sign_in("github", _sub(), _email("q"), True, "Q").id
    t = acc.create_org(owner, f"org-{uuid.uuid4()}")
    return t, owner, h.plant_project(t)


def _key():
    return f"k-{uuid.uuid4().hex[:10]}"


def _claim_own(store, tid, worker, lease=300):
    """claim() until it returns a job of `tid` (other cases' due jobs are taken and left) or nothing."""
    while True:
        j = _worker(store).claim(worker, lease)
        if j is None or str(j["tenant_id"]) == tid:
            return j


def _assert_running(h, tid, n):
    stored = h.running(tid)
    assert stored is None or stored == n, (stored, n)


def test_queue_enqueue_idempotent_returns_same_job(store, h):
    t, owner, p = _qorg(store, h)
    t2, _, p2 = _qorg(store, h)
    q, k = _jobs(store, t), _key()
    j1, c1 = q.enqueue(t, p, k)
    j2, c2 = q.enqueue(t, p, k)
    assert (c1, c2, str(j1) == str(j2)) == (True, False, True)
    assert str(q.find(t, k)) == str(j1) and q.find(t, _key()) is None
    j3, c3 = _jobs(store, t2).enqueue(t2, p2, k)  # same key, other tenant: independent
    assert c3 and str(j3) != str(j1)
    job = q.get(t, j1)
    assert (job["status"], int(job["attempts"]), int(job["max_attempts"]), str(job["project_id"])) == ("queued", 0, 3, p)
    assert job["params"] == {}


def test_queue_enqueue_needs_the_tenants_project(store, h):
    t, _, _ = _qorg(store, h)
    _, _, other_project = _qorg(store, h)
    with pytest.raises(h.project_missing_error):
        _jobs(store, t).enqueue(t, other_project, "steal")
    assert _jobs(store, t).find(t, "steal") is None


def test_queue_scope_refuses_other_tenants(store, h):
    a, _, pa = _qorg(store, h)
    b, _, _ = _qorg(store, h)
    j, _ = _jobs(store, a).enqueue(a, pa, _key())
    with pytest.raises(ScopeViolation):
        _jobs(store, b).get(a, j)
    with pytest.raises(ScopeViolation):
        _jobs(store, b).claim_specific(a, j, "w")
    assert _jobs(store, b).get(b, j) is None  # A's job id under B's tenant: nothing
    with pytest.raises(ScopeViolation):
        _jobs(store, a).claim("w")  # claim, reap and live_ids are system calls
    with pytest.raises(ScopeViolation):
        _jobs(store, a).reap()
    with pytest.raises(ScopeViolation):
        _approvals(store, b).get(a, j, "open_pr")


def test_claim_respects_tenant_max_concurrency(store, h):
    """max_concurrency 2, five queued jobs, five concurrent claimers: exactly two of the tenant's jobs run."""
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    ids = {str(q.enqueue(t, p, _key())[0]) for _ in range(5)}
    results, errors = _race([lambda i=i: _claim_own(store, t, f"w{i}") for i in range(5)])
    assert errors == [None] * 5
    won = [r for r in results if r is not None]
    assert len(won) == 2 and {str(r["id"]) for r in won} <= ids
    assert all(r["status"] == "running" and int(r["attempts"]) == 1 for r in won)
    _assert_running(h, t, 2)
    assert _claim_own(store, t, "late") is None
    first = won[0]
    assert q.complete(t, str(first["id"]), str(first["locked_by"]), "verified", {}) is True
    _assert_running(h, t, 1)
    nxt = _claim_own(store, t, "w9")
    assert nxt is not None and str(nxt["id"]) in ids - {str(r["id"]) for r in won}


def test_claim_specific_twice_second_none(store, h):
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    j, _ = q.enqueue(t, p, _key())
    got = q.claim_specific(t, j, "w1")
    assert got is not None and str(got["id"]) == str(j) and got["status"] == "running"
    assert (got["locked_by"], int(got["attempts"])) == ("w1", 1)
    assert q.claim_specific(t, j, "w2") is None
    assert q.get(t, j)["locked_by"] == "w1"
    assert q.claim_specific(t, str(uuid.uuid4()), "w2") is None  # unknown job
    _assert_running(h, t, 1)


def test_claim_specific_respects_tenant_max_concurrency(store, h):
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    ids = [str(q.enqueue(t, p, _key())[0]) for _ in range(4)]
    results, errors = _race([lambda j=j: q.claim_specific(t, j, "w") for j in ids])
    assert errors == [None] * 4
    assert sum(r is not None for r in results) == 2
    _assert_running(h, t, 2)


def test_claim_waits_for_run_after(store, h):
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    j, _ = q.enqueue(t, p, _key())
    assert q.claim_specific(t, j, "w", lease_seconds=300) is not None
    assert q.fail(t, j, "w", "boom") == "retry"  # back to queued, run_after in the future
    assert q.claim_specific(t, j, "w") is None
    h.make_due(t, j)
    assert q.claim_specific(t, j, "w") is not None


def test_heartbeat_false_after_lease_lost(store, h):
    import time as _time
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    j, _ = q.enqueue(t, p, _key())
    assert q.claim_specific(t, j, "w1", lease_seconds=300) is not None
    assert q.heartbeat(t, j, "w1") is True
    assert q.heartbeat(t, j, "intruder") is False
    assert q.claim_specific(t, j, "w1", lease_seconds=300) is None
    # w1 stops heartbeating: its lease runs out, the reaper requeues the job and w2 takes it over
    assert q.heartbeat(t, j, "w1", lease_seconds=0) is True
    _time.sleep(0.05)
    assert _worker(store).reap() >= 1
    assert q.heartbeat(t, j, "w1") is False
    assert q.get(t, j)["status"] == "queued"
    _assert_running(h, t, 0)
    assert q.claim_specific(t, j, "w2") is not None
    assert q.heartbeat(t, j, "w1") is False
    assert q.complete(t, j, "w1", "verified", {}) is False  # the stale holder cannot finish it
    assert q.fail(t, j, "w1", "late") is None
    assert q.heartbeat(t, j, "w2") is True
    assert q.complete(t, j, "w2", "verified", {"outcome": "verified"}) is True
    done = q.get(t, j)
    assert (done["status"], done["outcome"], int(done["attempts"])) == ("done", "verified", 2)
    assert done["result"] == {"outcome": "verified"}
    _assert_running(h, t, 0)


def test_fail_backoff_then_dead_and_running_decremented(store, h):
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    j, _ = q.enqueue(t, p, _key(), max_attempts=2)
    assert q.claim_specific(t, j, "w1") is not None
    _assert_running(h, t, 1)
    before = dt.datetime.now(UTC)
    assert q.fail(t, j, "w1", "boom") == "retry"
    _assert_running(h, t, 0)
    job = q.get(t, j)
    assert (job["status"], job["error"], job["locked_by"]) == ("queued", "boom", None)
    wait = (job["run_after"] - before).total_seconds()
    assert backoff(1) - 3 <= wait <= backoff(1) + 3, wait
    h.make_due(t, j)
    again = q.claim_specific(t, j, "w2")
    assert again is not None and int(again["attempts"]) == 2
    assert q.fail(t, j, "w2", "x" * 3000) == "dead"
    job = q.get(t, j)
    assert (job["status"], len(job["error"]), job["locked_by"]) == ("dead", 2000, None)
    _assert_running(h, t, 0)
    assert q.fail(t, j, "w2", "again") is None  # not running any more
    assert q.claim_specific(t, j, "w3") is None


def test_lease_reaper_requeues_expired_with_suffix(store, h):
    import time as _time
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    j, _ = q.enqueue(t, p, _key(), max_attempts=2)
    live, _ = q.enqueue(t, p, _key())
    assert q.claim_specific(t, j, "w1", lease_seconds=0) is not None
    assert q.claim_specific(t, live, "w1", lease_seconds=300) is not None
    _time.sleep(0.05)
    assert _worker(store).reap() >= 1
    job = q.get(t, j)
    assert (job["status"], job["locked_by"]) == ("queued", None)
    assert job["error"].endswith("[lease expired]")
    assert q.get(t, live)["status"] == "running"  # a live lease is never reaped
    _assert_running(h, t, 1)
    assert q.complete(t, j, "w1", "verified", {}) is False
    # second attempt also expires: attempts are used up, so the reaper dead-letters it
    assert q.claim_specific(t, j, "w2", lease_seconds=0) is not None
    _time.sleep(0.05)
    assert _worker(store).reap() >= 1
    job = q.get(t, j)
    assert job["status"] == "dead" and job["error"].count("[lease expired]") == 2
    _assert_running(h, t, 1)


def test_live_ids_lists_queued_and_leased(store, h):
    import time as _time
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    queued, _ = q.enqueue(t, p, _key())
    leased, _ = q.enqueue(t, p, _key())
    expired, _ = q.enqueue(t, p, _key())
    done, _ = q.enqueue(t, p, _key())
    assert q.claim_specific(t, done, "w2") is not None
    assert q.complete(t, done, "w2", "failed", {}) is True
    assert q.claim_specific(t, leased, "w", lease_seconds=300) is not None
    assert q.claim_specific(t, expired, "w", lease_seconds=0) is not None
    _time.sleep(0.05)
    live = set(map(str, _worker(store).live_ids()))
    assert {str(queued), str(leased)} <= live
    assert not {str(expired), str(done)} & live


def test_job_events_in_order_and_listing(store, h):
    t, _, p = _qorg(store, h)
    q = _jobs(store, t)
    j, _ = q.enqueue(t, p, _key())
    for i in range(5):
        q.event(t, j, f"s{i}", f"m{i}" + "x" * 1200)
    evs = q.events(t, j)
    assert [e["stage"] for e in evs] == [f"s{i}" for i in range(5)]
    assert all(len(e["message"]) == 1000 for e in evs)
    j2, _ = q.enqueue(t, p, _key())
    listed = q.list(t)
    assert {str(r["id"]) for r in listed} >= {str(j), str(j2)}
    assert all(r["project_name"] for r in listed)


def test_enqueue_reserves_in_same_tx(store, h):
    """With an account the job and its reservation land together; at the allowance nothing is written."""
    t, owner, p = _qorg(store, h)
    q = _jobs(store, t, owner)
    jobs = []
    for _ in range(3):
        j, created = q.enqueue(t, p, _key(), account_id=owner)
        assert created
        jobs.append(str(j))
        assert h.job_reservation(owner, t, str(j))["state"] == "RESERVED"
        assert str(q.get(t, j)["account_id"]) == owner
    k = _key()
    with pytest.raises(QuotaExhausted):
        q.enqueue(t, p, k, account_id=owner)
    assert q.find(t, k) is None  # no job item, no idempotency sentinel
    assert sorted(h.reservation_states(owner)) == ["RESERVED"] * 3
    # a retry of a landed enqueue returns the same job without a second reservation
    first_key = q.get(t, jobs[0])["idempotency_key"]
    same, created = q.enqueue(t, p, first_key, account_id=owner)
    assert (str(same), created) == (jobs[0], False)
    assert sorted(h.reservation_states(owner)) == ["RESERVED"] * 3
    # a reservation the person already holds for the given job id is kept, not doubled
    _led(store, owner).release(owner, jobs[1], "test")
    pre = str(uuid.uuid4())
    _led(store, owner).reserve(owner, pre)
    j, created = q.enqueue(t, p, _key(), job_id=pre, account_id=owner)
    assert (str(j), created) == (pre, True)
    assert sorted(h.reservation_states(owner)) == ["RELEASED", "RESERVED", "RESERVED", "RESERVED"]


def test_enqueue_for_another_person_refused(store, h):
    t, owner, p = _qorg(store, h)
    other = Acc(store).sign_in("github", _sub(), _email("o"), True, "O").id
    k = _key()
    with pytest.raises(ScopeViolation):
        _jobs(store, t, other).enqueue(t, p, k, account_id=owner)
    with pytest.raises(ScopeViolation):
        _jobs(store, t).enqueue(t, p, k, account_id=owner)  # a tenant scope with no person cannot charge one
    assert _jobs(store, t).find(t, k) is None
    assert h.reservation_states(owner) == []


def test_enqueue_refused_on_frozen_org(store, h):
    t, owner, p = _qorg(store, h)
    Acc(store).delete_account(owner)  # sole owner gone: the organisation is frozen
    k = _key()
    with pytest.raises(Forbidden):
        _jobs(store, t).enqueue(t, p, k)
    assert _jobs(store, t).find(t, k) is None


def _ek(job):
    """What a settle passes from the job: the email key stored at enqueue (Postgres jobs have none; its ledger
    accepts and ignores the argument)."""
    return job.get("email_key")


def test_job_settles_after_account_deletion(store, h):
    """Ruling 23: a job's settles never depend on the live profile. Enqueue, delete the account mid-run, then consume,
    release and mark_awaiting still settle the job's reservation (items: through the email key stored on the job)."""
    t, owner, p = _qorg(store, h)
    q = _jobs(store, t, owner)
    j1, j2, j3 = (str(q.enqueue(t, p, _key(), account_id=owner)[0]) for _ in range(3))
    Acc(store).delete_account(owner)
    sys_q = _jobs(store, t)
    led = store.bind(SystemScope("worker")).ledger
    jobs = {j: sys_q.get(t, j) for j in (j1, j2, j3)}
    assert led.consume(owner, j1, email_key=_ek(jobs[j1])) is True
    assert led.is_overage(owner, j1, email_key=_ek(jobs[j1])) is False
    led.release(owner, j2, "dead", email_key=_ek(jobs[j2]))
    led.mark_awaiting(owner, j3, email_key=_ek(jobs[j3]))
    assert h.job_reservation(owner, t, j1)["state"] == "CONSUMED"
    assert (h.job_reservation(owner, t, j2)["state"], h.job_reservation(owner, t, j2)["reason"]) == ("RELEASED", "dead")
    r3 = h.job_reservation(owner, t, j3)
    assert (r3["state"], r3["awaiting"]) == ("RESERVED", True)
    assert led.consume(owner, j3, email_key=_ek(jobs[j3])) is True
    assert led.consume(owner, j2, email_key=_ek(jobs[j2])) is False  # released first: lost consume


def test_approval_insert_once_decide_pending_only(store, h):
    t, owner, p = _qorg(store, h)
    j, _ = _jobs(store, t).enqueue(t, p, _key())
    ap = _approvals(store, t, owner)
    assert ap.get(t, j, "open_pr") is None
    assert ap.insert(t, j, "open_pr", "pipeline") is True
    assert ap.insert(t, j, "open_pr", "pipeline") is False  # one approval per (job, kind)
    assert ap.insert(t, j, "major_bump", "pipeline") is True
    a = ap.get(t, j, "open_pr")
    assert (a["status"], a["requested_by"], a["decided_by"]) == ("pending", "pipeline", None)
    assert ap.decide(t, j, "open_pr", "approved", owner, "ok") is True
    assert ap.decide(t, j, "open_pr", "rejected", owner, "changed my mind") is False  # pending only
    a = ap.get(t, j, "open_pr")
    assert (a["status"], a["decided_by"], a["note"]) == ("approved", owner, "ok") and a["decided_at"] is not None
    assert ap.decide(t, str(uuid.uuid4()), "open_pr", "approved", owner, "") is False
    assert ap.decide(t, j, "major_bump", "rejected", owner, "no") is True
    assert ap.reopen(t, j, "major_bump") is False  # only an approved decision can be reopened
    assert [str(x["job_id"]) for x in ap.list(t, "approved")] == [str(j)]
    assert [str(x["job_id"]) for x in ap.list(t, "rejected")] == [str(j)]
    assert ap.list(t, "pending") == []


def test_approval_reopen_returns_to_pending(store, h):
    t, owner, p = _qorg(store, h)
    j, _ = _jobs(store, t).enqueue(t, p, _key())
    ap = _approvals(store, t, owner)
    ap.insert(t, j, "major_bump", "pipeline")
    assert ap.reopen(t, j, "major_bump") is False
    assert ap.decide(t, j, "major_bump", "approved", owner, "") is True
    assert ap.reopen(t, j, "major_bump") is True
    a = ap.get(t, j, "major_bump")
    assert (a["status"], a["decided_by"], a["decided_at"]) == ("pending", None, None)
    assert [str(x["job_id"]) for x in ap.list(t, "pending")] == [str(j)]
    assert ap.decide(t, j, "major_bump", "approved", owner, "again") is True


QUEUE_CASES: dict[str, Callable] = {
    name: fn for name, fn in globals().items()
    if name.startswith("test_") and callable(fn) and fn.__module__ == __name__
    and name not in ACCOUNT_CASES and name not in SESSION_CASES and name not in LEDGER_CASES
}


def run_queue_contract(store, hooks: AccountHooks) -> None:
    for case in QUEUE_CASES.values():
        case(store, hooks)


# =====================================================================================================================
# PlanRepo and BillingRepo (Task 33): the repo-level behaviours of test_billing_service.py (that file keeps the service,
# HTTP and lock-thread tests against Postgres). Webhook-side calls are system scope; a person reads only their own
# customer id and account plan. Postgres and DynamoDB Local are shared across cases, so expire() counts are lower
# bounds: cases look at their own account through `on_expired` and the hooks.
# =====================================================================================================================
from remediation.billing.service import _entitled  # noqa: E402
from remediation.store.item.billing import PLANS, UnknownAccountOrPlan  # noqa: E402

BT0 = dt.datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
BPROV = "placeholder"
PERIOD = dt.timedelta(days=30)


def _bill(store):
    return store.bind(SystemScope("billing")).billing


def _payer_acct(store):
    return Acc(store).sign_in("github", _sub(), _email("pay"), True, "P").id


def _eid(tag):
    return f"{tag}_{uuid.uuid4().hex}"


def _effective(now):
    """The service's rule (billing/service.py _entitled): the plan while entitled, else Hatchling."""
    return lambda s: s["plan_code"] if _entitled(s["status"], s["current_period_end"], s["grace_until"], now) else "hatchling"


def _deliver(store, aid, eid, at, status, plan="weaver", period_end=None, now=None):
    """Record then apply one provider event created at `at`, processed at `now` (default `at`)."""
    b, now = _bill(store), now or at
    if not b.record_event(BPROV, eid, {"id": eid, "status": status, "plan_code": plan}, now):
        return "not-recorded"
    return b.apply_subscription(aid, BPROV, eid, at, plan, status, period_end, _effective(now))


def _plan_of(store, aid):
    return store.bind(PersonScope(aid)).plans.account_plan(aid)[0]


def _expired(store, now):
    seen: list[str] = []
    n = _bill(store).expire(now, on_expired=seen.append)
    assert n >= len(set(seen))
    return seen


def test_seed_plans_idempotent(store, h):
    plans = store.bind(SystemScope("seed")).plans
    plans.seed_plans(PLANS)
    before = {p["code"]: p for p in plans.list()}
    plans.seed_plans(PLANS)
    after = {p["code"]: p for p in plans.list()}
    assert before == after  # nothing rewritten (items: no version bump either)
    assert set(after) >= {"hatchling", "weaver", "warden", "king"}
    with pytest.raises(ScopeViolation):
        store.bind(PersonScope(_payer_acct(store))).plans.seed_plans(PLANS)


def test_plan_catalog_values(store, h):
    h.seed_plans()
    plans = store.bind(PersonScope(_payer_acct(store))).plans  # the catalog is readable from any scope
    want = {  # migrations 0004 + 0005 (0008 adds no plans)
        "hatchling": ("Hatchling", 3, 3, 1, "blocked", "free", {"auto_safe": False}),
        "weaver": ("Weaver", 25, 10, 1, "metered", "TBD", {"auto_safe": False}),
        "warden": ("Warden", 100, 50, 10, "metered", "TBD", {"sso": True, "auto_safe": True}),
        "king": ("King", 500, 200, 50, "metered", "TBD", {"sso": True, "dedicated_runner": True, "auto_safe": True}),
    }
    for code, (name, uses, repos, seats, mode, price, features) in want.items():
        p = plans.get(code)
        assert (p["code"], p["name"], p["included_uses"], p["repo_limit"], p["seat_limit"], p["overage_mode"],
                p["price_note"], p["features"]) == (code, name, uses, repos, seats, mode, price, features)
        assert all(type(p[f]) is int for f in ("included_uses", "repo_limit", "seat_limit"))
    assert plans.get("no-such-plan") is None


def test_account_plan_defaults_to_hatchling_and_follows_subscription(store, h):
    h.seed_plans()
    aid = _payer_acct(store)
    code, v = store.bind(PersonScope(aid)).plans.account_plan(aid)
    assert (code, v) == ("hatchling", 0)
    assert _deliver(store, aid, _eid("e"), BT0, "active", "warden", BT0 + PERIOD) == "applied"
    assert _plan_of(store, aid) == "warden"
    assert h.subscription(aid)["plan_code"] == "warden" and h.subscription(aid)["status"] == "active"
    with pytest.raises(ScopeViolation):
        store.bind(PersonScope(_payer_acct(store))).plans.account_plan(aid)


def test_duplicate_event_processed_once(store, h):
    h.seed_plans()
    aid, b, eid = _payer_acct(store), _bill(store), _eid("dup")
    assert b.record_event(BPROV, eid, {"id": eid}, BT0) is True
    assert b.apply_subscription(aid, BPROV, eid, BT0, "weaver", "active", BT0 + PERIOD, _effective(BT0)) == "applied"
    assert h.event_processed(BPROV, eid) is True
    for _ in range(2):  # redeliveries: already processed, nothing to do
        assert b.record_event(BPROV, eid, {"id": eid}, BT0) is False
    # a second delivery that raced past the inbox check is recognised as the same event
    assert b.apply_subscription(aid, BPROV, eid, BT0, "weaver", "active", BT0 + PERIOD, _effective(BT0)) == "duplicate"
    assert _plan_of(store, aid) == "weaver"


def test_recorded_unprocessed_event_reprocessed(store, h):
    h.seed_plans()
    aid, b, eid = _payer_acct(store), _bill(store), _eid("crash")
    assert b.record_event(BPROV, eid, {"id": eid}, BT0) is True  # then the process crashed
    assert h.event_processed(BPROV, eid) is False and _plan_of(store, aid) == "hatchling"
    assert b.record_event(BPROV, eid, {"id": eid}, BT0) is True  # the provider retries: still to do
    assert b.apply_subscription(aid, BPROV, eid, BT0, "weaver", "active", BT0 + PERIOD, _effective(BT0)) == "applied"
    assert h.event_processed(BPROV, eid) is True and _plan_of(store, aid) == "weaver"
    assert b.record_event(BPROV, eid, {"id": eid}, BT0) is False


def test_mark_processed_is_idempotent(store, h):
    b, eid = _bill(store), _eid("ign")
    assert b.record_event(BPROV, eid, {"id": eid}, BT0) is True
    b.mark_processed(BPROV, eid, BT0)
    b.mark_processed(BPROV, eid, BT0 + dt.timedelta(minutes=1))
    assert h.event_processed(BPROV, eid) is True
    assert b.record_event(BPROV, eid, {"id": eid}, BT0) is False
    b.mark_processed(BPROV, _eid("never"), BT0)  # an event never recorded: nothing to mark, no error


def test_out_of_order_canceled_then_older_active_stays_canceled(store, h):
    h.seed_plans()
    aid = _payer_acct(store)
    assert _deliver(store, aid, _eid("cancel"), BT0 + dt.timedelta(minutes=2), "canceled") == "applied"
    late = _eid("active")
    assert _deliver(store, aid, late, BT0, "active", period_end=BT0 + PERIOD,
                    now=BT0 + dt.timedelta(minutes=3)) == "stale"  # older, delivered late
    assert h.event_processed(BPROV, late) is True  # a stale event is still marked processed
    s = h.subscription(aid)
    assert (s["plan_code"], s["status"]) == ("weaver", "canceled")
    assert _plan_of(store, aid) == "hatchling"  # canceled with no paid period left
    assert aid not in _expired(store, BT0 + dt.timedelta(days=40))  # nothing left to expire
    assert _plan_of(store, aid) == "hatchling"


def test_equal_timestamp_orders_by_event_id_bytes(store, h):
    """Same instant: the higher event id wins. The ids here order alike in byte order and in a database collation;
    the byte-order-only case (upper vs lower case) is pinned in test_store_billing.py on the item backends."""
    h.seed_plans()
    aid, u = _payer_acct(store), uuid.uuid4().hex
    assert _deliver(store, aid, f"e2_{u}", BT0, "active", period_end=BT0 + PERIOD) == "applied"
    assert _deliver(store, aid, f"e1_{u}", BT0, "canceled") == "stale"
    assert h.subscription(aid)["status"] == "active" and _plan_of(store, aid) == "weaver"
    assert _deliver(store, aid, f"e3_{u}", BT0, "canceled") == "applied"
    assert h.subscription(aid)["status"] == "canceled"


def test_past_due_keeps_plan_for_grace_then_expires(store, h):
    """Grace is 7 days from the first failure; a repeated failure does not extend it."""
    h.seed_plans()
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    first = BT0 + dt.timedelta(days=1)
    assert _deliver(store, aid, _eid("f1"), first, "past_due") == "applied"
    assert _plan_of(store, aid) == "weaver"
    assert _deliver(store, aid, _eid("f2"), BT0 + dt.timedelta(days=5), "past_due") == "applied"
    assert h.subscription(aid)["grace_until"] == first + dt.timedelta(days=7)
    assert aid not in _expired(store, first + dt.timedelta(days=6, hours=23))
    assert _plan_of(store, aid) == "weaver"
    assert aid in _expired(store, first + dt.timedelta(days=7, hours=1))
    assert _plan_of(store, aid) == "hatchling"
    assert aid not in _expired(store, first + dt.timedelta(days=8))  # once only


def test_past_due_event_after_grace_applies_hatchling_at_once(store, h):
    h.seed_plans()
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", period_end=BT0 + PERIOD)
    _deliver(store, aid, _eid("f"), BT0 + dt.timedelta(days=1), "past_due", now=BT0 + dt.timedelta(days=10))
    assert _plan_of(store, aid) == "hatchling"


def test_canceled_keeps_plan_until_period_end(store, h):
    h.seed_plans()
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("a"), BT0, "active", "king", BT0 + PERIOD)
    _deliver(store, aid, _eid("c"), BT0 + dt.timedelta(days=2), "canceled", "king")  # period end carried over
    assert (h.subscription(aid)["status"], _plan_of(store, aid)) == ("canceled", "king")
    assert aid not in _expired(store, BT0 + dt.timedelta(days=29))
    assert _plan_of(store, aid) == "king"
    assert aid in _expired(store, BT0 + PERIOD + dt.timedelta(minutes=1))
    assert _plan_of(store, aid) == "hatchling"


def test_reactivation_after_cancel_is_not_expired(store, h):
    h.seed_plans()
    aid = _payer_acct(store)
    _deliver(store, aid, _eid("c"), BT0, "canceled")
    _deliver(store, aid, _eid("r"), BT0 + dt.timedelta(minutes=5), "active", "warden", BT0 + PERIOD)
    assert _plan_of(store, aid) == "warden"
    assert aid not in _expired(store, BT0 + dt.timedelta(days=60))
    assert _plan_of(store, aid) == "warden"


def test_apply_unknown_account_or_plan_raises_and_writes_nothing(store, h):
    h.seed_plans()
    aid, b = _payer_acct(store), _bill(store)
    for who, plan in ((aid, "no-such-plan"), (str(uuid.uuid4()), "weaver")):
        eid = _eid("bad")
        b.record_event(BPROV, eid, {"id": eid}, BT0)
        with pytest.raises(UnknownAccountOrPlan):
            b.apply_subscription(who, BPROV, eid, BT0, plan, "active", BT0 + PERIOD, _effective(BT0))
        assert h.subscription(who) is None and h.event_processed(BPROV, eid) is False
    assert _plan_of(store, aid) == "hatchling"


def test_apply_refuses_bad_arguments(store, h):
    h.seed_plans()
    aid, b = _payer_acct(store), _bill(store)
    for args in ((_eid("n"), BT0.replace(tzinfo=None), "active"), ("", BT0, "active"), (_eid("s"), BT0, "paused")):
        with pytest.raises(ValueError):
            b.apply_subscription(aid, BPROV, args[0], args[1], "weaver", args[2], None, _effective(BT0))
    with pytest.raises(ValueError):  # the effective plan is the subscription's plan or Hatchling, nothing else
        b.apply_subscription(aid, BPROV, _eid("x"), BT0, "weaver", "active", None, lambda s: "king")
    assert h.subscription(aid) is None


def test_customer_put_and_get(store, h):
    aid = _payer_acct(store)
    assert store.bind(PersonScope(aid)).billing.get_customer(aid) is None
    _bill(store).put_customer(aid, BPROV, f"plc_{aid}")
    _bill(store).put_customer(aid, BPROV, f"plc2_{aid}")  # an upsert, one customer per person
    assert store.bind(PersonScope(aid)).billing.get_customer(aid) == f"plc2_{aid}"
    with pytest.raises(ScopeViolation):
        store.bind(PersonScope(_payer_acct(store))).billing.get_customer(aid)
    with pytest.raises(ScopeViolation):
        store.bind(PersonScope(aid)).billing.put_customer(aid, BPROV, "x")


def test_invoice_sentinel_other_account_refused(store, h):
    a, other, inv = _payer_acct(store), _payer_acct(store), f"in_{uuid.uuid4().hex}"
    b = _bill(store)
    b.record_invoice(a, {"provider_invoice_id": inv, "amount_minor": 1500, "currency": "USD", "status": "open",
                         "url": "https://x/i"})
    b.record_invoice(a, {"provider_invoice_id": inv, "amount_minor": 1600, "currency": "USD", "status": "paid",
                         "url": "https://x/i"})  # the same account updates its mirror
    assert h.invoice(a, inv) == {"amount_minor": 1600, "currency": "USD", "status": "paid", "url": "https://x/i"}
    with pytest.raises(ScopeViolation):
        b.record_invoice(other, {"provider_invoice_id": inv, "amount_minor": 1, "currency": "USD", "status": "paid",
                                 "url": None})
    assert h.invoice(other, inv) is None
    assert h.invoice(a, inv)["amount_minor"] == 1600


def test_usage_report_idempotent(store, h):
    aid, key = _payer_acct(store), f"job:{uuid.uuid4()}"
    b = _bill(store)
    assert b.usage_report(key, aid, 1) is True
    assert b.usage_report(key, aid, 1) is False
    assert b.usage_report(key, aid, 5) is False  # the first report stands
    assert h.usage_report_qty(key) == 1
    for bad in (0, -1):
        with pytest.raises(ValueError):
            b.usage_report(f"job:{uuid.uuid4()}", aid, bad)


def test_billing_system_calls_refused_outside_system_scope(store, h):
    h.seed_plans()
    aid = _payer_acct(store)
    mine = store.bind(PersonScope(aid)).billing
    calls = (lambda: mine.record_event(BPROV, _eid("p"), {}, BT0), lambda: mine.mark_processed(BPROV, "x", BT0),
             lambda: mine.apply_subscription(aid, BPROV, _eid("p"), BT0, "weaver", "active", None, _effective(BT0)),
             lambda: mine.expire(BT0), lambda: mine.usage_report(f"job:{uuid.uuid4()}", aid, 1),
             lambda: mine.record_invoice(aid, {"provider_invoice_id": "i", "amount_minor": 1, "currency": "USD",
                                               "status": "paid", "url": None}))
    for call in calls:
        with pytest.raises(ScopeViolation):
            call()
    with pytest.raises(ScopeViolation):  # ids land in keys: no '#'
        _bill(store).record_event(BPROV, "a#b", {}, BT0)
    assert h.subscription(aid) is None


BILLING_CASES: dict[str, Callable] = {
    name: fn for name, fn in globals().items()
    if name.startswith("test_") and callable(fn) and fn.__module__ == __name__
    and name not in ACCOUNT_CASES and name not in SESSION_CASES and name not in LEDGER_CASES
    and name not in QUEUE_CASES
}


def run_billing_contract(store, hooks: AccountHooks) -> None:
    for case in BILLING_CASES.values():
        case(store, hooks)


# =====================================================================================================================
# TenantRepo, ProjectRepo, FindingRepo, SyncRunRepo, WebhookDeliveryRepo (Task 36): the Database / Service SQL of today
# (create_tenant, list_tenants, add_project, projects, _project, find_affected's upsert, record_sync_run, db_last_sync,
# data_status, the GitHub webhook dedupe) behind the ports. Tenants are created in system scope; projects and findings
# are tenant data, and a tenant scope never reaches another tenant's. Item-only mechanics (LIMITS serialisation,
# severity index, forged cursors, inventory) are in test_store_projects.py.
# =====================================================================================================================
from remediation.store.errors import Unsupported  # noqa: E402

ST0 = dt.datetime(2026, 11, 10, 12, 0, tzinfo=UTC)


def _new_tenant(store) -> str:
    return store.bind(SystemScope("test")).tenants.create_tenant(f"org-{uuid.uuid4().hex[:10]}")


def _projects(store, tid, aid=None):
    return store.bind(TenantScope(tid, aid)).projects


def _findings(store, tid):
    return store.bind(TenantScope(tid)).findings


def _finding(pkg="lodash", ver="4.17.20", adv=None, kev=False, epss=0.1, **extra):
    return {"package": pkg, "version": ver, "advisory": adv or f"GHSA-{uuid.uuid4().hex[:12]}", "fix_state": "fixed",
            "fixed_versions": ["4.17.21"], "kev": kev, "epss": epss, "summary": "proto pollution", **extra}


def test_list_tenants_system_only(store, hooks):
    name = f"org-{uuid.uuid4().hex[:10]}"
    tid = store.bind(SystemScope("test")).tenants.create_tenant(name, max_concurrency=3)
    listed = {t["id"]: t for t in store.bind(SystemScope("test")).tenants.list_tenants()}
    assert listed[tid]["name"] == name and listed[tid]["max_concurrency"] == 3
    for scope in (TenantScope(tid), TenantScope(tid, str(uuid.uuid4())), PersonScope(str(uuid.uuid4())), PreAuthScope()):
        with pytest.raises(ScopeViolation):
            store.bind(scope).tenants.list_tenants()
        with pytest.raises(ScopeViolation):
            store.bind(scope).tenants.create_tenant(f"org-{uuid.uuid4().hex[:10]}")
    meta = store.bind(TenantScope(tid)).tenants.meta(tid)
    assert meta["id"] == tid and meta["name"] == name and meta["max_concurrency"] == 3
    with pytest.raises(ScopeViolation):
        store.bind(TenantScope(_new_tenant(store))).tenants.meta(tid)


def test_repo_unique_per_tenant(store, hooks):
    tid = _new_tenant(store)
    pr = _projects(store, tid)
    pid = pr.add_project(tid, "web", "org/web", params={"a": 1})
    assert pr.add_project(tid, "web-renamed", "org/web", params={"b": 2}) == pid  # re-saving: same project, updated
    rows = pr.projects(tid)
    assert [r["id"] for r in rows] == [pid]
    assert rows[0]["name"] == "web-renamed" and rows[0]["params"] == {"b": 2} and rows[0]["repo"] == "org/web"
    assert pr.by_repo(tid, "org/web")["id"] == pid and pr.by_repo(tid, "org/other") is None
    got = pr.get(tid, pid)
    assert got["scm_provider"] == "github" and got["tenant_id"] == tid and got["name"] == "web-renamed"
    assert pr.get(tid, str(uuid.uuid4())) is None


def test_projects_sorted_by_name(store, hooks):
    tid = _new_tenant(store)
    pr = _projects(store, tid)
    for n in ("zeta", "alpha", "mid"):
        pr.add_project(tid, n, f"org/{n}-{uuid.uuid4().hex[:6]}")
    assert [r["name"] for r in pr.projects(tid)] == ["alpha", "mid", "zeta"]


def test_same_repo_two_tenants_ok(store, hooks):
    a, b = _new_tenant(store), _new_tenant(store)
    pa = _projects(store, a).add_project(a, "web", "org/shared")
    pb = _projects(store, b).add_project(b, "web", "org/shared")
    assert pa != pb
    assert [r["id"] for r in _projects(store, a).projects(a)] == [pa]
    assert [r["id"] for r in _projects(store, b).projects(b)] == [pb]


def test_concurrent_connects_same_actor_serialised(store, hooks):
    tid, aid = _new_tenant(store), str(uuid.uuid4())
    before = hooks.limits_version(aid)
    barrier, out, errs = threading.Barrier(4), [], []

    def connect(i):
        try:
            barrier.wait()
            out.append(_projects(store, tid, aid).add_project(tid, f"p{i}", f"org/r{i}-{uuid.uuid4().hex[:6]}"))
        except Exception as e:  # pragma: no cover - surfaced below
            errs.append(e)

    ts = [threading.Thread(target=connect, args=(i,)) for i in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errs and len(set(out)) == 4
    assert len(_projects(store, tid).projects(tid)) == 4
    if before is not None:  # items: one LIMITS v bump per new connection (spec 2.5)
        assert hooks.limits_version(aid) == before + 4


def test_update_settings_rejects_unknown_mode(store, hooks):
    tid = _new_tenant(store)
    pr = _projects(store, tid)
    pid = pr.add_project(tid, "web", f"org/{uuid.uuid4().hex[:8]}")
    for bad in ("merge_everything", "", None, "SUGGEST"):
        with pytest.raises(ValueError):
            pr.update_settings(tid, pid, bad, True)
    try:
        pr.update_settings(tid, pid, "auto_safe", False)
    except Unsupported:  # Postgres has no mode column (old plan Task 18 / Task 44 add it)
        return
    got = pr.get(tid, pid)
    assert got["mode"] == "auto_safe" and got["generate_tests"] is False
    with pytest.raises(LookupError):
        pr.update_settings(tid, str(uuid.uuid4()), "suggest", True)


def test_projects_isolated_between_tenants(store, hooks):
    a, b = _new_tenant(store), _new_tenant(store)
    pb = _projects(store, b).add_project(b, "secret", "org/secret")
    pa_repo = _projects(store, a)
    assert [r["id"] for r in pa_repo.projects(a)] == []
    assert pa_repo.get(a, pb) is None and pa_repo.by_repo(a, "org/secret") is None
    calls = [lambda r: r.projects(b), lambda r: r.get(b, pb), lambda r: r.by_repo(b, "org/secret"),
             lambda r: r.add_project(b, "x", "org/x"), lambda r: r.update_settings(b, pb, "suggest", True)]
    for scope in (TenantScope(a), TenantScope(a, str(uuid.uuid4())), PersonScope(str(uuid.uuid4())), PreAuthScope()):
        for call in calls:
            with pytest.raises(ScopeViolation):
                call(store.bind(scope).projects)
    for bad in ("", f"{b}#PROJ", None):
        with pytest.raises(ScopeViolation):
            store.bind(SystemScope("test")).projects.projects(bad)
    assert [r["id"] for r in _projects(store, b).projects(b)] == [pb]  # nothing was added to b


def test_finding_upsert_only_updates_kev_epss(store, hooks):
    tid = _new_tenant(store)
    pid = _projects(store, tid).add_project(tid, "web", f"org/{uuid.uuid4().hex[:8]}")
    fr = _findings(store, tid)
    f = _finding(kev=False, epss=0.1)
    fr.upsert(tid, pid, f)
    fr.upsert(tid, pid, {**f, "kev": True, "epss": 0.97, "summary": "CHANGED", "fix_state": "no_fix",
                         "fixed_versions": []})
    rows, nxt = fr.list(tid, project_id=pid)
    assert nxt is None and len(rows) == 1
    r = rows[0]
    assert r["kev"] is True and r["epss"] == pytest.approx(0.97)
    assert r["summary"] == "proto pollution" and r["fix_state"] == "fixed" and r["fixed_versions"] == ["4.17.21"]
    assert (r["package"], r["version"], r["advisory"], r["project_id"]) == (f["package"], f["version"], f["advisory"], pid)
    assert isinstance(r["epss"], float)
    with pytest.raises(LookupError):  # the composite foreign key findings(tenant, project) -> projects
        fr.upsert(tid, str(uuid.uuid4()), _finding())


def test_findings_list_paginated(store, hooks):
    tid = _new_tenant(store)
    pid = _projects(store, tid).add_project(tid, "web", f"org/{uuid.uuid4().hex[:8]}")
    fr = _findings(store, tid)
    advs = {f"GHSA-{i:04d}-{uuid.uuid4().hex[:6]}" for i in range(5)}
    for a in advs:
        fr.upsert(tid, pid, _finding(adv=a))
    seen, cursor, pages = [], None, 0
    while True:
        rows, cursor = fr.list(tid, limit=2, cursor=cursor)
        assert len(rows) <= 2
        seen += [r["advisory"] for r in rows]
        pages += 1
        if cursor is None:
            break
        assert pages < 10
    assert sorted(seen) == sorted(advs)


def test_findings_isolated_between_tenants(store, hooks):
    a, b = _new_tenant(store), _new_tenant(store)
    pa = _projects(store, a).add_project(a, "web", f"org/{uuid.uuid4().hex[:8]}")
    pb = _projects(store, b).add_project(b, "web", f"org/{uuid.uuid4().hex[:8]}")
    _findings(store, b).upsert(b, pb, _finding(adv="GHSA-secret-b"))
    _findings(store, a).upsert(a, pa, _finding(adv="GHSA-mine-a"))
    rows, _ = _findings(store, a).list(a)
    assert [r["advisory"] for r in rows] == ["GHSA-mine-a"]
    rows, _ = _findings(store, a).list(a, project_id=pb)  # b's project id under a's tenant: nothing
    assert rows == []
    with pytest.raises(LookupError):  # a cannot hang a finding on b's project
        _findings(store, a).upsert(a, pb, _finding())
    for scope in (TenantScope(a), TenantScope(a, str(uuid.uuid4())), PersonScope(str(uuid.uuid4())), PreAuthScope()):
        with pytest.raises(ScopeViolation):
            store.bind(scope).findings.list(b)
        with pytest.raises(ScopeViolation):
            store.bind(scope).findings.upsert(b, pb, _finding())
    rows, _ = _findings(store, b).list(b)
    assert [r["advisory"] for r in rows] == ["GHSA-secret-b"]


def test_webhook_delivery_first_seen_once(store, hooks):
    a, b = _new_tenant(store), _new_tenant(store)
    d = str(uuid.uuid4())
    wa = store.bind(TenantScope(a)).webhook_deliveries
    assert wa.first_seen(a, d) is True
    assert wa.first_seen(a, d) is False
    assert store.bind(SystemScope("webhook")).webhook_deliveries.first_seen(a, d) is False
    assert store.bind(TenantScope(b)).webhook_deliveries.first_seen(b, d) is True  # per tenant
    with pytest.raises(ScopeViolation):
        wa.first_seen(b, str(uuid.uuid4()))


def test_sync_runs_last_by_status(store, hooks):
    src = f"src{uuid.uuid4().hex[:8]}"
    t = {"now": ST0}
    s = hooks.with_clock(lambda: t["now"]).bind(SystemScope("sync")).sync_runs
    s.record(src, "ok", {"n": 3, "ratio": 0.5}, None)
    t["now"] = ST0 + dt.timedelta(hours=2)
    s.record(src, "failed", {}, "boom")
    t["now"] = ST0 + dt.timedelta(hours=1)  # recorded late: older than the failure, newer than the first ok
    s.record(src, "ok", {}, None)
    t["now"] = ST0 - dt.timedelta(hours=5)  # a stale run recorded last never moves the summary back
    s.record(src, "ok", {}, None)
    s.record(src, "failed", {}, "old")
    st = s.status(max_hours=48.0)
    assert st["configured"] is True and st["max_age_hours"] == 48.0
    mine = st["sources"][src]
    assert dt.datetime.fromisoformat(mine["last_success"]) == ST0 + dt.timedelta(hours=1)
    assert dt.datetime.fromisoformat(mine["last_failure"]) == ST0 + dt.timedelta(hours=2)
    assert set(mine) >= {"stale", "age_hours", "last_success", "last_failure"}
    last = s.last()
    assert isinstance(last, dt.datetime) and last >= ST0 + dt.timedelta(hours=2)  # max over every source
    with pytest.raises(ValueError):
        s.record(src, "partial", {}, None)
    for scope in (TenantScope(_new_tenant(store)), PersonScope(str(uuid.uuid4())), PreAuthScope()):
        with pytest.raises(ScopeViolation):
            store.bind(scope).sync_runs.record(src, "ok", {}, None)
        with pytest.raises(ScopeViolation):
            store.bind(scope).sync_runs.status()
        with pytest.raises(ScopeViolation):
            store.bind(scope).sync_runs.last()


PROJECT_CASES: dict[str, Callable] = {
    name: fn for name, fn in globals().items()
    if name.startswith("test_") and callable(fn) and fn.__module__ == __name__
    and name not in ACCOUNT_CASES and name not in SESSION_CASES and name not in LEDGER_CASES
    and name not in QUEUE_CASES and name not in BILLING_CASES
}


def run_projects_contract(store, hooks: AccountHooks) -> None:
    for case in PROJECT_CASES.values():
        case(store, hooks)

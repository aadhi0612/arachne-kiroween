"""Transitional Postgres backend (spec 7.1-7.2): today's classes (AccountStore, SessionStore, Ledger, Queue) behind the
ports, each wrapped so that it refuses calls outside the bound scope with ScopeViolation. RLS still applies underneath;
the wrapper adds the same scope rules the item backend enforces, so both behave alike. Retired by Task 67."""
from __future__ import annotations

import datetime as dt
import inspect
import json
import threading
import uuid
from collections.abc import Callable

from sqlalchemy import text

from remediation.accounts.pats import NotAMember, PatStore, TokenRef
from remediation.accounts.sessions import DEFAULT_TTL_SECONDS, Session, SessionStore
from remediation.accounts.store import Account, AccountError, AccountStore, Forbidden
from remediation.auth import Principal
from remediation.metering.ledger import Ledger
from remediation.queue import Queue
from remediation.store.errors import ScopeViolation, Unsupported
from remediation.store.factory import Repos
from remediation.store.item.audit import SYSTEM_CHAIN, check_append_args, check_chain_call
from remediation.store.item.billing import (
    FREE_PLAN,
    GRACE,
    PLANS,
    UnknownAccountOrPlan,
    checked_effective,
    merge_subscription,
    validate_plan,
    validate_subscription_args,
)
from remediation.store.item.projects import validate_settings
from remediation.store.item.ratelimit import epoch_us, interval_us, utc_day, validate_limits
from remediation.store.scopes import (
    LEDGER_PERSON_METHODS,
    LEDGER_SYSTEM_METHODS,
    Scope,
    SystemScope,
    as_id,
    check_account_call,
    check_ledger_call,
    check_billing_call,
    check_plan_call,
    check_rate_limit_call,
    check_pat_call,
    check_session_call,
    check_sync_call,
    check_tenant_call,
    check_tenant_data_call,
    require_person,
    require_system,
    require_tenant,
)


class PgAccountRepo:
    """AccountRepo over AccountStore plus the per-person queries metering/entitlements.py runs today."""

    def __init__(self, accounts: AccountStore, scope: Scope):
        self._a, self._db, self.scope = accounts, accounts.db, scope

    # AccountStore, scope-checked
    def sign_in(self, provider: str, subject: str, email: str, email_verified: bool, name: str | None) -> Account:
        check_account_call(self.scope, "sign_in", provider)
        return self._a.sign_in(provider, subject, email, email_verified, name)

    def get(self, account_id: str) -> Account:
        check_account_call(self.scope, "get", account_id)
        return self._a.get(account_id)

    def create_org(self, account_id: str, name: str) -> str:
        check_account_call(self.scope, "create_org", account_id)
        return self._a.create_org(account_id, name)

    def is_frozen(self, tenant_id: str) -> bool:
        check_account_call(self.scope, "is_frozen", tenant_id)
        return self._a.is_frozen(tenant_id)

    def invite(self, tenant_id: str, inviter_id: str, email: str, role: str) -> str:
        check_account_call(self.scope, "invite", tenant_id, inviter_id)
        return self._a.invite(tenant_id, inviter_id, email, role)

    def accept_invite(self, account_id: str, token: str) -> str:
        check_account_call(self.scope, "accept_invite", account_id)
        return self._a.accept_invite(account_id, token)

    def set_role(self, tenant_id: str, actor_id: str, target_id: str, role: str) -> None:
        check_account_call(self.scope, "set_role", tenant_id, actor_id)
        return self._a.set_role(tenant_id, actor_id, target_id, role)

    def delete_account(self, account_id: str) -> None:
        check_account_call(self.scope, "delete_account", account_id)
        return self._a.delete_account(account_id)

    def purge_expired_tombstones(self, now: dt.datetime) -> int:
        check_account_call(self.scope, "purge_expired_tombstones")
        return self._a.purge_expired_tombstones(now)

    def finish_deletions(self) -> int:
        """Nothing to finish: Postgres deletes an account in one database transaction."""
        check_account_call(self.scope, "finish_deletions")
        return 0

    # pre-auth lookups (the SECURITY DEFINER functions of migration 0003)
    def account_by_identity(self, provider: str, subject: str) -> Account | None:
        check_account_call(self.scope, "account_by_identity", provider)
        with self._db.system() as c:
            aid = c.execute(text("SELECT account_by_identity(:p, :s)"), {"p": provider, "s": subject}).scalar()
        return self._live(aid)

    def account_by_email(self, email: str) -> Account | None:
        check_account_call(self.scope, "account_by_email")
        with self._db.system() as c:
            aid = c.execute(text("SELECT account_by_email(:e)"), {"e": email}).scalar()
        return self._live(aid)

    def _live(self, aid) -> Account | None:
        if aid is None:
            return None
        try:
            return self._a.get(str(aid))
        except AccountError:
            return None

    # the per-person queries of metering/entitlements.py (same SQL; Entitlements moves onto this port in Task 38)
    def is_member(self, aid: str, tenant_id: str) -> bool:
        check_account_call(self.scope, "is_member", aid, tenant_id)
        with self._db.account(aid) as c:
            return c.execute(text("SELECT 1 FROM memberships WHERE account_id = :a AND tenant_id = :t"),
                             {"a": aid, "t": str(tenant_id)}).first() is not None

    def owned_tenants(self, aid: str) -> list[str]:
        check_account_call(self.scope, "owned_tenants", aid)
        return self._owned(aid)

    def _owned(self, aid: str) -> list[str]:
        with self._db.account(aid) as c:
            return [str(r[0]) for r in c.execute(
                text("SELECT tenant_id FROM memberships WHERE account_id = :a AND role = 'owner'"), {"a": aid})]

    def count_owned(self, aid: str) -> int:
        check_account_call(self.scope, "count_owned", aid)
        total = 0
        for t in self._owned(aid):
            with self._db.tenant(t) as c:
                total += c.execute(text("SELECT count(*) FROM projects")).scalar()
        return total

    def seats(self, aid: str) -> int:
        check_account_call(self.scope, "seats", aid)
        members: set[str] = set()
        member_emails: set[str] = set()
        invited: set[str] = set()
        for t in self._owned(aid):
            with self._db.tenant(t) as c:
                for r in c.execute(text("SELECT account_id, email_exact FROM seat_emails(CAST(:t AS uuid))"), {"t": t}):
                    members.add(str(r[0]))
                    member_emails.add(r[1])
                invited.update(r[0] for r in c.execute(text(
                    "SELECT email_exact FROM invitations WHERE accepted_at IS NULL AND expires_at > now()")))
        return len(members) + len(invited - member_emails)


class PgSessionRepo:
    """SessionRepo over SessionStore, scope-checked with the item backend's rules (store.scopes.check_session_call).
    `create` refuses a deleted account (the item backend does so in its transaction); lookup and revoke stay the
    SECURITY DEFINER functions, which compare `expires_at` with SQL now()."""

    def __init__(self, sessions: SessionStore, scope: Scope):
        self._s, self._db, self.scope = sessions, sessions.db, scope
        self.ttl_seconds = sessions.ttl_seconds

    def create(self, account_id: str) -> tuple[str, str]:
        check_session_call(self.scope, "create", account_id)
        with self._db.account(account_id) as c:
            live = c.execute(text("SELECT 1 FROM accounts WHERE id = :a AND deleted_at IS NULL"),
                             {"a": account_id}).first()
        if live is None:
            raise AccountError("account not found")
        return self._s.create(account_id)

    def lookup(self, raw: str) -> Session | None:
        check_session_call(self.scope, "lookup")
        return self._s.lookup(raw) if isinstance(raw, str) and raw else None

    def revoke(self, raw: str) -> bool:
        check_session_call(self.scope, "revoke")
        return self._s.revoke(raw) if isinstance(raw, str) and raw else False

    def revoke_all(self, account_id: str) -> int:
        check_session_call(self.scope, "revoke_all", account_id)
        return self._s.revoke_all(account_id)

    def memberships(self, account_id: str) -> list[dict]:
        check_session_call(self.scope, "memberships", account_id)
        return self._s.memberships(account_id)

    def principal(self, account_id: str, tenant_header: str | None) -> Principal:
        check_session_call(self.scope, "principal", account_id)
        return self._s.principal(account_id, tenant_header)


class PgPatRepo:
    """PatRepo over PatStore (migration 0009), scope-checked with the item backend's rules (store.scopes.check_pat_call).
    Lookup stays the SECURITY DEFINER `mcp_token_lookup` (equality on the hash); the rest runs under the person's own
    RLS scope. An organisation's tokens go with its tenant row (FK ON DELETE CASCADE), so `delete_for_tenant` is not
    a call here."""

    def __init__(self, pats: PatStore, scope: Scope):
        self._p, self.scope = pats, scope

    def create(self, account_id: str, tenant_id: str, label: str) -> tuple[str, dict]:
        check_pat_call(self.scope, "create", account_id, tenant_id)
        try:
            tenant_id = str(uuid.UUID(str(tenant_id)))
        except ValueError:
            raise NotAMember(tenant_id) from None
        return self._p.create(account_id, tenant_id, label)

    def list(self, account_id: str) -> list[dict]:
        check_pat_call(self.scope, "list", account_id)
        return self._p.list(account_id)

    def revoke(self, account_id: str, token_id: str) -> dict | None:
        check_pat_call(self.scope, "revoke", account_id)
        return self._p.revoke(account_id, str(token_id))

    def lookup(self, raw: str) -> TokenRef | None:
        check_pat_call(self.scope, "lookup")
        return self._p.lookup(raw) if isinstance(raw, str) else None

    def touch(self, ref: TokenRef) -> None:
        check_pat_call(self.scope, "touch", ref.account_id)
        self._p.touch(ref)

    def delete_for_tenant(self, tenant_id: str) -> int:
        check_pat_call(self.scope, "delete_for_tenant", tenant_id)
        raise Unsupported("on Postgres an organisation's tokens are removed by the tenant row's FK cascade")


class InProcessRateLimiter:
    """RateLimiter for the transitional Postgres backend: the same GCRA buckets and daily caps as the item backend
    (store.item.ratelimit), kept in this process (as the legacy per-IP limiter is): not shared between workers."""

    MAX_KEYS = 100_000

    def __init__(self, clock: Callable[[], dt.datetime] | None = None):
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._tat: dict[tuple[str, str], int] = {}
        self._days: dict[tuple[str, str, str], int] = {}
        self._lock = threading.Lock()

    def take(self, scope: Scope, account_id: str, bucket: str, per_minute: int, per_day: int | None) -> bool:
        check_rate_limit_call(scope, account_id, bucket)
        validate_limits(per_minute, per_day)
        now = self.clock()
        t, window = interval_us(per_minute)
        now_us, day = epoch_us(now), utc_day(now)[0]
        with self._lock:
            if len(self._tat) >= self.MAX_KEYS:
                self._tat = {k: v for k, v in self._tat.items() if v > now_us}
                self._days = {k: v for k, v in self._days.items() if k[2] == day}
            tat = max(self._tat.get((account_id, bucket), 0), now_us)
            if tat + t - now_us > window:
                return False
            if per_day is not None and self._days.get((account_id, bucket, day), 0) >= per_day:
                return False
            self._tat[(account_id, bucket)] = tat + t
            if per_day is not None:
                self._days[(account_id, bucket, day)] = self._days.get((account_id, bucket, day), 0) + 1
            return True


class PgRateLimiter:
    def __init__(self, limiter: InProcessRateLimiter, scope: Scope):
        self._l, self.scope = limiter, scope

    def take(self, account_id: str, bucket: str, per_minute: int, per_day: int | None = None) -> bool:
        return self._l.take(self.scope, account_id, bucket, per_minute, per_day)


# Generic scope wrapper for the other legacy classes -----------------------------------------------------------------
Rule = Callable[[Scope, dict], None]


def _tenant(arg: str) -> Rule:
    return lambda scope, a: require_tenant(scope, str(a[arg]), system=True)


def _system(scope: Scope, _a: dict) -> None:
    require_system(scope)


class Scoped:
    """Exposes only the methods named in `rules`; each call is checked by its rule (given the bound arguments) first.
    Provisional rules for ports whose item implementations land later (Tasks 29-32 may tighten them)."""

    def __init__(self, target, scope: Scope, rules: dict[str, Rule]):
        self._t, self._scope, self._rules = target, scope, rules

    def __getattr__(self, name: str):
        if name not in self._rules:
            raise AttributeError(name)
        fn, rule = getattr(self._t, name), self._rules[name]
        sig = inspect.signature(fn)

        def call(*args, **kwargs):
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            rule(self._scope, bound.arguments)
            return fn(*args, **kwargs)

        return call


def _bare_uuid(v: str) -> bool:
    """Only the canonical hyphenated form (any case): uuid.UUID() also takes `urn:uuid:`, braces and bare hex, some of
    which Postgres's uuid cast rejects, so they would reach SQL and fail there."""
    try:
        return str(uuid.UUID(v)) == v.lower()
    except (ValueError, AttributeError, TypeError):
        return False


def _ledger(method: str) -> Rule:
    """store.scopes.check_ledger_call, as the item ledger applies it (ids that could reach another key are refused)."""
    if method in LEDGER_SYSTEM_METHODS:
        return lambda scope, a: check_ledger_call(scope, method)
    def rule(scope, a):
        ids = [as_id(a[k]) for k in ("account_id", "job_id", "old_job_id", "new_job_id") if k in a]
        check_ledger_call(scope, method, *ids)
        for i in ids:  # Postgres keys are uuids: any other id cannot be this person's (404, never a SQL cast error)
            if not _bare_uuid(i):
                raise ScopeViolation("outside the bound scope")
    return rule


LEDGER_RULES: dict[str, Rule] = {m: _ledger(m) for m in (*LEDGER_PERSON_METHODS, *LEDGER_SYSTEM_METHODS)
                                 if m != "reserve_ops"}
QUEUE_RULES: dict[str, Rule] = {
    **{m: _tenant("tenant_id") for m in ("enqueue", "find", "claim_specific", "heartbeat", "complete", "fail", "get",
                                         "list", "event", "events")},
    **{m: _system for m in ("claim", "reap", "live_ids")},
}


class PgLedger(Scoped):
    """UsageLedger over Ledger (scope rules as LEDGER_RULES). The settles also take the item backend's `email_key`
    (the key stored on the job, Ruling 23) and ignore it: the SQL functions find the reservation by job id, so they
    never depended on the live profile. reserve / transfer take the item backend's `tenant_id` (the job's, which the
    item reaper ConditionChecks; Ruling 25) and ignore it: usage_reap has no job check of its own, so on Postgres the
    caller's `keep` (Service.reap_usage passes the queue's live_ids) is what protects jobs in flight. As the item ledger does, request_more / grant / decline write their own audit
    event (actions usage.request / usage.grant / usage.decline, detail account_id + granted_qty), so callers never
    audit them a second time (Ruling 26)."""

    def __init__(self, ledger: Ledger, scope: Scope, audit: Callable | None = None):
        super().__init__(ledger, scope, LEDGER_RULES)
        self._audit = audit or (lambda *a, **k: None)

    def reserve(self, account_id, job_id, now=None, *, tenant_id=None) -> None:
        return self.__getattr__("reserve")(account_id, job_id, now)

    def transfer(self, account_id, old_job_id, new_job_id, reason, now=None, *, tenant_id=None) -> None:
        return self.__getattr__("transfer")(account_id, old_job_id, new_job_id, reason, now)

    def consume(self, account_id, job_id, now=None, *, email_key=None) -> bool:
        return self.__getattr__("consume")(account_id, job_id, now)

    def release(self, account_id, job_id, reason, *, email_key=None) -> None:
        return self.__getattr__("release")(account_id, job_id, reason)

    def mark_awaiting(self, account_id, job_id, *, email_key=None) -> None:
        return self.__getattr__("mark_awaiting")(account_id, job_id)

    def is_overage(self, account_id, job_id, *, email_key=None) -> bool:
        return self.__getattr__("is_overage")(account_id, job_id)

    def request_more(self, account_id, message) -> str:
        rid = self.__getattr__("request_more")(account_id, message)
        aid = str(account_id)
        self._audit(None, f"account:{aid}", "usage.request", rid, {"account_id": aid}, account_id=aid)
        return rid

    def _pending_requester(self, rid: str) -> str | None:
        """The person who filed pending request `rid` (read before deciding it, as the legacy route did)."""
        try:
            uuid.UUID(rid)
        except ValueError:
            return None
        with self._t.db.system() as c:
            r = c.execute(text("SELECT account_id FROM usage_request_list('pending') WHERE id = CAST(:r AS uuid)"),
                          {"r": rid}).first()
        return str(r[0]) if r else None

    def grant(self, request_id, qty, admin, now=None) -> None:
        rid = str(request_id)
        aid = self._pending_requester(rid) if isinstance(self._scope, SystemScope) else None
        self.__getattr__("grant")(request_id, qty, admin, now)
        self._audit(None, admin, "usage.grant", rid, {"account_id": aid, "granted_qty": qty}, account_id=aid)

    def decline(self, request_id, admin) -> None:
        rid = str(request_id)
        aid = self._pending_requester(rid) if isinstance(self._scope, SystemScope) else None
        self.__getattr__("decline")(request_id, admin)
        self._audit(None, admin, "usage.decline", rid, {"account_id": aid, "granted_qty": 0}, account_id=aid)


class PgJobQueue(Scoped):
    """JobQueue over Queue (scope rules as QUEUE_RULES) plus what the item queue does in its enqueue transaction, here
    in today's Service.submit order: refuse a frozen organisation, and given a person reserve their use against the
    job id first (released again when the job is not created). The person must be the scope's (or system's), as the
    ledger requires. `claim_specific` claims one queued, due job under the tenant's max_concurrency (serialised with
    claim_job by its advisory lock); `reconcile_running` has nothing to compare (no stored counter)."""

    def __init__(self, queue: Queue, ledger: Ledger, accounts: AccountStore, scope: Scope):
        super().__init__(queue, scope, QUEUE_RULES)
        self._q, self._ledger, self._accounts, self._db = queue, ledger, accounts, queue.db

    def enqueue(self, tenant_id, project_id, idempotency_key, params=None, max_attempts=3, job_id=None, account_id=None):
        require_tenant(self._scope, str(tenant_id), system=True)
        if account_id is not None:
            require_person(self._scope, str(account_id), system=True)
        existing = self._q.find(tenant_id, idempotency_key)
        if existing:
            return existing, False
        if self._accounts.is_frozen(str(tenant_id)):
            raise Forbidden("organisation is frozen")
        if account_id is None:
            return self._q.enqueue(tenant_id, project_id, idempotency_key, params, max_attempts, job_id)
        aid, jid = str(account_id), str(job_id or uuid.uuid4())
        self._ledger.reserve(aid, jid)
        try:
            out = self._q.enqueue(tenant_id, project_id, idempotency_key, params, max_attempts, jid, aid)
        except Exception:
            self._ledger.release(aid, jid, "enqueue_failed")
            raise
        if not out[1]:
            self._ledger.release(aid, jid, "duplicate")
        return out

    def claim_specific(self, tenant_id, job_id, owner, lease_seconds=300) -> dict | None:
        require_tenant(self._scope, str(tenant_id), system=True)
        with self._db.tenant(tenant_id) as c:
            c.execute(text("SELECT pg_advisory_xact_lock(727002)"))  # claim_job's lock: the cap cannot be raced
            r = c.execute(text(
                "UPDATE jobs SET status='running', attempts=attempts+1, locked_by=:o, "
                "locked_until=now()+make_interval(secs=>:l), updated_at=now() "
                "WHERE id=CAST(:j AS uuid) AND status='queued' AND run_after<=now() "
                "AND (SELECT count(*) FROM jobs r WHERE r.status='running' AND r.locked_until > now()) "
                "< (SELECT max_concurrency FROM tenants WHERE id=CAST(:t AS uuid)) RETURNING *"),
                {"o": owner, "l": lease_seconds, "j": str(job_id), "t": str(tenant_id)}).first()
            return dict(r._mapping) if r else None

    def reconcile_running(self, tenant_id) -> tuple[int, int]:
        require_tenant(self._scope, str(tenant_id), system=True)
        with self._db.tenant(tenant_id) as c:
            n = c.execute(text("SELECT count(*) FROM jobs WHERE status='running'")).scalar()
        return n, n


APPROVAL_DECISIONS = ("approved", "rejected")


class PgApprovalRepo:
    """ApprovalRepo over the approvals table (the SQL Service runs today), tenant-scoped (or system)."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    def _t(self, tenant_id):
        require_tenant(self.scope, str(tenant_id), system=True)

    def insert(self, tenant_id, job_id, kind, requested_by) -> bool:
        self._t(tenant_id)
        with self._db.tenant(tenant_id) as c:
            return c.execute(text("INSERT INTO approvals(tenant_id,job_id,kind,requested_by) VALUES (:t,:j,:k,:r) "
                                  "ON CONFLICT (job_id,kind) DO NOTHING RETURNING id"),
                             {"t": str(tenant_id), "j": str(job_id), "k": kind, "r": requested_by}).first() is not None

    def decide(self, tenant_id, job_id, kind, status, actor, note) -> bool:
        self._t(tenant_id)
        if status not in APPROVAL_DECISIONS:
            raise ValueError(f"status must be one of {APPROVAL_DECISIONS}")
        with self._db.tenant(tenant_id) as c:
            return c.execute(text("UPDATE approvals SET status=:s, decided_by=:a, decided_at=now(), note=:n "
                                  "WHERE job_id=CAST(:j AS uuid) AND kind=:k AND status='pending'"),
                             {"s": status, "a": actor, "n": note, "j": str(job_id), "k": kind}).rowcount == 1

    def reopen(self, tenant_id, job_id, kind) -> bool:
        self._t(tenant_id)
        with self._db.tenant(tenant_id) as c:
            return c.execute(text("UPDATE approvals SET status='pending', decided_by=NULL, decided_at=NULL "
                                  "WHERE job_id=CAST(:j AS uuid) AND kind=:k AND status='approved'"),
                             {"j": str(job_id), "k": kind}).rowcount == 1

    def list(self, tenant_id, status) -> list[dict]:
        self._t(tenant_id)
        with self._db.tenant(tenant_id) as c:
            return [dict(r._mapping) for r in c.execute(
                text("SELECT * FROM approvals WHERE status=:s ORDER BY created_at DESC"), {"s": status})]

    def get(self, tenant_id, job_id, kind) -> dict | None:
        self._t(tenant_id)
        with self._db.tenant(tenant_id) as c:
            r = c.execute(text("SELECT * FROM approvals WHERE job_id=CAST(:j AS uuid) AND kind=:k"),
                          {"j": str(job_id), "k": kind}).first()
            return dict(r._mapping) if r else None


class PgPlanRepo:
    """PlanRepo over the plans / account_plans tables (migrations 0004/0005). Postgres keeps no plan versions: the
    ledger serialises on its advisory lock instead, so account_plan reports version 0. seed_plans writes nothing:
    the migrations seed the catalog (the entries are still validated, so a bad catalog fails alike everywhere)."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    _SELECT = "SELECT code, name, included_uses, repo_limit, seat_limit, overage_mode, price_note, features FROM plans"

    def _row(self, r) -> dict:
        return dict(zip(("code", "name", "included_uses", "repo_limit", "seat_limit", "overage_mode", "price_note",
                         "features"), r))

    def get(self, code: str) -> dict | None:
        check_plan_call(self.scope, "get", code)
        with self._db.system() as c:
            r = c.execute(text(self._SELECT + " WHERE code = :c"), {"c": code}).first()
        return self._row(r) if r else None

    def list(self) -> list[dict]:
        check_plan_call(self.scope, "list")
        with self._db.system() as c:
            return [self._row(r) for r in c.execute(text(self._SELECT + " ORDER BY included_uses, code"))]

    def account_plan(self, account_id: str) -> tuple[str, int]:
        aid = str(account_id)
        check_plan_call(self.scope, "account_plan", aid)
        with self._db.account(aid) as c:
            code = c.execute(text("SELECT plan_code FROM account_plans WHERE account_id = :a"), {"a": aid}).scalar()
        return (code or FREE_PLAN, 0)

    def seed_plans(self, items=tuple(PLANS)) -> int:
        check_plan_call(self.scope, "seed_plans")
        for p in items:
            validate_plan(p)
        return 0


class PgBillingRepo:
    """BillingRepo over the migration 0007/0008 SECURITY DEFINER functions (the SQL BillingService runs today). The
    whole apply runs in one database transaction under billing_subscription_lock, exactly as BillingService._process
    does; the inbox's timestamps are the database's now() (received_at / at are not passed through)."""

    def __init__(self, db, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self._db, self.scope = db, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def get_customer(self, account_id: str) -> str | None:
        aid = str(account_id)
        check_billing_call(self.scope, "get_customer", aid)
        with self._db.account(aid) as c:
            return c.execute(text("SELECT provider_customer_id FROM billing_customers WHERE account_id = :a"),
                             {"a": aid}).scalar()

    def subscription(self, account_id: str) -> dict | None:
        aid = str(account_id)
        check_billing_call(self.scope, "subscription", aid)
        with self._db.account(aid) as c:
            r = c.execute(text("SELECT plan_code, status, current_period_end, grace_until FROM subscriptions "
                               "WHERE account_id = :a"), {"a": aid}).mappings().first()
        return dict(r) if r else None

    def put_customer(self, account_id: str, provider: str, provider_customer_id: str) -> None:
        aid = str(account_id)
        check_billing_call(self.scope, "put_customer", aid, provider)
        if not isinstance(provider_customer_id, str) or not provider_customer_id:
            raise ValueError("provider customer id required")
        with self._db.system() as c:
            c.execute(text("SELECT billing_upsert_customer(CAST(:a AS uuid), :p, :c)"),
                      {"a": aid, "p": provider, "c": provider_customer_id})

    def record_event(self, provider: str, event_id: str, payload: dict, received_at: dt.datetime) -> bool:
        check_billing_call(self.scope, "record_event", provider, event_id)
        with self._db.system() as c:
            return bool(c.execute(text("SELECT billing_record_event(:p, :e, CAST(:d AS jsonb))"),
                                  {"p": provider, "e": event_id, "d": json.dumps(payload)}).scalar())

    def mark_processed(self, provider: str, event_id: str, at: dt.datetime) -> None:
        check_billing_call(self.scope, "mark_processed", provider, event_id)
        with self._db.system() as c:
            c.execute(text("SELECT billing_mark_event_processed(:p, :e)"), {"p": provider, "e": event_id})

    def apply_subscription(self, account_id: str, provider: str, event_id: str, event_ts: dt.datetime,
                           plan_code: str | None, status: str, period_end: dt.datetime | None,
                           effective_plan: Callable[[dict], str], *, grace: dt.timedelta = GRACE) -> str:
        from sqlalchemy.exc import DBAPIError
        aid = str(account_id)
        validate_subscription_args(event_id, event_ts, plan_code, status)
        if period_end is not None and (period_end.tzinfo is None or period_end.utcoffset() is None):
            raise ValueError("period end must be timezone-aware")
        check_billing_call(self.scope, "apply_subscription", aid, provider, event_id)
        try:
            with self._db.system() as c:
                row = c.execute(text("SELECT * FROM billing_subscription_lock(CAST(:a AS uuid))"),
                                {"a": aid}).mappings().first()
                cur = dict(row) if row else None
                merged = merge_subscription(cur, event_ts, plan_code, status, period_end, grace)
                eff = checked_effective(merged, effective_plan)
                applied = c.execute(text(
                    "SELECT billing_apply_subscription(CAST(:a AS uuid), :p, :s, :pe, NULL, :ts, :eid, :g)"),
                    {"a": aid, "p": merged["plan_code"], "s": status, "pe": merged["current_period_end"],
                     "ts": event_ts, "eid": event_id, "g": merged["grace_until"]}).scalar()
                if applied:
                    c.execute(text("SELECT billing_set_plan(CAST(:a AS uuid), :p)"), {"a": aid, "p": eff})
                c.execute(text("SELECT billing_mark_event_processed(:p, :e)"), {"p": provider, "e": event_id})
        except DBAPIError as e:
            if getattr(getattr(e, "orig", None), "sqlstate", None) in ("23503", "22P02"):  # foreign key / not a uuid
                raise UnknownAccountOrPlan(f"unknown account or plan {plan_code!r}") from None
            raise
        if applied:
            return "applied"
        return "duplicate" if cur and cur["last_event_id"] == event_id else "stale"

    def expire(self, now: dt.datetime, *, on_expired: Callable[[str], None] | None = None) -> int:
        check_billing_call(self.scope, "expire")
        with self._db.system() as c:
            ids = [str(r[0]) for r in c.execute(text("SELECT billing_expire(:n)"), {"n": now})]
        for aid in ids:
            if on_expired is not None:
                on_expired(aid)
        return len(ids)

    def record_invoice(self, account_id: str, invoice: dict) -> None:
        """billing_record_invoice silently skips another account's invoice id; the port refuses it, so the row is
        looked up afterwards in the person's own scope (RLS) and its absence raises ScopeViolation."""
        aid = str(account_id)
        inv_id = invoice.get("provider_invoice_id")
        check_billing_call(self.scope, "record_invoice", aid, inv_id)
        with self._db.system() as c:
            c.execute(text("SELECT billing_record_invoice(CAST(:a AS uuid), :i, :m, :c, :s, :u)"),
                      {"a": aid, "i": inv_id, "m": invoice["amount_minor"], "c": invoice["currency"],
                       "s": invoice["status"], "u": invoice.get("url")})
        with self._db.account(aid) as c:
            mine = c.execute(text("SELECT 1 FROM invoices WHERE provider_invoice_id = :i"), {"i": inv_id}).first()
        if mine is None:
            raise ScopeViolation("invoice belongs to another account")

    def usage_report(self, idempotency_key: str, account_id: str, qty: int) -> bool:
        aid = str(account_id)
        check_billing_call(self.scope, "usage_report", idempotency_key, aid)
        if isinstance(qty, bool) or not isinstance(qty, int) or qty <= 0:
            raise ValueError("qty must be a positive int")
        with self._db.system() as c:
            return bool(c.execute(text("SELECT billing_usage_report(:k, CAST(:a AS uuid), :q)"),
                                  {"k": idempotency_key, "a": aid, "q": qty}).scalar())


class PgAuditLog:
    """AuditLog over today's `audit_append` / `audit_verify`: one global chain, so every chain argument maps to it
    (scope still checked per chain, as on items). `append` returns the global row id; `verify` checks the whole log."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    def append(self, chain, tenant_id, actor, action, resource=None, detail=None) -> int:
        check_chain_call(self.scope, chain)
        check_append_args(chain, tenant_id)
        return self._db.audit(tenant_id, actor, action, resource, detail)

    def verify(self, chain) -> int:
        check_chain_call(self.scope, chain)
        return self._db.audit_verify()

    def chains(self) -> list[str]:
        require_system(self.scope)
        return [SYSTEM_CHAIN]

    def entries(self, chain, *, after: int = 0, limit: int = 100) -> list[dict]:
        """A tenant's rows of the global log (`seq` is the global id, so seqs have gaps). Person and system events
        carry no tenant on Postgres and cannot be listed per chain."""
        check_chain_call(self.scope, chain)
        if not chain.startswith("T#"):
            raise Unsupported("Postgres keeps one global audit chain: only T#<tenant> can be listed")
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise ValueError("after must be a non-negative int")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 0 < limit <= 1000:
            raise ValueError("limit must be in 1..1000")
        with self._db.tenant(chain[2:]) as c:  # RLS: a tenant's rows are visible only in its tenant session
            rows = c.execute(text("SELECT id, tenant_id, actor, action, resource, detail, prev_hash, hash, ts "
                                  "FROM audit_log WHERE tenant_id = CAST(:t AS uuid) AND id > :a ORDER BY id LIMIT :n"),
                             {"t": chain[2:], "a": after, "n": limit})
            return [{"seq": r.id, "tenant_id": str(r.tenant_id), "actor": r.actor, "action": r.action,
                     "resource": r.resource, "detail": r.detail, "prev_hash": r.prev_hash, "hash": r.hash,
                     "ts": r.ts.isoformat()} for r in rows]

    def head(self, chain) -> tuple[int, str]:
        raise Unsupported("Postgres keeps one global audit chain with no per-chain head")


def _row(r) -> dict:
    """A row with its uuid columns as strings (the item backend's ids are strings)."""
    return {k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in dict(r._mapping).items()}


class PgTenantRepo:
    """TenantRepo over Database.create_tenant / list_tenants() and the tenants table (RLS tenant_self)."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    def create_tenant(self, name: str, max_concurrency: int = 2) -> str:
        check_tenant_call(self.scope, "create_tenant")
        return self._db.create_tenant(name, max_concurrency)

    def list_tenants(self):
        check_tenant_call(self.scope, "list_tenants")
        return [{k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in r.items()} for r in self._db.list_tenants()]

    def meta(self, tenant_id) -> dict | None:
        check_tenant_call(self.scope, "meta", as_id(tenant_id))
        with self._db.tenant(tenant_id) as c:
            r = c.execute(text("SELECT * FROM tenants WHERE id = CAST(:t AS uuid)"), {"t": str(tenant_id)}).first()
            return _row(r) if r else None


class PgProjectRepo:
    """ProjectRepo over Database.add_project / projects and Service._project's SQL. Postgres has no mode column yet
    (old plan Task 18), so update_settings validates and then raises Unsupported."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    def add_project(self, tenant_id, name, repo, local_path=None, params=None, scm="github") -> str:
        check_tenant_data_call(self.scope, as_id(tenant_id), repo)
        return self._db.add_project(tenant_id, name, repo, local_path, params, scm)

    def projects(self, tenant_id):
        check_tenant_data_call(self.scope, as_id(tenant_id))
        return [{k: (str(v) if isinstance(v, uuid.UUID) else v) for k, v in r.items()} for r in self._db.projects(tenant_id)]

    def _one(self, tenant_id, where: str, **p) -> dict | None:
        with self._db.tenant(tenant_id) as c:
            r = c.execute(text(f"SELECT * FROM projects WHERE {where}"), p).first()  # nosec B608
            return _row(r) if r else None

    def get(self, tenant_id, project_id):
        check_tenant_data_call(self.scope, as_id(tenant_id), as_id(project_id))
        try:
            uuid.UUID(str(project_id))
        except ValueError:
            return None
        return self._one(tenant_id, "id = CAST(:i AS uuid)", i=str(project_id))

    def by_repo(self, tenant_id, repo):
        check_tenant_data_call(self.scope, as_id(tenant_id), repo)
        return self._one(tenant_id, "repo = :r", r=repo)

    def delete(self, tenant_id, project_id) -> bool:
        """Disconnect. jobs reference projects by foreign key (no cascade), so a project with job history cannot be
        removed on Postgres: that raises Unsupported (the item backends keep job history and delete)."""
        check_tenant_data_call(self.scope, as_id(tenant_id), as_id(project_id))
        if self.get(tenant_id, project_id) is None:
            return False
        with self._db.tenant(tenant_id) as c:
            if c.execute(text("SELECT 1 FROM jobs WHERE project_id = CAST(:i AS uuid) LIMIT 1"), {"i": str(project_id)}).first():
                raise Unsupported("this repository has fix jobs; Postgres keeps them, so it cannot be disconnected")
            c.execute(text("DELETE FROM findings WHERE project_id = CAST(:i AS uuid)"), {"i": str(project_id)})
            return c.execute(text("DELETE FROM projects WHERE id = CAST(:i AS uuid)"), {"i": str(project_id)}).rowcount > 0

    def update_settings(self, tenant_id, project_id, mode: str, generate_tests: bool) -> None:
        check_tenant_data_call(self.scope, as_id(tenant_id), as_id(project_id))
        validate_settings(mode, generate_tests)
        raise Unsupported("projects have no mode column on Postgres")


class PgFindingRepo:
    """FindingRepo over the findings table (find_affected's upsert). No severity column and no inventory on Postgres:
    list is newest first, and severity_min / upsert_inventory raise Unsupported."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    def upsert(self, tenant_id, project_id, finding: dict) -> None:
        f = finding
        check_tenant_data_call(self.scope, as_id(tenant_id), as_id(project_id), f.get("package"), f.get("version"),
                               f.get("advisory"))
        if self._db_project(tenant_id, project_id) is None:
            raise LookupError("project not found")
        with self._db.tenant(tenant_id) as c:
            c.execute(text("INSERT INTO findings(tenant_id,project_id,package,version,advisory,fix_state,fixed_versions,"
                           "kev,epss,summary) VALUES (:t,:p,:pk,:v,:a,:fs,CAST(:fv AS jsonb),:k,:e,:s) "
                           "ON CONFLICT (project_id,package,version,advisory) DO UPDATE SET kev=EXCLUDED.kev, "
                           "epss=EXCLUDED.epss"),
                      {"t": str(tenant_id), "p": str(project_id), "pk": f["package"], "v": f["version"],
                       "a": f["advisory"], "fs": f["fix_state"], "fv": json.dumps(f.get("fixed_versions") or []),
                       "k": bool(f.get("kev", False)), "e": float(f.get("epss") or 0), "s": f.get("summary")})

    def _db_project(self, tenant_id, project_id):
        try:
            uuid.UUID(str(project_id))
        except ValueError:
            return None
        with self._db.tenant(tenant_id) as c:
            return c.execute(text("SELECT 1 FROM projects WHERE id = CAST(:i AS uuid)"), {"i": str(project_id)}).first()

    def list(self, tenant_id, project_id=None, severity_min=None, limit=100, cursor=None):
        check_tenant_data_call(self.scope, as_id(tenant_id), *([] if project_id is None else [as_id(project_id)]))
        if severity_min is not None:
            raise Unsupported("findings have no severity column on Postgres")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")
        try:
            offset = int(cursor or 0)
        except ValueError:
            offset = -1
        if offset < 0:
            raise ScopeViolation("outside the bound scope")
        if project_id is not None and self._db_project(tenant_id, project_id) is None:
            return [], None
        sql = ("SELECT * FROM findings ORDER BY created_at DESC, id LIMIT :n OFFSET :o" if project_id is None else
               "SELECT * FROM findings WHERE project_id = CAST(:p AS uuid) ORDER BY created_at DESC, id LIMIT :n OFFSET :o")
        with self._db.tenant(tenant_id) as c:
            rows = [_row(r) for r in c.execute(text(sql), {"p": str(project_id), "n": limit + 1, "o": offset})]
        nxt = str(offset + limit) if len(rows) > limit else None
        return rows[:limit], nxt

    def upsert_inventory(self, tenant_id, project_id, eco, name, version) -> None:
        check_tenant_data_call(self.scope, as_id(tenant_id), as_id(project_id), eco, name)
        raise Unsupported("no dependency inventory on Postgres")


class PgSyncRunRepo:
    """SyncRunRepo over sync_runs (Service.record_sync_run / db_last_sync / data_status SQL), system only. The
    `sync.<status>` audit event stays with Service, as today."""

    def __init__(self, db, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self._db, self.scope, self.clock = db, scope, clock

    def record(self, source, status, stats, error):
        check_sync_call(self.scope, source)
        if status not in ("ok", "failed"):
            raise ValueError("status must be ok or failed")
        with self._db.system() as c:
            c.execute(text("INSERT INTO sync_runs(source,status,stats,error,finished_at) "
                           "VALUES (:s,:st,CAST(:x AS jsonb),:e,coalesce(:f, now()))"),
                      {"s": source, "st": status, "x": json.dumps(stats or {}, default=str), "e": error,
                       "f": self.clock() if self.clock else None})

    def last(self):
        check_sync_call(self.scope)
        with self._db.system() as c:
            return c.execute(text("SELECT max(finished_at) FROM sync_runs")).scalar()

    def status(self, max_hours: float = 48.0) -> dict:
        from remediation.sync.state import staleness
        check_sync_call(self.scope)
        with self._db.system() as c:
            rows = c.execute(text("SELECT source, max(finished_at) FILTER (WHERE status='ok'), "
                                  "max(finished_at) FILTER (WHERE status='failed') FROM sync_runs GROUP BY source")).all()
        src = {r[0]: {**staleness(r[1].isoformat() if r[1] else None, max_hours),
                      "last_failure": r[2].isoformat() if r[2] else None} for r in rows}
        return {"configured": bool(src), "stale": (not src) or any(v["stale"] for v in src.values()), "sources": src,
                "max_age_hours": max_hours}


class PgWebhookDeliveryRepo:
    """WebhookDeliveryRepo over webhook_deliveries (the API's GitHub dedupe insert)."""

    def __init__(self, db, scope: Scope):
        self._db, self.scope = db, scope

    def first_seen(self, tenant_id, delivery_id) -> bool:
        check_tenant_data_call(self.scope, as_id(tenant_id), as_id(delivery_id))
        with self._db.tenant(tenant_id) as c:
            return c.execute(text("INSERT INTO webhook_deliveries(tenant_id,delivery_id) VALUES (:t,:d) "
                                  "ON CONFLICT DO NOTHING"), {"t": str(tenant_id), "d": str(delivery_id)}).rowcount == 1


class PgAuditSink:
    """The flat audit callable of the Postgres backend, in AuditSink's shape (`tenant_id, actor, action, resource=None,
    detail=None, *, account_id=None, chain=None`). Postgres keeps one global chain, so `account_id` / `chain` (which
    pick the per-person chain on items) are accepted and ignored."""

    def __init__(self, db):
        self._db = db

    def __call__(self, tenant_id, actor, action, resource=None, detail=None, *, account_id=None, chain=None) -> int:
        return self._db.audit(tenant_id, actor, action, resource, detail)


class PostgresStore:
    def __init__(self, db, salt: bytes, clock: Callable[[], dt.datetime] | None = None,
                 session_ttl: int = DEFAULT_TTL_SECONDS, backoff_base: int | None = None):
        self.db, self.salt, self.clock = db, salt, clock
        self.audit = PgAuditSink(db)
        self._accounts = AccountStore(db, salt, clock)
        self._sessions = SessionStore(db, session_ttl, clock=clock)
        self._ledger = Ledger(db, salt)
        self._queue = Queue(db) if backoff_base is None else Queue(db, backoff_base=backoff_base)
        self._limiter = InProcessRateLimiter(clock)
        self._pats = PatStore(db)

    def bind(self, scope: Scope) -> Repos:
        return Repos(
            scope=scope,
            backend="postgres",
            accounts=PgAccountRepo(self._accounts, scope),
            sessions=PgSessionRepo(self._sessions, scope),
            rate_limits=PgRateLimiter(self._limiter, scope),
            ledger=PgLedger(self._ledger, scope, self.audit),
            jobs=PgJobQueue(self._queue, self._ledger, self._accounts, scope),
            approvals=PgApprovalRepo(self.db, scope),
            plans=PgPlanRepo(self.db, scope),
            billing=PgBillingRepo(self.db, scope, self.clock),
            audit=PgAuditLog(self.db, scope),
            tenants=PgTenantRepo(self.db, scope),
            projects=PgProjectRepo(self.db, scope),
            findings=PgFindingRepo(self.db, scope),
            sync_runs=PgSyncRunRepo(self.db, scope, self.clock),
            webhook_deliveries=PgWebhookDeliveryRepo(self.db, scope),
            pats=PgPatRepo(self._pats, scope),
        )

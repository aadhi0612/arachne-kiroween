"""Transitional Postgres backend (spec 7.1-7.2): today's classes (AccountStore, SessionStore, Ledger, Queue) behind the
ports, each wrapped so that it refuses calls outside the bound scope with ScopeViolation. RLS still applies underneath;
the wrapper adds the same scope rules the item backend enforces, so both behave alike. Retired by Task 67."""
from __future__ import annotations

import datetime as dt
import inspect
from collections.abc import Callable

from sqlalchemy import text

from remediation.accounts.sessions import SessionStore
from remediation.accounts.store import Account, AccountError, AccountStore
from remediation.metering.ledger import Ledger
from remediation.queue import Queue
from remediation.store.factory import Repos
from remediation.store.scopes import Scope, check_account_call, require_person, require_preauth, require_system, require_tenant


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


# Generic scope wrapper for the other legacy classes -----------------------------------------------------------------
Rule = Callable[[Scope, dict], None]


def _person(arg: str) -> Rule:
    return lambda scope, a: require_person(scope, str(a[arg]), system=True)


def _tenant(arg: str) -> Rule:
    return lambda scope, a: require_tenant(scope, str(a[arg]), system=True)


def _preauth(scope: Scope, _a: dict) -> None:
    require_preauth(scope)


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


SESSION_RULES: dict[str, Rule] = {
    "create": _person("account_id"), "memberships": _person("account_id"), "principal": _person("account_id"),
    "lookup": _preauth, "revoke": _preauth,
}
LEDGER_RULES: dict[str, Rule] = {
    **{m: _person("account_id") for m in ("keys_for", "reserve", "transfer", "consume", "is_overage", "release",
                                          "mark_awaiting", "status", "request_more")},
    **{m: _system for m in ("reap", "list_requests", "grant", "decline")},
}
QUEUE_RULES: dict[str, Rule] = {
    **{m: _tenant("tenant_id") for m in ("enqueue", "find", "claim_specific", "heartbeat", "complete", "fail", "get",
                                         "list", "event", "events")},
    **{m: _system for m in ("claim", "reap", "live_ids")},
}


class PostgresStore:
    def __init__(self, db, salt: bytes, clock: Callable[[], dt.datetime] | None = None):
        self.db, self.salt, self.clock = db, salt, clock
        self._accounts = AccountStore(db, salt, clock)
        self._sessions = SessionStore(db, clock=clock)
        self._ledger = Ledger(db, salt)
        self._queue = Queue(db)

    def bind(self, scope: Scope) -> Repos:
        return Repos(
            scope=scope,
            backend="postgres",
            accounts=PgAccountRepo(self._accounts, scope),
            sessions=Scoped(self._sessions, scope, SESSION_RULES),
            ledger=Scoped(self._ledger, scope, LEDGER_RULES),
            jobs=Scoped(self._queue, scope, QUEUE_RULES),
        )

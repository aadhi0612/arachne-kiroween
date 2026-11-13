"""Thin client over the usage_* SQL functions (migration 0004): the Postgres implementation of the UsageLedger port
(wrapped by store.postgres.PgLedger). Callers go through `store.bind(scope).ledger`; Service still holds this class
directly until Task 39.

The allowance keys are derived in exactly one place (`Ledger.keys_for`) from the account row, never taken from
callers. Person-scoped calls run under db.account(); the reaper and grants run in system scope.
"""
from __future__ import annotations
import datetime as dt
import logging
from dataclasses import dataclass
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from ..accounts.identity import identity_key_hash
from .. import obs

LOG = logging.getLogger("remediation.metering")


class QuotaExhausted(Exception):
    def __init__(self, resets_at: dt.datetime):
        super().__init__(f"monthly allowance used up; resets at {resets_at.isoformat()}")
        self.resets_at = resets_at


class _Rollback(Exception):
    """Internal: abort a transaction without an error of its own."""


class JobAlreadySettled(Exception):
    """The job id was already reserved and settled (or belongs to another person)."""


@dataclass(frozen=True)
class UsageStatus:
    allowance: int
    consumed: int
    reserved: int
    remaining: int
    resets_at: dt.datetime
    plan: str

    def to_dict(self) -> dict:
        return {"allowance": self.allowance, "consumed": self.consumed, "reserved": self.reserved,
                "remaining": self.remaining, "resets_at": self.resets_at.isoformat(), "plan": self.plan}


class RequestPending(Exception):
    """The person already has a pending "request more uses"."""


class NoPendingRequest(LookupError):
    """The usage request does not exist or was already decided."""


def _now(now):
    return now or dt.datetime.now(dt.timezone.utc)


class Ledger:
    def __init__(self, db, salt: bytes):
        self.db, self.salt = db, salt

    def keys_for(self, account_id) -> tuple[str, str]:
        """(email_key, identity_key) for this account: the only place keys are computed."""
        aid = str(account_id)
        with self.db.account(aid) as c:
            row = c.execute(text("SELECT email_norm, deleted_at FROM accounts WHERE id = :a"), {"a": aid}).first()
            # identities carries no timestamp, so "earliest" is not available; (provider, subject) order is the
            # deterministic stand-in (heap order would shift after UPDATE/vacuum). email_key binds the person anyway.
            ident = c.execute(text("SELECT provider, subject FROM identities WHERE account_id = :a "
                                   "ORDER BY provider, subject LIMIT 1"), {"a": aid}).first()
        if row is None or row.deleted_at is not None:
            raise LookupError("account not found")
        email_norm = row.email_norm
        email_key = identity_key_hash("email", "", email_norm, self.salt)
        if ident:
            return email_key, identity_key_hash(ident[0], ident[1], "", self.salt)
        return email_key, identity_key_hash("account", "", aid, self.salt)

    def reserve(self, account_id, job_id, now=None) -> None:
        ek, ik = self.keys_for(account_id)
        now = _now(now)
        try:
            with self.db.account(account_id) as c:
                r = c.execute(text("SELECT usage_reserve(:a, :ek, :ik, :j, :n)"),
                              {"a": str(account_id), "ek": ek, "ik": ik, "j": str(job_id), "n": now}).scalar()
        except DBAPIError as e:
            if "job already reserved" in str(e.orig):
                raise JobAlreadySettled(str(job_id)) from e
            raise
        if r == "quota_exhausted":
            obs.USAGE_RESERVATIONS.labels("exhausted").inc()
            raise QuotaExhausted(self.status(account_id, now).resets_at)
        obs.USAGE_RESERVATIONS.labels("ok").inc()

    def transfer(self, account_id, old_job_id, new_job_id, reason, now=None) -> None:
        """Move a held use from one job to another in ONE transaction: release(old) then reserve(new). The person's
        advisory lock is transaction-scoped, so a concurrent reserve by the same person waits until this commits and
        can never take the freed slot. On quota_exhausted the whole transaction rolls back (old stays reserved)."""
        ek, ik = self.keys_for(account_id)
        now = _now(now)
        try:
            with self.db.account(account_id) as c:
                c.execute(text("SELECT usage_release(:a, :j, :r)"), {"a": str(account_id), "j": str(old_job_id), "r": reason})
                r = c.execute(text("SELECT usage_reserve(:a, :ek, :ik, :j, :n)"),
                              {"a": str(account_id), "ek": ek, "ik": ik, "j": str(new_job_id), "n": now}).scalar()
                if r == "quota_exhausted":
                    raise _Rollback()
        except _Rollback:
            obs.USAGE_RESERVATIONS.labels("exhausted").inc()
            raise QuotaExhausted(self.status(account_id, now).resets_at) from None
        except DBAPIError as e:
            if "job already reserved" in str(e.orig):
                raise JobAlreadySettled(str(new_job_id)) from e
            raise
        obs.USAGE_RESERVATIONS.labels("ok").inc()

    def consume(self, account_id, job_id, now=None) -> bool:
        with self.db.account(account_id) as c:
            ok = c.execute(text("SELECT usage_consume(:a, :j, :n)"),
                           {"a": str(account_id), "j": str(job_id), "n": _now(now)}).scalar()
        if not ok:
            obs.USAGE_LOST_CONSUME.inc()
            obs.log(LOG, logging.WARNING, "consume after reservation was released", job_id=str(job_id))
        return bool(ok)

    def is_overage(self, account_id, job_id) -> bool:
        """Was this job's use recorded as a metered overage (past the allowance)?"""
        with self.db.account(account_id) as c:
            return bool(c.execute(text("SELECT overage FROM usage_events WHERE job_id = :j AND kind = 'consume'"),
                                  {"j": str(job_id)}).scalar())

    def release(self, account_id, job_id, reason) -> None:
        with self.db.account(account_id) as c:
            c.execute(text("SELECT usage_release(:a, :j, :r)"), {"a": str(account_id), "j": str(job_id), "r": reason})

    def mark_awaiting(self, account_id, job_id) -> None:
        with self.db.account(account_id) as c:
            c.execute(text("SELECT usage_mark_awaiting(:a, :j)"), {"a": str(account_id), "j": str(job_id)})

    def status(self, account_id, now=None) -> UsageStatus:
        ek, ik = self.keys_for(account_id)
        with self.db.account(account_id) as c:
            r = c.execute(text("SELECT * FROM usage_status(:a, :ek, :ik, :n)"),
                          {"a": str(account_id), "ek": ek, "ik": ik, "n": _now(now)}).mappings().one()
            plan = c.execute(text("SELECT plan_code FROM account_plans WHERE account_id = :a"),
                             {"a": str(account_id)}).scalar() or "hatchling"
        return UsageStatus(r["allowance"], r["consumed"], r["reserved"], r["remaining"], r["resets_at"], plan)

    def reap(self, now=None, keep=(), max_age=dt.timedelta(minutes=40), hold_age=dt.timedelta(days=7)) -> int:
        with self.db.system() as c:
            return c.execute(text("SELECT usage_reap(:n, :m, :h, CAST(:k AS uuid[]))"),
                             {"n": _now(now), "m": max_age, "h": hold_age, "k": [str(k) for k in keep]}).scalar()

    def request_more(self, account_id, message) -> str:
        ek, ik = self.keys_for(account_id)
        try:
            with self.db.account(account_id) as c:
                return str(c.execute(text("SELECT usage_request_create(:a, :ek, :ik, :m)"),
                                     {"a": str(account_id), "ek": ek, "ik": ik, "m": message}).scalar())
        except DBAPIError as e:
            if "already pending" in str(e.orig):
                raise RequestPending() from e
            raise

    def list_requests(self, status="pending") -> list[dict]:
        with self.db.system() as c:
            rows = c.execute(text("SELECT * FROM usage_request_list(:s)"), {"s": status}).mappings().all()
        return [{**dict(r), "id": str(r["id"]), "account_id": str(r["account_id"]), "created_at": r["created_at"].isoformat()}
                for r in rows]

    def grant(self, request_id, qty, admin, now=None) -> None:
        try:
            with self.db.system() as c:
                c.execute(text("SELECT usage_grant(CAST(:r AS uuid), :q, :ad, :n)"),
                          {"r": str(request_id), "q": qty, "ad": admin, "n": _now(now)})
        except DBAPIError as e:
            if "no pending request" in str(e.orig):
                raise NoPendingRequest(str(request_id)) from e
            raise

    def decline(self, request_id, admin) -> None:
        try:
            with self.db.system() as c:
                c.execute(text("SELECT usage_request_decline(CAST(:r AS uuid), :ad)"), {"r": str(request_id), "ad": admin})
        except DBAPIError as e:
            if "no pending request" in str(e.orig):
                raise NoPendingRequest(str(request_id)) from e
            raise


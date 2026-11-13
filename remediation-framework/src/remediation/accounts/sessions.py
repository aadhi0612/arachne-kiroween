"""Server-side browser sessions and the session -> Principal mapping: the Postgres implementation of the SessionRepo
port (wrapped by store.postgres.PgSessionRepo); the web login reaches it only through `store.bind(scope).sessions`.

The raw session id lives only in the `__Host-sid` cookie; the `sessions` table stores its SHA-256 hash. Lookup and
revocation happen before the person is known, so they go through the SECURITY DEFINER functions `session_lookup` /
`session_revoke` (migration 0003); creation runs under the person's own RLS scope. Each session carries its own CSRF
token, which mutating cookie-authenticated requests must echo in `x-csrf-token`.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import secrets
import uuid
from dataclasses import dataclass
from typing import Callable

from sqlalchemy import text

from ..auth import AuthError, Principal, ROLE_SCOPES

DEFAULT_TTL_SECONDS = 8 * 3600


def hash_session_id(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


@dataclass(frozen=True)
class Session:
    account_id: str
    csrf_token: str


class SessionStore:
    def __init__(self, db, ttl_seconds: int = DEFAULT_TTL_SECONDS, clock: Callable[[], dt.datetime] | None = None):
        self.db, self.ttl_seconds = db, ttl_seconds
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def create(self, account_id: str) -> tuple[str, str]:
        """Returns (raw session id for the cookie, csrf token)."""
        raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.db.account(account_id) as c:
            c.execute(text("INSERT INTO sessions(id_hash, account_id, csrf_token, expires_at) VALUES (:h, :a, :c, :x)"),
                      {"h": hash_session_id(raw), "a": account_id, "c": csrf,
                       "x": self.clock() + dt.timedelta(seconds=self.ttl_seconds)})
        return raw, csrf

    def lookup(self, raw: str) -> Session | None:
        with self.db.system() as c:
            r = c.execute(text("SELECT account_id, csrf_token FROM session_lookup(:h)"), {"h": hash_session_id(raw)}).first()
        return Session(str(r.account_id), r.csrf_token) if r else None

    def revoke(self, raw: str) -> bool:
        with self.db.system() as c:
            return bool(c.execute(text("SELECT session_revoke(:h)"), {"h": hash_session_id(raw)}).scalar())

    def revoke_all(self, account_id: str) -> int:
        """Drop every session of the account (as account deletion does); returns how many could still authenticate."""
        with self.db.account(account_id) as c:
            return c.execute(text(
                "WITH d AS (DELETE FROM sessions WHERE account_id = :a RETURNING revoked_at, expires_at) "
                "SELECT count(*) FILTER (WHERE revoked_at IS NULL AND expires_at > now()) FROM d"),
                {"a": account_id}).scalar()

    def memberships(self, account_id: str) -> list[dict]:
        with self.db.account(account_id) as c:
            rows = c.execute(text("SELECT tenant_id, role FROM memberships WHERE account_id = :a ORDER BY tenant_id"),
                             {"a": account_id}).all()
        return [{"tenant_id": str(r.tenant_id), "role": r.role} for r in rows]

    def principal(self, account_id: str, tenant_header: str | None) -> Principal:
        """The account's personal tenant, or the `x-tenant-id` tenant when the account is a member there; scopes come
        from the membership role."""
        if tenant_header is not None:
            try:
                tenant = str(uuid.UUID(tenant_header))
            except ValueError:
                raise AuthError("not a member of that tenant", 403, "insufficient_scope")
        with self.db.account(account_id) as c:
            if tenant_header is None:
                tenant = c.execute(text("SELECT personal_tenant_id FROM accounts WHERE id = :a AND deleted_at IS NULL"),
                                   {"a": account_id}).scalar()
                if tenant is None:
                    raise AuthError("account has no personal organisation", 403, "insufficient_scope")
                tenant = str(tenant)
            role = c.execute(text("SELECT role FROM memberships WHERE tenant_id = :t AND account_id = :a"),
                             {"t": tenant, "a": account_id}).scalar()
        if role not in ROLE_SCOPES:
            raise AuthError("not a member of that tenant", 403, "insufficient_scope")
        return Principal(f"account:{account_id}", tenant, ROLE_SCOPES[role], {}, account_id, "session")

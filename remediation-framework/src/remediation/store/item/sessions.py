"""SessionRepo on the ItemStore (spec 1.2, 1.3): browser sessions keyed by the SHA-256 of the cookie value.

Items (keys from store/keys.py):
  SESS#<sha256>/SESS   account_id, csrf_token, created_at, expires_at, revoked_at; ttl = expires_at + 1 day
  A#a/SESS#<sha256>    expires_at; ttl as above (lets revoke_all and account deletion find every session)

The raw session id lives only in the cookie. Expiry is decided by comparing `expires_at` with the clock on every
read (TTL deletion is lazy and only tidies up). `create` requires the profile to be live in the same transaction and
`lookup` re-checks it, so a session never outlives its account; sessions do not bump the profile `v` (spec 1.3): the
deletion cleanup re-reads the person partition after the deletion core has committed. Revocation marks `SESS#h`
revoked (kept until its TTL, like the legacy row) and drops the person-side item; `revoke_all` and account deletion
remove both items with `session_removal`, so the two cannot drift apart.

The CSRF token is compared by the caller in constant time (`auth_routes._ct_equal`); the session itself is found by
key, so no secret is compared here.
"""
from __future__ import annotations

import datetime as dt
import secrets
import time
import uuid
from collections.abc import Callable

from remediation.accounts.sessions import DEFAULT_TTL_SECONDS, Session, hash_session_id
from remediation.accounts.store import AccountError
from remediation.auth import ROLE_SCOPES, AuthError, Principal
from remediation.store import keys
from remediation.store.errors import Busy, TransactionConflict
from remediation.store.item.accounts import _LIVE, _epoch, _rng, iso
from remediation.store.items import MAX_TRANSACT_ACTIONS, And, Check, Delete, Eq, ItemStore, NotExists, Put, Set, Update
from remediation.store.scopes import Scope, check_session_call

TTL_AFTER_EXPIRY_S = 24 * 3600
CREATE_ATTEMPTS = 5


def session_removal(account_id: str, id_hash: str) -> list[Delete]:
    """Both items of one session; unconditional, so applying it twice is harmless."""
    return [Delete(keys.session_person_key(account_id, id_hash)), Delete(keys.session_key(id_hash))]


class ItemSessionRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None,
                 ttl_seconds: int = DEFAULT_TTL_SECONDS):
        self.items, self.scope, self.ttl_seconds = items, scope, ttl_seconds
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def _live(self, account_id: str) -> dict | None:
        p = self.items.get(keys.account_profile_key(account_id))
        return p if p is not None and "deleted_at" not in p else None

    def create(self, account_id: str) -> tuple[str, str]:
        """Returns (raw session id for the cookie, csrf token). AccountError when the account is not live."""
        check_session_call(self.scope, "create", account_id)
        for n in range(CREATE_ATTEMPTS):
            raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            h, now = hash_session_id(raw), self.clock()
            expires = now + dt.timedelta(seconds=self.ttl_seconds)
            ttl = _epoch(expires) + TTL_AFTER_EXPIRY_S
            try:
                self.items.transact([
                    Check(keys.account_profile_key(account_id), _LIVE),
                    Put(keys.session_key(h), {"type": "session", "account_id": account_id, "csrf_token": csrf,
                                              "created_at": iso(now), "expires_at": iso(expires), "ttl": ttl},
                        NotExists("PK")),
                    Put(keys.session_person_key(account_id, h), {"type": "session", "expires_at": iso(expires),
                                                                 "ttl": ttl}, NotExists("PK")),
                ])
                return raw, csrf
            except TransactionConflict:
                # a concurrent profile write (link / create_org / accept bump `v`) cancels the Check on DynamoDB:
                # retry with fresh values unless the account is really gone
                if self._live(account_id) is None:
                    raise AccountError("account not found") from None
                time.sleep(_rng.uniform(0, min(0.05, 0.002 * 2**n)))
        raise Busy(1)

    def lookup(self, raw: str) -> Session | None:
        """Only a live, unrevoked, unexpired session of a live account matches."""
        check_session_call(self.scope, "lookup")
        if not isinstance(raw, str) or not raw:
            return None
        s = self.items.get(keys.session_key(hash_session_id(raw)))
        if s is None or "revoked_at" in s or s["expires_at"] <= iso(self.clock()):
            return None
        if self._live(s["account_id"]) is None:
            return None
        return Session(s["account_id"], s["csrf_token"])

    def revoke(self, raw: str) -> bool:
        """True once per session (expired or not, as legacy); False for unknown or already revoked."""
        check_session_call(self.scope, "revoke")
        if not isinstance(raw, str) or not raw:
            return False
        h = hash_session_id(raw)
        s = self.items.get(keys.session_key(h))
        if s is None or "revoked_at" in s:
            return False
        try:
            self.items.transact([
                Update(keys.session_key(h), [Set("revoked_at", iso(self.clock()))],
                       And(Eq("account_id", s["account_id"]), NotExists("revoked_at"))),
                Delete(keys.session_person_key(s["account_id"], h)),
            ])
        except TransactionConflict:
            return False  # revoked (or removed) concurrently
        return True

    def revoke_all(self, account_id: str) -> int:
        """Remove every session the person has at call time (both items, as account deletion does; like the Postgres
        DELETE, a session created concurrently may survive); returns how many could still authenticate (unrevoked and
        unexpired; revoked ones have no person-side item any more)."""
        check_session_call(self.scope, "revoke_all", account_id)
        now = iso(self.clock())
        found, start = [], None
        while True:
            page = self.items.query("main", keys.account_partition(account_id), sk_prefix=keys.SK_SESSION, start=start)
            found += page.items
            if page.next is None:
                break
            start = page.next
        per_tx = MAX_TRANSACT_ACTIONS // 2
        for i in range(0, len(found), per_tx):
            self.items.transact([d for it in found[i:i + per_tx]
                                 for d in session_removal(account_id, it["SK"].removeprefix(keys.SK_SESSION))])
        return sum(1 for it in found if it["expires_at"] > now)

    def memberships(self, account_id: str) -> list[dict]:
        check_session_call(self.scope, "memberships", account_id)
        out, start = [], None
        while True:
            page = self.items.query("main", keys.account_partition(account_id), sk_prefix=keys.SK_MEMBERSHIP,
                                    start=start)
            out += [{"tenant_id": m["tenant_id"], "role": m["role"]} for m in page.items]
            if page.next is None:
                return sorted(out, key=lambda m: m["tenant_id"])
            start = page.next

    def principal(self, account_id: str, tenant_header: str | None) -> Principal:
        """The account's personal tenant, or the `x-tenant-id` tenant when the account is a member there; scopes come
        from the membership role."""
        check_session_call(self.scope, "principal", account_id)
        refused = AuthError("not a member of that tenant", 403, "insufficient_scope")
        if tenant_header is not None:
            try:
                tenant = str(uuid.UUID(tenant_header))
            except (ValueError, TypeError, AttributeError):
                raise refused from None
        profile = self._live(account_id)
        if tenant_header is None:
            tenant = profile.get("personal_tenant_id") if profile else None
            if tenant is None:
                raise AuthError("account has no personal organisation", 403, "insufficient_scope")
        if profile is None:
            raise refused
        m = self.items.get(keys.membership_person_key(account_id, tenant))
        role = m["role"] if m else None
        if role not in ROLE_SCOPES:
            raise refused
        return Principal(f"account:{account_id}", tenant, ROLE_SCOPES[role], {}, account_id, "session")

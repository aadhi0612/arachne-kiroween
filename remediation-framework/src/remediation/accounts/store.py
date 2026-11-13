"""People, identities, organisations and invitations on top of the per-person and per-tenant RLS scopes.

Steps that must happen before a person is known (identity / email lookup, first-login creation, accepting an
invitation by token) go through the SECURITY DEFINER functions in migration 0003; everything else runs under
`Database.account()` or `Database.tenant()`.  Audit details never carry emails, tokens or secrets.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import secrets
import uuid
from dataclasses import dataclass, replace
from typing import Callable

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from .identity import identity_key_hash, is_disposable, normalise_email

ROLES = ("owner", "admin", "member", "viewer")
INVITE_ROLES = ("admin", "member", "viewer")
INVITE_TTL = dt.timedelta(days=7)


class AccountError(Exception):
    """Base for refusals raised by the account store."""


class SignInRefused(AccountError):
    pass


class Forbidden(AccountError):
    pass


class InviteInvalid(AccountError):
    pass


@dataclass(frozen=True)
class Account:
    id: str
    email: str
    email_norm: str
    display_name: str | None
    personal_tenant_id: str | None
    reset_blocked_until: dt.datetime | None = None  # set when a deleted account's tombstone matched this month


def _month_start(now: dt.datetime) -> dt.date:
    return now.astimezone(dt.timezone.utc).date().replace(day=1)


def _next_month_start(now: dt.datetime) -> dt.datetime:
    m = _month_start(now)
    nxt = (m.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
    return dt.datetime(nxt.year, nxt.month, 1, tzinfo=dt.timezone.utc)


def _usable_email_norm(email: str) -> str | None:
    """Normalised email, or None when the local part or domain is empty after normalisation."""
    norm = normalise_email(email)
    local, sep, domain = norm.rpartition("@")
    return norm if sep and local and domain else None


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _actor(account_id: str) -> str:
    return f"account:{account_id}"


class AccountStore:
    def __init__(self, db, salt: bytes, clock: Callable[[], dt.datetime] | None = None):
        self.db, self.salt = db, salt
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    # ---- sign-in
    def sign_in(self, provider: str, subject: str, email: str, email_verified: bool, name: str | None) -> Account:
        email_norm = _usable_email_norm(email)
        if email_norm is None:
            raise SignInRefused("email address is not usable")
        if not email_verified:
            raise SignInRefused("email address is not verified")
        if is_disposable(email_norm):
            raise SignInRefused("disposable email addresses are not accepted")
        aid = self._lookup_or_create(provider, subject, email.strip(), email_norm, name)
        acct = self._load(aid)
        now = self.clock()
        keys = [identity_key_hash(provider, subject, "", self.salt), identity_key_hash("email", "", email_norm, self.salt)]
        with self.db.system() as c:
            hit = c.execute(text("SELECT 1 FROM identity_tombstones WHERE key_hash = ANY(:k) AND period = :p LIMIT 1"),
                            {"k": keys, "p": _month_start(now)}).first()
        return replace(acct, reset_blocked_until=_next_month_start(now) if hit else None)

    _RESOLVE_ATTEMPTS = 3

    def _lookup_or_create(self, provider, subject, email, email_norm, name) -> str:
        """Identity first, then the exact (trim+lower) verified email; never the dedup form, so `bob+x@` is not
        `bob@`. Re-resolves when a concurrent first login or account deletion invalidates the lookup."""
        for attempt in range(self._RESOLVE_ATTEMPTS):
            with self.db.system() as c:
                aid = c.execute(text("SELECT account_by_identity(:p, :s)"), {"p": provider, "s": subject}).scalar()
                if aid is not None:
                    return str(aid)
                aid = c.execute(text("SELECT account_by_email(:e)"), {"e": email}).scalar()
            try:
                if aid is None:
                    return self._create(provider, subject, email, email_norm, name)
                if self._link(str(aid), provider, subject):
                    return str(aid)
            except IntegrityError:
                if attempt == self._RESOLVE_ATTEMPTS - 1:
                    raise
        raise AccountError("could not resolve account, try again")

    def _link(self, aid: str, provider: str, subject: str) -> bool:
        """Attach an identity only while the account is live. FOR SHARE waits for a concurrent delete_account
        (which locks the row FOR UPDATE first) and re-checks deleted_at; False means re-resolve."""
        with self.db.account(aid) as c:
            if c.execute(text("SELECT 1 FROM accounts WHERE id = :a AND deleted_at IS NULL FOR SHARE"), {"a": aid}).first() is None:
                return False
            c.execute(text("INSERT INTO identities(provider, subject, account_id) VALUES (:p, :s, :a)"),
                      {"p": provider, "s": subject, "a": aid})
        self.db.audit(None, _actor(aid), "account.identity_linked", aid, {"provider": provider})
        return True

    def _create(self, provider, subject, email, email_norm, name) -> str:
        aid, tid = str(uuid.uuid4()), str(uuid.uuid4())
        with self.db.account(aid) as c:
            c.execute(text("SELECT create_account_with_personal_org(:a, :t, :e, :n, :d, :p, :s, :tn)"),
                      {"a": aid, "t": tid, "e": email, "n": email_norm, "d": name, "p": provider, "s": subject,
                       "tn": "Personal"})
        self.db.audit(tid, _actor(aid), "account.created", aid, {"provider": provider, "personal_tenant": tid})
        return aid

    def get(self, account_id: str) -> Account:
        """A live account (raises AccountError when missing or deleted)."""
        return self._load(account_id)

    def _load(self, aid: str) -> Account:
        with self.db.account(aid) as c:
            r = c.execute(text("SELECT id, email, email_norm, display_name, personal_tenant_id FROM accounts "
                               "WHERE id = :a AND deleted_at IS NULL"), {"a": aid}).first()
        if r is None:
            raise AccountError("account not found")
        return Account(str(r.id), r.email, r.email_norm, r.display_name,
                       str(r.personal_tenant_id) if r.personal_tenant_id else None)

    # ---- organisations
    def create_org(self, account_id: str, name: str) -> str:
        self._load(account_id)
        tid = str(uuid.uuid4())
        with self.db.tenant(tid, admin=True) as c:  # name is a per-owner display label, not globally unique
            c.execute(text("INSERT INTO tenants(id, name) VALUES (:t, :n)"), {"t": tid, "n": name})
            c.execute(text("INSERT INTO memberships(tenant_id, account_id, role) VALUES (:t, :a, 'owner')"),
                      {"t": tid, "a": account_id})
        self.db.audit(tid, _actor(account_id), "org.created", tid, {})
        return tid

    @staticmethod
    def _role_of(c, account_id: str) -> str | None:
        return c.execute(text("SELECT role FROM memberships WHERE account_id = :a"), {"a": account_id}).scalar()

    @staticmethod
    def _owner_count(c) -> int:
        return c.execute(text("SELECT count(*) FROM memberships WHERE role = 'owner'")).scalar()

    def is_frozen(self, tenant_id: str) -> bool:
        """An organisation left without an owner (its sole owner deleted their account) is read-only."""
        with self.db.tenant(tenant_id) as c:
            return self._owner_count(c) == 0

    def invite(self, tenant_id: str, inviter_id: str, email: str, role: str) -> str:
        """Returns the raw single-use token (shown once); only its hash is stored."""
        if role not in INVITE_ROLES:
            raise AccountError(f"role must be one of {INVITE_ROLES}")
        if _usable_email_norm(email) is None:
            raise AccountError("email address is not usable")
        token, iid = secrets.token_urlsafe(32), str(uuid.uuid4())
        with self.db.tenant(tenant_id) as c:
            if self._owner_count(c) == 0:
                raise Forbidden("organisation is frozen")
            if self._role_of(c, inviter_id) not in ("owner", "admin"):
                raise Forbidden("only owners and admins can invite")
            c.execute(text("INSERT INTO invitations(id, tenant_id, email_exact, role, token_hash, expires_at) "
                           "VALUES (:i, :t, lower(btrim(:e)), :r, :h, :x)"),  # same exact form as accounts.email_exact
                      {"i": iid, "t": tenant_id, "e": email, "r": role, "h": _token_hash(token),
                       "x": self.clock() + INVITE_TTL})
        self.db.audit(tenant_id, _actor(inviter_id), "org.invited", iid, {"role": role})
        return token

    def accept_invite(self, account_id: str, token: str) -> str:
        with self.db.account(account_id) as c:
            tid = c.execute(text("SELECT accept_invitation(:a, :h)"), {"a": account_id, "h": _token_hash(token)}).scalar()
        if tid is None:
            raise InviteInvalid("invitation is invalid, used, expired, for another email, or the organisation is frozen")
        tid = str(tid)
        self.db.audit(tid, _actor(account_id), "org.invite_accepted", tid, {})
        return tid

    def set_role(self, tenant_id: str, actor_id: str, target_id: str, role: str) -> None:
        """Admins manage members/viewers/admins; only owners grant or remove ownership; the last owner stays."""
        if role not in ROLES:
            raise AccountError(f"role must be one of {ROLES}")
        with self.db.tenant(tenant_id) as c:
            rows = {str(r.account_id): r.role for r in c.execute(
                text("SELECT account_id, role FROM memberships WHERE tenant_id = :t FOR UPDATE"), {"t": tenant_id})}
            actor, current = rows.get(actor_id), rows.get(target_id)
            owners = sum(1 for r in rows.values() if r == "owner")
            if owners == 0:
                raise Forbidden("organisation is frozen")
            if actor not in ("owner", "admin"):
                raise Forbidden("only owners and admins can change roles")
            if current is None:
                raise AccountError("not a member of this organisation")
            if actor != "owner" and "owner" in (current, role):
                raise Forbidden("only owners can grant or remove ownership")
            if current == "owner" and role != "owner" and owners == 1:
                raise Forbidden("the last owner cannot be demoted")
            if current == role:
                return
            c.execute(text("UPDATE memberships SET role = :r WHERE account_id = :a"), {"r": role, "a": target_id})
        self.db.audit(tenant_id, _actor(actor_id), "org.role_changed", target_id, {"from": current, "to": role})

    # ---- deletion
    def delete_account(self, account_id: str) -> None:
        """Tombstone the identities and email for this month, scrub and soft-delete the account, drop its
        identities, sessions, MCP tokens and memberships. Organisations it solely owned are left ownerless, i.e. frozen."""
        now = self.clock()
        with self.db.account(account_id) as c:
            # row lock first: a concurrent identity link (FOR SHARE) waits, then sees deleted_at and re-resolves
            email_norm = c.execute(text("SELECT email_norm FROM accounts WHERE id = :a AND deleted_at IS NULL FOR UPDATE"),
                                   {"a": account_id}).scalar()
            if email_norm is None:
                raise AccountError("account not found")
            idents = [(r.provider, r.subject) for r in c.execute(text("SELECT provider, subject FROM identities"))]
            keys = [identity_key_hash(p, s, "", self.salt) for p, s in idents]
            keys.append(identity_key_hash("email", "", email_norm, self.salt))
            c.execute(text("SELECT purge_identity_tombstones(:p)"), {"p": _month_start(now)})  # clears stale periods
            for k in keys:
                c.execute(text("INSERT INTO identity_tombstones(key_hash, period) VALUES (:k, :p) "
                               "ON CONFLICT (key_hash) DO NOTHING"), {"k": k, "p": _month_start(now)})
            owned = [str(r[0]) for r in c.execute(text("SELECT tenant_id FROM memberships WHERE role = 'owner'"))]
            c.execute(text("DELETE FROM memberships WHERE account_id = :a"), {"a": account_id})
            c.execute(text("DELETE FROM identities WHERE account_id = :a"), {"a": account_id})
            c.execute(text("DELETE FROM sessions WHERE account_id = :a"), {"a": account_id})
            c.execute(text("DELETE FROM mcp_tokens WHERE account_id = :a"), {"a": account_id})
            c.execute(text("UPDATE accounts SET email = '', email_norm = :n, display_name = NULL, deleted_at = now() "
                           "WHERE id = :a"), {"n": f"deleted:{account_id}", "a": account_id})
        frozen = [t for t in owned if self.is_frozen(t)]
        self.db.audit(None, _actor(account_id), "account.deleted", account_id,
                      {"identities": len(idents), "frozen_tenants": frozen})
        for t in frozen:
            self.db.audit(t, _actor(account_id), "org.frozen", t, {"reason": "sole owner deleted account"})

    def purge_expired_tombstones(self, now: dt.datetime) -> int:
        with self.db.system() as c:
            return c.execute(text("SELECT purge_identity_tombstones(:p)"), {"p": _month_start(now)}).scalar()

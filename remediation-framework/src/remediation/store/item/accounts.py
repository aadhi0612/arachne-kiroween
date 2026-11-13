"""AccountRepo on the ItemStore (spec 1.2, 1.3, 2.5, 2.6): people, identities, organisations, memberships, invitations
and tombstones as `main` items, with the Postgres guarantees reproduced by conditional transactions.

Items (all keys from store/keys.py):
  A#a/PROFILE          email, email_exact, email_norm, display_name, personal_tenant_id, deleted_at, v; while a
                       deletion's cleanup is pending also GSI1 `ACCTDEL`/a, del_identities, del_owned
  A#a/IDENT#p#s        provider, subject (byte order of the SK is the identity order, spec 1.3)
  A#a/MEM#t, T#t/MEM#a role (both sides change together)
  A#a/LIMITS           v, bumped by every invite (spec 2.5 serialisation point)
  EMAIL#<exact>, IDENT#p#s   account_id; uniqueness sentinels, live accounts only (deleted with the account)
  T#t/META             name (per-owner label, not unique), owner_count (0 = frozen), v, running, max_concurrency
  T#t/INVITE#i, INVTOK#<sha256>   the invitation and its single-use token sentinel
  TOMB#<key_hash>/P#<yyyy-mm>     ttl = start of the month after next; reads address the current period only

Concurrency: every multi-item change is one transaction whose conditions re-check what the pre-read decided. The
profile's `v` is bumped (with condition "live") by every change that adds person-side items (link, create_org,
accept), and the deletion core conditions on the `v` it read, so a link racing a deletion either lands first (and is
deleted with the rest) or fails and re-resolves. Role changes and membership removals bump `T#t/META.v`; set_role
conditions on it. A cancelled transaction is re-read and retried up to TX_ATTEMPTS times, then Busy.

Deletion is two-phase (no ceiling on memberships or sessions): an atomic core transaction (profile scrub and
soft-delete, email and identity sentinels, identity items, tombstones; bounded by the identity count) and then an
idempotent cleanup of memberships and sessions in transactions of at most 100 actions, re-read from the person
partition after the core committed. Nothing can be added behind it: every writer of person-side items requires the
profile to be live. A crash between the phases leaves no sentinel or identity pointing at the deleted account; the
profile carries the GSI1 marker `ACCTDEL` until the cleanup finishes, and `delete_account` (again) or the system
sweep `finish_deletions` resumes it. Until then the dead person's memberships still exist: set_role counts only
live owners, and is_frozen / invite / accept see the old owner_count (the window closes when the cleanup runs).
Timestamps are fixed-width ISO-8601 UTC strings (`2026-11-12T08:00:00.000000Z`), compared as strings.
"""
from __future__ import annotations

import calendar
import datetime as dt
import random
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import replace

from remediation.accounts.identity import identity_key_hash, is_disposable
from remediation.accounts.store import (
    INVITE_ROLES,
    INVITE_TTL,
    ROLES,
    Account,
    AccountError,
    Forbidden,
    InviteInvalid,
    SignInRefused,
    _actor,
    _next_month_start,
    _token_hash,
    _usable_email_norm,
)
from remediation.store import keys
from remediation.store.errors import Busy, ConditionFailed, StoreError, TransactionConflict
from remediation.store.items import (
    MAX_TRANSACT_ACTIONS,
    Add,
    And,
    Check,
    Delete,
    Eq,
    Exists,
    Gt,
    In,
    ItemStore,
    NotExists,
    Or,
    Put,
    Remove,
    Set,
    Update,
)
from remediation.store.scopes import Scope, check_account_call

TX_ATTEMPTS = 25
RESOLVE_ATTEMPTS = 3
DELETION_MARKER = "ACCTDEL"  # GSI1PK of a deleted profile whose cleanup has not finished
PERSONAL_ORG_NAME = "Personal"
INVTOK_TTL_AFTER_EXPIRY = dt.timedelta(days=30)
_LIVE = And(Exists("PK"), NotExists("deleted_at"))
_rng = random.SystemRandom()


def iso(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _epoch(ts: dt.datetime) -> int:
    return calendar.timegm(ts.astimezone(dt.timezone.utc).utctimetuple())


def _tombstone_ttl(now: dt.datetime) -> int:
    """Start of the month after next (spec 1.2): the tombstone outlives its own period by at least a month."""
    return _epoch(_next_month_start(_next_month_start(now)))


def _exact(email: str) -> str:
    return email.strip().lower()


def _retrying(attempt: Callable[[], object]) -> object:
    """Run `attempt` (pre-read, decide, one conditional transaction) until it does not lose a race."""
    for n in range(TX_ATTEMPTS):
        try:
            return attempt()
        except TransactionConflict:
            time.sleep(_rng.uniform(0, min(0.05, 0.002 * 2**n)))
    raise Busy(1)


class ItemAccountRepo:
    def __init__(self, items: ItemStore, scope: Scope, salt: bytes, clock: Callable[[], dt.datetime] | None = None,
                 *, audit: Callable | None = None):
        self.items, self.scope, self.salt = items, scope, salt
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._audit = audit or (lambda *a, **k: None)

    # ---- reads -------------------------------------------------------------------------------------------------------
    def _all(self, pk: str, prefix: str | None = None) -> list[dict]:
        out, start = [], None
        while True:
            page = self.items.query("main", pk, sk_prefix=prefix, start=start)
            out += page.items
            if page.next is None:
                return out
            start = page.next

    def _profile(self, aid: str) -> dict | None:
        p = self.items.get(keys.account_profile_key(aid))
        return p if p is not None and "deleted_at" not in p else None

    def _load(self, aid: str) -> Account:
        p = self._profile(aid)
        if p is None:
            raise AccountError("account not found")
        return Account(aid, p["email"], p["email_norm"], p.get("display_name"), p.get("personal_tenant_id"))

    def _sentinel_account(self, key) -> str | None:
        """The live account a uniqueness sentinel points at (a sentinel never outlives its account, but check)."""
        s = self.items.get(key)
        if s is None or self._profile(s["account_id"]) is None:
            return None
        return s["account_id"]

    def _owner_count(self, tid: str) -> int:
        meta = self.items.get(keys.tenant_meta_key(tid))
        return int(meta["owner_count"]) if meta else 0

    # ---- sign-in -----------------------------------------------------------------------------------------------------
    def sign_in(self, provider: str, subject: str, email: str, email_verified: bool, name: str | None) -> Account:
        check_account_call(self.scope, "sign_in", provider)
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
        period = keys.period_of(now)
        tomb = [keys.tombstone_key(identity_key_hash(provider, subject, "", self.salt), period),
                keys.tombstone_key(identity_key_hash("email", "", email_norm, self.salt), period)]
        hit = any(t is not None for t in self.items.transact_get(tomb))  # older periods have other SKs: never hit
        return replace(acct, reset_blocked_until=_next_month_start(now) if hit else None)

    def _lookup_or_create(self, provider, subject, email, email_norm, name) -> str:
        """Identity first, then the exact (trim+lower) email, never the dedup form. A lost race re-resolves."""
        for _ in range(RESOLVE_ATTEMPTS):
            aid = self._sentinel_account(keys.identity_sentinel_key(provider, subject))
            if aid is not None:
                return aid
            aid = self._sentinel_account(keys.email_sentinel_key(_exact(email)))
            if aid is None:
                created = self._create(provider, subject, email, email_norm, name)
                if created is not None:
                    return created
            elif self._link(aid, provider, subject):
                return aid
        raise AccountError("could not resolve account, try again")

    def _link(self, aid: str, provider: str, subject: str) -> bool:
        """Attach an identity only while the account is live; False means re-resolve (deleted, or raced)."""
        try:
            self.items.transact([
                Update(keys.account_profile_key(aid), [Add("v", 1)], _LIVE),
                Put(keys.identity_sentinel_key(provider, subject), {"type": "ident_sentinel", "account_id": aid},
                    NotExists("PK")),
                Put(keys.identity_person_key(aid, provider, subject),
                    {"type": "identity", "provider": provider, "subject": subject}),
            ])
        except TransactionConflict:
            return False
        self._audit(None, _actor(aid), "account.identity_linked", aid, {"provider": provider})
        return True

    def _create(self, provider, subject, email, email_norm, name) -> str | None:
        """The 7-item first-login transaction (spec 1.3); None when a concurrent sign-in took the email or identity."""
        aid, tid, now = str(uuid.uuid4()), str(uuid.uuid4()), iso(self.clock())
        profile = {"type": "profile", "email": email, "email_exact": _exact(email), "email_norm": email_norm,
                   "personal_tenant_id": tid, "created_at": now, "v": 0}
        if name is not None:
            profile["display_name"] = name
        try:
            self.items.transact([
                Put(keys.account_profile_key(aid), profile, NotExists("PK")),
                Put(keys.email_sentinel_key(_exact(email)), {"type": "email_sentinel", "account_id": aid}, NotExists("PK")),
                Put(keys.identity_sentinel_key(provider, subject), {"type": "ident_sentinel", "account_id": aid},
                    NotExists("PK")),
                Put(keys.identity_person_key(aid, provider, subject),
                    {"type": "identity", "provider": provider, "subject": subject}),
                Put(keys.tenant_meta_key(tid), self._meta(tid, PERSONAL_ORG_NAME, now), NotExists("PK")),
                *self._membership_puts(tid, aid, "owner"),
            ])
        except TransactionConflict:
            return None
        self._audit(tid, _actor(aid), "account.created", aid, {"provider": provider, "personal_tenant": tid})
        return aid

    @staticmethod
    def _meta(tid: str, name: str, now: str) -> dict:
        return {"type": "tenant", "name": name, "owner_count": 1, "v": 0, "running": 0, "max_concurrency": 2,
                "created_at": now, "GSI1PK": "TENANTS", "GSI1SK": tid}

    @staticmethod
    def _membership_puts(tid: str, aid: str, role: str, cond=None) -> list[Put]:
        return [Put(keys.membership_tenant_key(tid, aid), {"type": "membership", "account_id": aid, "role": role}, cond),
                Put(keys.membership_person_key(aid, tid), {"type": "membership", "tenant_id": tid, "role": role}, cond)]

    def get(self, account_id: str) -> Account:
        """A live account (raises AccountError when missing or deleted)."""
        check_account_call(self.scope, "get", account_id)
        return self._load(account_id)

    def account_by_identity(self, provider: str, subject: str) -> Account | None:
        check_account_call(self.scope, "account_by_identity", provider)
        aid = self._sentinel_account(keys.identity_sentinel_key(provider, subject))
        return None if aid is None else self._load(aid)

    def account_by_email(self, email: str) -> Account | None:
        """Matches the exact form (trim + lower) of the verified email, never the dedup form."""
        check_account_call(self.scope, "account_by_email")
        aid = self._sentinel_account(keys.email_sentinel_key(_exact(email)))
        return None if aid is None else self._load(aid)

    # ---- organisations -----------------------------------------------------------------------------------------------
    def create_org(self, account_id: str, name: str) -> str:
        check_account_call(self.scope, "create_org", account_id)
        tid = str(uuid.uuid4())

        def attempt():
            self._load(account_id)
            self.items.transact([
                Put(keys.tenant_meta_key(tid), self._meta(tid, name, iso(self.clock())), NotExists("PK")),
                *self._membership_puts(tid, account_id, "owner"),
                Update(keys.account_profile_key(account_id), [Add("v", 1)], _LIVE),
            ])

        _retrying(attempt)
        self._audit(tid, _actor(account_id), "org.created", tid, {})
        return tid

    def is_frozen(self, tenant_id: str) -> bool:
        """An organisation left without an owner (its sole owner deleted their account) is read-only."""
        check_account_call(self.scope, "is_frozen", tenant_id)
        return self._owner_count(tenant_id) == 0

    def invite(self, tenant_id: str, inviter_id: str, email: str, role: str) -> str:
        """Returns the raw single-use token (shown once); only its SHA-256 is stored."""
        check_account_call(self.scope, "invite", tenant_id, inviter_id)
        if role not in INVITE_ROLES:
            raise AccountError(f"role must be one of {INVITE_ROLES}")
        if _usable_email_norm(email) is None:
            raise AccountError("email address is not usable")
        token, iid = secrets.token_urlsafe(32), str(uuid.uuid4())
        h, exact = _token_hash(token), _exact(email)

        def attempt():
            if self._owner_count(tenant_id) == 0:
                raise Forbidden("organisation is frozen")
            mem = self.items.get(keys.membership_tenant_key(tenant_id, inviter_id))
            if mem is None or mem["role"] not in ("owner", "admin"):
                raise Forbidden("only owners and admins can invite")
            limits = self.items.get(keys.limits_key(inviter_id))
            v = limits.get("v") if limits else None
            now = self.clock()
            expires = now + INVITE_TTL
            fields = {"invite_id": iid, "tenant_id": tenant_id, "email_exact": exact, "role": role,
                      "expires_at": iso(expires), "created_at": iso(now)}
            self.items.transact([
                Check(keys.tenant_meta_key(tenant_id), Gt("owner_count", 0)),
                Check(keys.membership_tenant_key(tenant_id, inviter_id), In("role", ["owner", "admin"])),
                Put(keys.invitation_key(tenant_id, iid), {"type": "invitation", **fields, "token_sha256": h},
                    NotExists("PK")),
                Put(keys.invite_token_key(h), {"type": "invite_token", **fields,
                                               "ttl": _epoch(expires + INVTOK_TTL_AFTER_EXPIRY)}, NotExists("PK")),
                Update(keys.limits_key(inviter_id), [Add("v", 1)], NotExists("v") if v is None else Eq("v", v)),
            ])

        _retrying(attempt)
        self._audit(tenant_id, _actor(inviter_id), "org.invited", iid, {"role": role})
        return token

    def accept_invite(self, account_id: str, token: str) -> str:
        """Single use; bound to the invited exact email; refused for a frozen organisation without burning the token
        (the whole transaction cancels); never demotes an existing membership (the token is still consumed)."""
        check_account_call(self.scope, "accept_invite", account_id)
        h = _token_hash(token)
        invalid = InviteInvalid("invitation is invalid, used, expired, for another email, or the organisation is frozen")

        def attempt() -> str:
            tok = self.items.get(keys.invite_token_key(h))
            prof = self._profile(account_id)
            now = iso(self.clock())
            if (tok is None or prof is None or "accepted_at" in tok or tok["expires_at"] <= now
                    or tok["email_exact"] != prof["email_exact"]):
                raise invalid
            tid = tok["tenant_id"]
            if self._owner_count(tid) == 0:
                raise invalid
            member = self.items.get(keys.membership_tenant_key(tid, account_id)) is not None
            self.items.transact([
                Update(keys.invite_token_key(h), [Set("accepted_at", now)],
                       And(NotExists("accepted_at"), Gt("expires_at", now), Eq("email_exact", prof["email_exact"]))),
                Update(keys.invitation_key(tid, tok["invite_id"]), [Set("accepted_at", now)],
                       And(Exists("PK"), NotExists("accepted_at"))),
                Check(keys.tenant_meta_key(tid), Gt("owner_count", 0)),
                Update(keys.account_profile_key(account_id), [Add("v", 1)], _LIVE),
                *([] if member else self._membership_puts(tid, account_id, tok["role"], NotExists("PK"))),
            ])
            return tid

        tid = _retrying(attempt)
        self._audit(tid, _actor(account_id), "org.invite_accepted", tid, {})
        return tid

    def set_role(self, tenant_id: str, actor_id: str, target_id: str, role: str) -> None:
        """Admins manage members/viewers/admins; only owners grant or remove ownership; the last owner stays."""
        check_account_call(self.scope, "set_role", tenant_id, actor_id)
        if role not in ROLES:
            raise AccountError(f"role must be one of {ROLES}")

        def attempt():
            rows = {m["account_id"]: m["role"]
                    for m in self._all(keys.tenant_partition(tenant_id), keys.SK_MEMBERSHIP)}
            meta = self.items.get(keys.tenant_meta_key(tenant_id))
            # a deleted owner keeps its rows until the deletion cleanup runs: count live owners only
            owners = [a for a, r in rows.items() if r == "owner" and self._profile(a) is not None]
            actor, current = rows.get(actor_id), rows.get(target_id)
            if not owners or meta is None:
                raise Forbidden("organisation is frozen")
            if actor not in ("owner", "admin"):
                raise Forbidden("only owners and admins can change roles")
            if current is None or self._profile(target_id) is None:
                raise AccountError("not a member of this organisation")
            if actor != "owner" and "owner" in (current, role):
                raise Forbidden("only owners can grant or remove ownership")
            others = [a for a in owners if a != target_id]
            demoting = current == "owner" and role != "owner"
            if demoting and not others:
                raise Forbidden("the last owner cannot be demoted")
            if current == role:
                return None
            delta = (role == "owner") - (current == "owner")
            meta_cond = Eq("v", meta["v"]) if delta >= 0 else And(Eq("v", meta["v"]), Gt("owner_count", 1))
            acts = [
                Update(keys.membership_tenant_key(tenant_id, target_id), [Set("role", role)], Eq("role", current)),
                Update(keys.membership_person_key(target_id, tenant_id), [Set("role", role)], Eq("role", current)),
                Update(keys.tenant_meta_key(tenant_id), [Add("v", 1)] + ([Add("owner_count", delta)] if delta else []),
                       meta_cond),
            ]
            if actor_id != target_id:
                acts.append(Check(keys.membership_tenant_key(tenant_id, actor_id), Eq("role", actor)))
            # the target must still be live at commit: a deletion core landing after the read must not be promoted
            acts.append(Check(keys.account_profile_key(target_id), _LIVE))
            if demoting:  # an owner who stays must still be live when this commits (a deletion core does not touch META)
                stays = actor_id if actor_id in others else others[0]
                acts.append(Check(keys.account_profile_key(stays), _LIVE))
            self.items.transact(acts)
            return current

        current = _retrying(attempt)
        if current is not None:
            self._audit(tenant_id, _actor(actor_id), "org.role_changed", target_id, {"from": current, "to": role})

    # ---- deletion ----------------------------------------------------------------------------------------------------
    def delete_account(self, account_id: str) -> None:
        """Scrub and soft-delete the profile, drop the email and identity sentinels and identities, tombstone the
        identities and the dedup email for this month (one transaction), then leave every membership (an organisation
        it solely owned is left ownerless, i.e. frozen) and drop its sessions and MCP tokens (the cleanup). Deleting an
        already deleted account raises AccountError, after finishing a cleanup a crash interrupted."""
        check_account_call(self.scope, "delete_account", account_id)
        if not _retrying(lambda: self._delete_core(account_id)):
            self._finish_deletion(account_id)
            raise AccountError("account not found")
        self._finish_deletion(account_id)

    def _delete_core(self, account_id: str) -> bool:
        """The atomic phase; False when the account is missing or already deleted. StoreError when the identities
        alone exceed one transaction (over 32 linked identities)."""
        prof = self.items.get(keys.account_profile_key(account_id))
        if prof is None or "deleted_at" in prof:
            return False
        now = self.clock()
        rows = self._all(keys.account_partition(account_id))
        idents = [(i["provider"], i["subject"]) for i in rows if i["SK"].startswith(keys.SK_IDENTITY)]
        owned = [i["tenant_id"] for i in rows if i["SK"].startswith(keys.SK_MEMBERSHIP) and i["role"] == "owner"]
        mine = Or(NotExists("PK"), Eq("account_id", account_id))
        acts: list = [
            Update(keys.account_profile_key(account_id),
                   [Set("email", ""), Set("email_exact", ""), Set("email_norm", f"deleted:{account_id}"),
                    Remove("display_name"), Set("deleted_at", iso(now)), Add("v", 1),
                    Set("GSI1PK", DELETION_MARKER), Set("GSI1SK", account_id),
                    Set("del_identities", len(idents)), Set("del_owned", owned)],
                   And(Eq("v", prof["v"]), NotExists("deleted_at"))),
            Delete(keys.email_sentinel_key(prof["email_exact"]), mine),
        ]
        for p, s in idents:
            acts += [Delete(keys.identity_sentinel_key(p, s), mine), Delete(keys.identity_person_key(account_id, p, s))]
        hashes = [identity_key_hash(p, s, "", self.salt) for p, s in idents]
        hashes.append(identity_key_hash("email", "", prof["email_norm"], self.salt))
        period, ttl = keys.period_of(now), _tombstone_ttl(now)
        acts += [Put(keys.tombstone_key(k, period), {"type": "tombstone", "ttl": ttl}) for k in dict.fromkeys(hashes)]
        if len(acts) > MAX_TRANSACT_ACTIONS:
            raise StoreError(f"account deletion core needs {len(acts)} items ({len(idents)} identities), over the "
                             f"{MAX_TRANSACT_ACTIONS}-item transaction limit")
        self.items.transact(acts)
        return True

    def _cleanup_units(self, account_id: str) -> list[list]:
        """What is left in the person partition of a deleted account, as independent all-or-nothing units: one per
        membership (both sides and the tenant meta: the person side is the done-marker, so a unit never applies
        twice), one per session, one per MCP access token (with its lookup item and organisation pointer) and one for
        the token counter."""
        from remediation.store.item.pats import pat_removal  # sessions and pats import this module's helpers
        from remediation.store.item.sessions import session_removal
        units = []
        for i in self._all(keys.account_partition(account_id)):
            sk = i["SK"]
            if sk.startswith(keys.SK_MEMBERSHIP):
                tid, role = i["tenant_id"], i["role"]
                units.append([
                    Delete(keys.membership_person_key(account_id, tid), And(Exists("PK"), Eq("role", role))),
                    Delete(keys.membership_tenant_key(tid, account_id), Or(NotExists("PK"), Eq("role", role))),
                    Update(keys.tenant_meta_key(tid), [Add("v", 1)] + ([Add("owner_count", -1)] if role == "owner" else []),
                           Exists("PK")),
                ])
            elif sk.startswith(keys.SK_SESSION):  # the same removal as SessionRepo.revoke_all
                units.append(session_removal(account_id, sk.removeprefix(keys.SK_SESSION)))
            elif sk.startswith(keys.SK_PAT):
                units.append(pat_removal(account_id, i))
            elif sk == keys.PAT_COUNTER_SK:
                units.append([Delete(keys.pat_counter_key(account_id))])
        return units

    def _finish_deletion(self, account_id: str) -> bool:
        """Run (or resume) the cleanup of a deleted account; True when this call removed the marker. The audit events
        are written before the marker goes, so they are at-least-once: a crash or a concurrent finisher may repeat
        them, never drop them."""
        prof = self.items.get(keys.account_profile_key(account_id))
        if prof is None or "deleted_at" not in prof or prof.get("GSI1PK") != DELETION_MARKER:
            return False
        for n in range(TX_ATTEMPTS):
            units = self._cleanup_units(account_id)
            if not units:
                break
            try:
                batch: list = []
                for u in units:
                    if len(batch) + len(u) > MAX_TRANSACT_ACTIONS:
                        self.items.transact(batch)
                        batch = []
                    batch += u
                self.items.transact(batch)
            except TransactionConflict:  # a role changed, or another finisher got there first: re-read
                time.sleep(_rng.uniform(0, min(0.05, 0.002 * 2**n)))
        else:
            raise Busy(1)
        # audit before removing the marker: a crash in between re-audits on resume (at least once), never loses it
        frozen = [t for t in prof.get("del_owned", []) if self._owner_count(t) == 0]
        self._audit(None, _actor(account_id), "account.deleted", account_id,
                    {"identities": int(prof.get("del_identities", 0)), "frozen_tenants": frozen})
        for t in frozen:
            self._audit(t, _actor(account_id), "org.frozen", t, {"reason": "sole owner deleted account"})
        try:
            self.items.write(Update(keys.account_profile_key(account_id),
                                    [Remove("GSI1PK"), Remove("GSI1SK"), Remove("del_identities"), Remove("del_owned")],
                                    Eq("GSI1PK", DELETION_MARKER)))
        except ConditionFailed:
            return False  # a concurrent finisher removed it first (both audited: at least once)
        return True

    def finish_deletions(self) -> int:
        """System sweep: finish every deletion whose cleanup a crash interrupted (GSI1 `ACCTDEL`, eventually
        consistent: a deletion finished a moment ago may still be listed and is skipped). Returns how many it
        finished."""
        check_account_call(self.scope, "finish_deletions")
        done, start = 0, None
        while True:
            page = self.items.query("main", DELETION_MARKER, index="GSI1", start=start)
            done += sum(self._finish_deletion(i["GSI1SK"]) for i in page.items)
            if page.next is None:
                return done
            start = page.next

    def purge_expired_tombstones(self, now: dt.datetime) -> int:
        """Nothing to do: tombstones carry a TTL and every read addresses the current period's item only (spec 1.3),
        so a stale tombstone that TTL has not removed yet never matches. Always 0."""
        check_account_call(self.scope, "purge_expired_tombstones")
        return 0

    # ---- per-person queries for entitlements -------------------------------------------------------------------------
    def is_member(self, aid: str, tenant_id: str) -> bool:
        check_account_call(self.scope, "is_member", aid, tenant_id)
        return self.items.get(keys.membership_person_key(aid, tenant_id)) is not None

    def owned_tenants(self, aid: str) -> list[str]:
        check_account_call(self.scope, "owned_tenants", aid)
        return self._owned(aid)

    def _owned(self, aid: str) -> list[str]:
        return [m["tenant_id"] for m in self._all(keys.account_partition(aid), keys.SK_MEMBERSHIP)
                if m["role"] == "owner"]

    def count_owned(self, aid: str) -> int:
        """Projects across every organisation this person owns."""
        check_account_call(self.scope, "count_owned", aid)
        total = 0
        for t in self._owned(aid):
            start = None
            while True:
                page = self.items.query("main", keys.tenant_partition(t), sk_prefix=keys.SK_PROJECT, start=start,
                                        count_only=True)
                total += page.count
                if page.next is None:
                    break
                start = page.next
        return total

    def seats(self, aid: str) -> int:
        """Seats across every organisation this person owns: distinct live members (owners included) plus distinct
        pending, unexpired invitations whose email is not already a counted member."""
        check_account_call(self.scope, "seats", aid)
        members: set[str] = set()
        member_emails: set[str] = set()
        invited: set[str] = set()
        now = iso(self.clock())
        for t in self._owned(aid):
            for m in self._all(keys.tenant_partition(t), keys.SK_MEMBERSHIP):
                p = self._profile(m["account_id"])
                if p is not None:
                    members.add(m["account_id"])
                    member_emails.add(p["email_exact"])
            invited.update(i["email_exact"] for i in self._all(keys.tenant_partition(t), keys.SK_INVITE)
                           if "accepted_at" not in i and i["expires_at"] > now)
        return len(members) + len(invited - member_emails)

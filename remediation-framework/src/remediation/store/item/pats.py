"""PatRepo on the ItemStore: MCP personal access tokens (accounts/pats.py has the format and the rules).

Items (keys from store/keys.py):
  PAT#<sha256>/PAT       token_id, account_id, tenant_id, created_at: the lookup item. It exists only while the token
                         is live (revoke deletes it), so a hit is one addressed read by the hash of the presented
                         value. There is no index over it and no query, and the raw value never reaches the store.
  A#a/PAT#<token_id>     label, tenant_id, token_hash, created_at, last_used_at, revoked_at: the person's record. List,
                         revoke and touch address it under the CALLER's own partition, so another person's token id
                         simply does not exist there.
  T#t/PAT#<token_id>     account_id: the organisation's pointer, so deleting an organisation removes its tokens without
                         a scan.
  A#a/PATCOUNT           live: the person's unrevoked token count. Create increments it under `live < MAX_ACTIVE` in
                         the same transaction as the puts, so the cap holds under concurrent creates.

Create, revoke and the organisation sweep are single transactions over every item they touch. The lookup re-checks
the person's profile (live, not deleted), as session lookup does, so a token never outlives its account even while
the deletion cleanup (accounts.py `_cleanup_units`, which removes these items) is pending.
"""
from __future__ import annotations

import datetime as dt
import secrets
import uuid
from collections.abc import Callable

from remediation.accounts import pats
from remediation.accounts.pats import PREFIX, NotAMember, TokenLimit, TokenRef, hash_token, well_formed
from remediation.store import keys
from remediation.store.errors import ConditionFailed
from remediation.store.item.accounts import _LIVE, _retrying, iso
from remediation.store.items import (Add, And, Check, Delete, Eq, Exists, Gt, ItemStore, Lt, NotExists, Or, Put, Set,
                                     Update)
from remediation.store.scopes import Scope, check_pat_call


def _token_id(v) -> str | None:
    try:
        return str(uuid.UUID(str(v)))
    except (ValueError, TypeError, AttributeError):
        return None


def _out(v: str | None) -> str | None:
    """A stored timestamp as the Postgres adapter shows it (datetime.isoformat, +00:00)."""
    return dt.datetime.fromisoformat(v).isoformat() if v else None


def _record(i: dict) -> dict:
    return {"id": i["token_id"], "label": i["label"], "tenant_id": i["tenant_id"], "created_at": _out(i["created_at"]),
            "last_used_at": _out(i.get("last_used_at")), "revoked_at": _out(i.get("revoked_at")),
            "revoked": "revoked_at" in i}


def pat_removal(account_id: str, person_item: dict) -> list:
    """Every item of one token, from its person-side record; unconditional, so applying it twice is harmless. The
    caller adjusts the counter (account deletion drops it altogether)."""
    tid = person_item["token_id"]
    return [Delete(keys.pat_person_key(account_id, tid)), Delete(keys.pat_key(person_item["token_hash"])),
            Delete(keys.pat_tenant_key(person_item["tenant_id"], tid))]


class ItemPatRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def _live(self, account_id: str) -> bool:
        p = self.items.get(keys.account_profile_key(account_id))
        return p is not None and "deleted_at" not in p

    def create(self, account_id: str, tenant_id: str, label: str) -> tuple[str, dict]:
        """Returns (raw token, shown once; the stored record without any secret). NotAMember unless the person is a
        live member of `tenant_id`; TokenLimit at MAX_ACTIVE live tokens."""
        check_pat_call(self.scope, "create", account_id, tenant_id)
        raw, tid = PREFIX + secrets.token_urlsafe(32), str(uuid.uuid4())
        h = hash_token(raw)

        def attempt() -> dict:
            limit = pats.MAX_ACTIVE
            if not self._live(account_id) or self.items.get(keys.membership_person_key(account_id, tenant_id)) is None:
                raise NotAMember(tenant_id)
            count = self.items.get(keys.pat_counter_key(account_id))
            if count is not None and count["live"] >= limit:
                raise TokenLimit(limit)
            now = iso(self.clock())
            person = {"type": "pat", "token_id": tid, "tenant_id": tenant_id, "label": label, "token_hash": h,
                      "created_at": now}
            self.items.transact([
                Check(keys.account_profile_key(account_id), _LIVE),
                Check(keys.membership_person_key(account_id, tenant_id), Exists("PK")),
                Update(keys.pat_counter_key(account_id), [Set("type", "pat_count"), Add("live", 1)],
                       Or(NotExists("live"), Lt("live", limit))),
                Put(keys.pat_key(h), {"type": "pat", "token_id": tid, "account_id": account_id, "tenant_id": tenant_id,
                                      "created_at": now}, NotExists("PK")),
                Put(keys.pat_person_key(account_id, tid), person, NotExists("PK")),
                Put(keys.pat_tenant_key(tenant_id, tid), {"type": "pat", "token_id": tid, "account_id": account_id},
                    NotExists("PK")),
            ])
            return person

        # a lost race (a concurrent create took the last slot, a membership or profile write) re-reads and decides again
        return raw, _record(_retrying(attempt))

    def list(self, account_id: str) -> list[dict]:
        check_pat_call(self.scope, "list", account_id)
        found = self._all(keys.account_partition(account_id))
        return [_record(i) for i in sorted(sorted(found, key=lambda i: i["token_id"]), key=lambda i: i["created_at"],
                                           reverse=True)]

    def _all(self, pk: str) -> list[dict]:
        out, start = [], None
        while True:
            page = self.items.query("main", pk, sk_prefix=keys.SK_PAT, start=start)
            out += page.items
            if page.next is None:
                return out
            start = page.next

    def revoke(self, account_id: str, token_id: str) -> dict | None:
        """Revokes one of the person's own tokens (idempotent). None when no such token is theirs."""
        check_pat_call(self.scope, "revoke", account_id)
        tid = _token_id(token_id)
        if tid is None:
            return None

        def attempt() -> dict | None:
            it = self.items.get(keys.pat_person_key(account_id, tid))
            if it is None:
                return None
            if "revoked_at" in it:
                return _record(it)
            now = iso(self.clock())
            self.items.transact([
                Update(keys.pat_person_key(account_id, tid), [Set("revoked_at", now)],
                       And(Exists("PK"), NotExists("revoked_at"))),
                Delete(keys.pat_key(it["token_hash"]), Or(NotExists("PK"), Eq("account_id", account_id))),
                Update(keys.pat_counter_key(account_id), [Add("live", -1)], Gt("live", 0)),
            ])
            return _record({**it, "revoked_at": now})

        return _retrying(attempt)

    def lookup(self, raw: str) -> TokenRef | None:
        """Hash, then ONE addressed read; only a live token of a live account matches. A malformed value never
        reaches the store."""
        check_pat_call(self.scope, "lookup")
        if not isinstance(raw, str) or not well_formed(raw):
            return None
        it = self.items.get(keys.pat_key(hash_token(raw)))
        if it is None or not self._live(it["account_id"]):
            return None
        return TokenRef(it["token_id"], it["account_id"], it["tenant_id"])

    def touch(self, ref: TokenRef) -> None:
        """Bumps last_used_at, at most once per TOUCH_EVERY; never recreates a token removed in the meantime."""
        check_pat_call(self.scope, "touch", ref.account_id)
        tid = _token_id(ref.token_id)
        if tid is None:
            return
        now = self.clock()
        try:
            self.items.write(Update(keys.pat_person_key(ref.account_id, tid), [Set("last_used_at", iso(now))],
                                    And(Exists("PK"), Or(NotExists("last_used_at"),
                                                         Lt("last_used_at", iso(now - pats.TOUCH_EVERY))))))
        except ConditionFailed:
            pass  # used within the window, or gone

    def delete_for_tenant(self, tenant_id: str) -> int:
        """System: remove every token pinned to `tenant_id` (an organisation's deletion), live or revoked, and free
        the live ones' slots in their people's caps. Returns how many it removed."""
        check_pat_call(self.scope, "delete_for_tenant", tenant_id)
        removed = 0
        for ptr in self._all(keys.tenant_partition(tenant_id)):
            aid, tid = ptr["account_id"], ptr["token_id"]

            def attempt(aid=aid, tid=tid) -> int:
                it = self.items.get(keys.pat_person_key(aid, tid))
                if it is None:   # the person's deletion removed it; only the pointer may be left
                    self.items.write(Delete(keys.pat_tenant_key(tenant_id, tid)))
                    return 0
                acts = pat_removal(aid, it)
                if "revoked_at" in it:
                    acts[0] = Delete(acts[0].key, Exists("revoked_at"))
                else:
                    acts[0] = Delete(acts[0].key, And(Exists("PK"), NotExists("revoked_at")))
                    acts.append(Update(keys.pat_counter_key(aid), [Add("live", -1)], Gt("live", 0)))
                self.items.transact(acts)
                return 1

            removed += _retrying(attempt)
        return removed

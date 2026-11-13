"""MCP personal access tokens (PATs): static bearer tokens for MCP clients that cannot do an OAuth redirect.

- Format: `arpat_` + `secrets.token_urlsafe(32)` (256 bits). The prefix makes a leaked token easy to recognise and
  keeps it visually and mechanically distinct from a JWT.
- Only `sha256(raw)` is stored (Postgres: `mcp_tokens.token_hash`, migration 0009; items: store/item/pats.py). The raw
  value is returned once by `create` and is never retrievable, logged or audited. Lookup hashes first, then does one
  equality match / addressed read on the hash (pre-auth, since the person is not known yet); there is never a scan
  over raw values.
- A token is pinned to one account and one organisation at issuance. It carries no scopes of its own: the MCP server
  derives them on every request from the person's LIVE role in that organisation, so a role change or removal takes
  effect immediately on old tokens.
- `PatStore` is the Postgres implementation (wrapped as the PatRepo port by store/postgres.py); callers use `PatAccess`
  over the storage port, which works the same on every backend (REMEDIATION_STORE).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass

from sqlalchemy import text

from ..store.scopes import PersonScope, PreAuthScope

PREFIX = "arpat_"
_SHAPE = re.compile(r"^arpat_[A-Za-z0-9_-]{43}$")
MAX_ACTIVE = 25                     # live (unrevoked) tokens per person
TOUCH_EVERY = dt.timedelta(minutes=1)


class TokenLimit(Exception):
    pass


class NotAMember(Exception):
    pass


def looks_like_pat(token: str) -> bool:
    """Claims to be a PAT (prefix only): such a bearer never falls through to JWT validation."""
    return token.startswith(PREFIX)


def well_formed(token: str) -> bool:
    return bool(_SHAPE.fullmatch(token))


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


@dataclass(frozen=True)
class TokenRef:
    token_id: str
    account_id: str
    tenant_id: str


def _row(r) -> dict:
    iso = lambda v: v.isoformat() if v else None   # noqa: E731
    return {"id": str(r.id), "label": r.label, "tenant_id": str(r.tenant_id), "created_at": iso(r.created_at),
            "last_used_at": iso(r.last_used_at), "revoked_at": iso(r.revoked_at), "revoked": r.revoked_at is not None}


class PatStore:
    def __init__(self, db):
        self.db = db

    def create(self, account_id: str, tenant_id: str, label: str) -> tuple[str, dict]:
        """Returns (raw token, shown once; the stored record without any secret)."""
        raw, tid = PREFIX + secrets.token_urlsafe(32), str(uuid.uuid4())
        with self.db.account(account_id) as c:
            if c.execute(text("SELECT 1 FROM memberships WHERE tenant_id = :t AND account_id = :a"),
                         {"t": tenant_id, "a": account_id}).first() is None:
                raise NotAMember(tenant_id)
            # serialise one person's concurrent creates so the cap holds
            c.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('mcp_tokens:' || :a, 0))"), {"a": account_id})
            live = c.execute(text("SELECT count(*) FROM mcp_tokens WHERE account_id = :a AND revoked_at IS NULL"),
                             {"a": account_id}).scalar()
            if live >= MAX_ACTIVE:
                raise TokenLimit(MAX_ACTIVE)
            r = c.execute(text("INSERT INTO mcp_tokens(id, account_id, tenant_id, token_hash, label) "
                               "VALUES (:i, :a, :t, :h, :l) RETURNING *"),
                          {"i": tid, "a": account_id, "t": tenant_id, "h": hash_token(raw), "l": label}).first()
        return raw, _row(r)

    def list(self, account_id: str) -> list[dict]:
        with self.db.account(account_id) as c:
            rows = c.execute(text("SELECT * FROM mcp_tokens WHERE account_id = :a ORDER BY created_at DESC, id"),
                             {"a": account_id}).all()
        return [_row(r) for r in rows]

    def revoke(self, account_id: str, token_id: str) -> dict | None:
        """Revokes one of the person's own tokens (idempotent). None when no such token is theirs."""
        try:
            token_id = str(uuid.UUID(token_id))
        except ValueError:
            return None
        with self.db.account(account_id) as c:
            r = c.execute(text("UPDATE mcp_tokens SET revoked_at = coalesce(revoked_at, now()) "
                               "WHERE id = :i AND account_id = :a RETURNING *"), {"i": token_id, "a": account_id}).first()
        return _row(r) if r else None

    def lookup(self, raw: str) -> TokenRef | None:
        if not well_formed(raw):
            return None
        with self.db.system() as c:
            r = c.execute(text("SELECT token_id, account_id, tenant_id FROM mcp_token_lookup(:h)"),
                          {"h": hash_token(raw)}).first()
        return TokenRef(str(r.token_id), str(r.account_id), str(r.tenant_id)) if r else None

    def touch(self, ref: TokenRef) -> None:
        """Bumps last_used_at, at most once per TOUCH_EVERY (enough for "last used 2 days ago")."""
        with self.db.account(ref.account_id) as c:
            c.execute(text("UPDATE mcp_tokens SET last_used_at = now() WHERE id = :i AND account_id = :a "
                           "AND (last_used_at IS NULL OR last_used_at < now() - make_interval(secs => :s))"),
                      {"i": ref.token_id, "a": ref.account_id, "s": TOUCH_EVERY.total_seconds()})


class PatAccess:
    """The PAT calls the token routes and the MCP server make, on any Store (the PatRepo port), each bound to the
    narrowest scope: `lookup` pre-auth (the bearer's person is not known yet); everything else as the token's own
    person, so a call can only ever reach that person's tokens."""

    def __init__(self, store):
        self.store = store

    def _mine(self, account_id: str):
        return self.store.bind(PersonScope(str(account_id))).pats

    def create(self, account_id: str, tenant_id: str, label: str) -> tuple[str, dict]:
        return self._mine(account_id).create(str(account_id), str(tenant_id), label)

    def list(self, account_id: str) -> list[dict]:
        return self._mine(account_id).list(str(account_id))

    def revoke(self, account_id: str, token_id: str) -> dict | None:
        return self._mine(account_id).revoke(str(account_id), token_id)

    def lookup(self, raw: str) -> TokenRef | None:
        return self.store.bind(PreAuthScope()).pats.lookup(raw)

    def touch(self, ref: TokenRef) -> None:
        self._mine(ref.account_id).touch(ref)

"""Per-scope DynamoDB credentials (spec 3.2): STS AssumeRole on the data role with session tags.

`ScopedCredentialVendor.credentials_for(tenant_id, account_id, email_key, identity_key)` assumes the data role
(store.iam.data_role_policy) tagged with the four keys, so IAM `dynamodb:LeadingKeys` confines the session to that
tenant's and that person's partitions. Sessions are cached per full tuple until 60 s before they expire.

Tag values are checked before any call. The policy patterns are `StringLike` prefixes (`T#${tag}*`), so an empty tag
would widen `T#*` to every tenant; empty, wildcard (`*`, `?`) and `#`-bearing values are refused. A key the caller does
not have (no tenant for a person scope) is sent as NO_VALUE, which cannot prefix a real id (uuid or hex hash), so its
pattern matches no partition.

Credential material (secret key, session token, even the access key id) never reaches a log line, a repr or an error
message raised here.

`ScopedCredentialStore` wraps the DynamoDB `ItemBackedStore` (open_store, when ARACHNE_SCOPED_CREDENTIALS=1): a scope
naming a person or a tenant is bound over a DynamoDB client made from that scope's vended credentials; pre-auth and
system scopes stay on the base (execution role) client.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re
import threading
from collections.abc import Callable

from remediation.store.scopes import PersonScope, Scope, TenantScope

log = logging.getLogger(__name__)

TAG_KEYS = ("tenant_id", "account_id", "email_key", "identity_key")
NO_VALUE = "-none-"  # a tag for an absent key; refused as caller input, so it cannot be forged
REFRESH_BEFORE = dt.timedelta(seconds=60)
# STS session-tag value charset, minus space, `=` and wildcards; at most 256 characters
_TAG_VALUE = re.compile(r"[A-Za-z0-9_.:/+@-]{1,256}")


def _tag_value(name: str, value) -> str:
    if value is None:
        return NO_VALUE
    if not isinstance(value, str) or value == NO_VALUE or not _TAG_VALUE.fullmatch(value):
        raise ValueError(f"{name} is not a usable session tag value")
    return value


class ScopedCredentialVendor:
    """`sts` is a boto3 STS client (the caller's own role must allow sts:AssumeRole and sts:TagSession on `role_arn`);
    `ttl_s` the session length (900..3600; role chaining caps it at one hour); `clock` returns an aware datetime."""

    def __init__(self, sts, role_arn: str, ttl_s: int = 900, clock: Callable[[], dt.datetime] | None = None):
        if not 900 <= int(ttl_s) <= 3600:
            raise ValueError("ttl_s must be between 900 and 3600 seconds")
        self._sts, self.role_arn, self.ttl_s = sts, role_arn, int(ttl_s)
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._cache: dict[tuple[str, str, str, str], dict] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return f"ScopedCredentialVendor(role_arn={self.role_arn!r}, ttl_s={self.ttl_s}, cached={len(self._cache)})"

    @staticmethod
    def session_name(tenant_id: str, account_id: str, email_key: str, identity_key: str) -> str:
        """Deterministic and free of ids or keys (CloudTrail shows it): a hash of the tag tuple."""
        digest = hashlib.sha256("\x00".join((tenant_id, account_id, email_key, identity_key)).encode()).hexdigest()
        return f"arachne-data-{digest[:32]}"

    def credentials_for(self, tenant_id: str | None, account_id: str, email_key: str, identity_key: str) -> dict:
        """boto3 client keyword credentials (`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`) plus
        `expiration`, for a data-role session tagged with these four keys."""
        return self._vend(tenant_id, account_id, email_key, identity_key)

    def _vend(self, tenant_id, account_id, email_key, identity_key) -> dict:
        tags = tuple(_tag_value(k, v) for k, v in zip(TAG_KEYS, (tenant_id, account_id, email_key, identity_key)))
        name = self.session_name(*tags)
        with self._lock:
            now = self._clock()
            hit = self._cache.get(tags)
            if hit is not None and now < hit["expiration"] - REFRESH_BEFORE:
                log.debug("scoped data credentials cache hit (session %s)", name)
                return hit
            try:
                resp = self._sts.assume_role(
                    RoleArn=self.role_arn, RoleSessionName=name, DurationSeconds=self.ttl_s,
                    Tags=[{"Key": k, "Value": v} for k, v in zip(TAG_KEYS, tags)],
                    TransitiveTagKeys=list(TAG_KEYS))
            except Exception as e:
                code = getattr(e, "response", {}).get("Error", {}).get("Code", type(e).__name__)
                log.warning("assuming the scoped data role failed (session %s): %s", name, code)
                raise
            c = resp["Credentials"]
            creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                     "aws_session_token": c["SessionToken"], "expiration": c["Expiration"]}
            self._cache[tags] = creds
            log.info("issued scoped data credentials (session %s, expires %s)", name, creds["expiration"].isoformat())
            return creds


class ScopedCredentialStore:
    """`Store` whose person and tenant scopes run on vended data-role credentials (spec 3.2's bootstrap order: the
    person's (email_key, identity_key) come from `keys_for` on the base store first, then the tagged role is assumed).
    `items_for(creds)` builds the ItemStore over a client made from those credentials. Audit, blobs, salt, clock and
    TTLs are the base store's (the audit table is written only on the audit-append path, never by the data role)."""

    def __init__(self, base, vendor, items_for: Callable[[dict], object]):
        self.base, self.vendor, self._items_for = base, vendor, items_for
        self._stores: dict[str, object] = {}  # access key id -> ItemBackedStore over that session's client
        self._lock = threading.Lock()

    def __getattr__(self, name):
        if name in ("base", "vendor", "_items_for", "_stores", "_lock"):
            raise AttributeError(name)
        return getattr(self.base, name)

    def bind(self, scope: Scope):
        if isinstance(scope, PersonScope) or (isinstance(scope, TenantScope) and scope.account_id is not None):
            aid = scope.account_id
            try:
                ek, ik = self.base.bind(scope).ledger.keys_for(aid)
            except LookupError:  # a deleted account has no keys; its session reaches no usage partition
                ek = ik = None
            tenant = scope.tenant_id if isinstance(scope, TenantScope) else None
            creds = self._vend(tenant, aid, ek, ik)
        elif isinstance(scope, TenantScope):  # a bearer/service principal: tenant partitions only
            creds = self._vend(scope.tenant_id, None, None, None)
        else:  # PreAuthScope, SystemScope: the execution role (pre-auth or the job's system role)
            return self.base.bind(scope)
        return self._store_for(creds).bind(scope)

    def _vend(self, tenant, account, ek, ik) -> dict:
        """`credentials_for`, but admitting None for an absent person key (sent as NO_VALUE)."""
        if hasattr(self.vendor, "_vend"):
            return self.vendor._vend(tenant, account, ek, ik)
        return self.vendor.credentials_for(tenant, account, ek, ik)

    def _store_for(self, creds: dict):
        from remediation.store.item import ItemBackedStore
        key = creds["aws_access_key_id"]
        with self._lock:
            store = self._stores.get(key)
            if store is None:
                b = self.base
                store = ItemBackedStore(self._items_for(creds), b.salt, backend=b.backend, clock=b.clock,
                                        audit=b.audit, blobs=b.blobs, session_ttl=b.session_ttl,
                                        backoff_base=b._queue_kw.get("backoff_base"))
                self._stores = {k: v for k, v in self._stores.items() if k in self._live_keys()}
                self._stores[key] = store
            return store

    def _live_keys(self) -> set[str]:
        cache = getattr(self.vendor, "_cache", None)
        return {c["aws_access_key_id"] for c in cache.values()} if isinstance(cache, dict) else set(self._stores)

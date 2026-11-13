"""Who a storage call acts for. Every repo call carries exactly one scope; adapters enforce it."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TenantScope:
    tenant_id: str
    account_id: str | None = None


@dataclass(frozen=True)
class PersonScope:
    account_id: str


@dataclass(frozen=True)
class PreAuthScope:
    """Before the caller is known: identity/email lookup, session lookup, invite acceptance."""


@dataclass(frozen=True)
class SystemScope:
    purpose: str


Scope = TenantScope | PersonScope | PreAuthScope | SystemScope


# Guards shared by every adapter. Each raises ScopeViolation (callers map it to not_found) unless the bound scope may
# act on the given id. SystemScope is never implied: a guard admits it only when `system=True`.
def _violation():
    from remediation.store.errors import ScopeViolation
    return ScopeViolation("outside the bound scope")


def acting_person(scope: Scope) -> str | None:
    """The person a scope acts for: PersonScope, or a TenantScope carrying an account_id."""
    if isinstance(scope, PersonScope):
        return scope.account_id
    if isinstance(scope, TenantScope):
        return scope.account_id
    return None


def require_person(scope: Scope, account_id: str, *, tenant_id: str | None = None, preauth: bool = False,
                   system: bool = False) -> None:
    """The scope acts for `account_id` (or, when given, is the TenantScope of `tenant_id`, or pre-auth / system)."""
    if account_id is not None and acting_person(scope) == str(account_id):
        return
    if tenant_id is not None and isinstance(scope, TenantScope) and scope.tenant_id == str(tenant_id):
        return
    if (preauth and isinstance(scope, PreAuthScope)) or (system and isinstance(scope, SystemScope)):
        return
    raise _violation()


def require_tenant(scope: Scope, tenant_id: str, actor_id: str | None = None, *, system: bool = False,
                   bound_actor: bool = False) -> None:
    """The scope is `tenant_id`'s TenantScope; when it names a person, that person is `actor_id`. With
    `bound_actor=True` it must name a person, and that person must be `actor_id`: an action taken *as* a member
    (invite, set_role) never trusts a caller-supplied actor id."""
    if system and isinstance(scope, SystemScope):
        return
    if not isinstance(scope, TenantScope) or scope.tenant_id != str(tenant_id):
        raise _violation()
    if bound_actor and (scope.account_id is None or actor_id is None):
        raise _violation()
    if actor_id is not None and scope.account_id is not None and scope.account_id != str(actor_id):
        raise _violation()


def require_preauth(scope: Scope, *, system: bool = True) -> None:
    if not (isinstance(scope, PreAuthScope) or (system and isinstance(scope, SystemScope))):
        raise _violation()


def require_system(scope: Scope) -> None:
    if not isinstance(scope, SystemScope):
        raise _violation()


def _check_ids(ids) -> None:
    for i in ids:
        if not isinstance(i, str) or not i or "#" in i:
            raise _violation()


def check_account_call(scope: Scope, method: str, *ids: str) -> None:
    """AccountRepo's scope rules, shared by every adapter. `ids` are the method's leading id arguments in order (for
    sign_in / account_by_identity: the provider). Every id must be a non-empty string without `#`, so no argument
    can reach another key prefix (`IDENT#<provider>#<subject>` is unambiguous only while providers have no `#`):
      - sign_in, account_by_identity, account_by_email: pre-auth (or system); they return one account, never rows.
      - get(account_id): that person, pre-auth (session / sign-in resolution) or system.
      - create_org, accept_invite, delete_account, owned_tenants, count_owned, seats (account_id): that person only.
      - is_member(account_id, tenant_id): that person, that tenant, or system.
      - is_frozen(tenant_id): that tenant, or system.
      - invite / set_role (tenant_id, actor_id): that tenant's scope, which must name the actor (a tenant scope with
        no person attached is refused: the actor is the verified principal, never an argument alone).
      - purge_expired_tombstones, finish_deletions: system only."""
    _check_ids(ids)
    if method in ("sign_in", "account_by_identity", "account_by_email"):
        require_preauth(scope)
    elif method == "get":
        require_person(scope, ids[0], preauth=True, system=True)
    elif method in ("create_org", "accept_invite", "delete_account", "owned_tenants", "count_owned", "seats"):
        require_person(scope, ids[0])
    elif method == "is_member":
        require_person(scope, ids[0], tenant_id=ids[1], system=True)
    elif method == "is_frozen":
        require_tenant(scope, ids[0], system=True)
    elif method in ("invite", "set_role"):
        require_tenant(scope, ids[0], ids[1], bound_actor=True)
    elif method in ("purge_expired_tombstones", "finish_deletions"):
        require_system(scope)
    else:
        raise _violation()


def check_session_call(scope: Scope, method: str, *ids: str) -> None:
    """SessionRepo's scope rules, shared by every adapter (ids as in check_account_call):
      - lookup(raw), revoke(raw): pre-auth or system (the cookie holder is not known yet; the raw value is only ever
        hashed, so it is not an id).
      - create, revoke_all, memberships, principal (account_id): that person, or system."""
    _check_ids(ids)
    if method in ("lookup", "revoke"):
        require_preauth(scope)
    elif method in ("create", "revoke_all", "memberships", "principal"):
        require_person(scope, ids[0], system=True)
    else:
        raise _violation()


def check_pat_call(scope: Scope, method: str, *ids: str) -> None:
    """PatRepo's scope rules, shared by every adapter (ids as in check_account_call):
      - lookup(raw): pre-auth or system (the bearer's person is not known yet; the raw value is only ever hashed, so
        it is not an id).
      - create, list, revoke, touch (account_id, ...): that person ONLY. Nobody else, not even system, issues, lists
        or revokes a person's tokens.
      - delete_for_tenant(tenant_id): system only (an organisation's deletion)."""
    _check_ids(ids)
    if method == "lookup":
        require_preauth(scope)
    elif method in ("create", "list", "revoke", "touch"):
        require_person(scope, ids[0])
    elif method == "delete_for_tenant":
        require_system(scope)
    else:
        raise _violation()


LEDGER_PERSON_METHODS = ("keys_for", "reserve", "reserve_ops", "transfer", "consume", "is_overage", "release",
                         "mark_awaiting", "status", "request_more")
LEDGER_SYSTEM_METHODS = ("reap", "list_requests", "grant", "decline")


def check_ledger_call(scope: Scope, method: str, *ids: str) -> None:
    """UsageLedger's scope rules (the Postgres wrapper's LEDGER_RULES): the person-keyed methods (ids: account_id,
    then job ids) are that person's, or system's (worker, reaper); reap, list_requests, grant and decline are system
    only."""
    _check_ids(ids)
    if method in LEDGER_PERSON_METHODS:
        require_person(scope, ids[0], system=True)
    elif method in LEDGER_SYSTEM_METHODS:
        require_system(scope)
    else:
        raise _violation()


def check_rate_limit_call(scope: Scope, account_id: str, bucket: str) -> None:
    """RateLimiter.take: that person's own buckets, or system (the MCP interceptor); bucket names have no `#`."""
    _check_ids((account_id, bucket))
    require_person(scope, account_id, system=True)


QUEUE_TENANT_METHODS = ("enqueue", "find", "claim_specific", "heartbeat", "complete", "fail", "get", "list", "event",
                        "events", "reconcile_running")
QUEUE_SYSTEM_METHODS = ("claim", "reap", "live_ids")


def check_queue_call(scope: Scope, method: str, *ids: str) -> None:
    """JobQueue's scope rules (the Postgres wrapper's QUEUE_RULES): the tenant-keyed methods (ids: tenant_id, then
    project / job / account ids) are that tenant's, or system's (worker, dispatcher); claim, reap and live_ids span
    every tenant and are system only."""
    _check_ids(ids)
    if method in QUEUE_TENANT_METHODS:
        require_tenant(scope, ids[0], system=True)
    elif method in QUEUE_SYSTEM_METHODS:
        require_system(scope)
    else:
        raise _violation()


def check_approval_call(scope: Scope, *ids: str) -> None:
    """ApprovalRepo: the tenant's (ids: tenant_id, then job id), or system's."""
    _check_ids(ids)
    require_tenant(scope, ids[0], system=True)


PLAN_PUBLIC_METHODS = ("get", "list")  # the plan catalog is public (Postgres: plans_read USING (true))
BILLING_PERSON_METHODS = ("get_customer", "subscription")
BILLING_SYSTEM_METHODS = ("put_customer", "record_event", "mark_processed", "apply_subscription", "expire",
                          "record_invoice", "usage_report")


def check_plan_call(scope: Scope, method: str, *ids: str) -> None:
    """PlanRepo: get / list from any scope; account_plan(account_id) is that person's, or system's (the webhook
    and the ledger's system paths); seed_plans is system only (deploy)."""
    _check_ids(ids)
    if method in PLAN_PUBLIC_METHODS:
        return
    if method == "account_plan":
        require_person(scope, ids[0], system=True)
    elif method == "seed_plans":
        require_system(scope)
    else:
        raise _violation()


def check_billing_call(scope: Scope, method: str, *ids: str) -> None:
    """BillingRepo (the migration 0007/0008 definer functions were all usage_assert_system): a person reads their own
    customer id and subscription (entitlements); everything the webhook, the sweep and usage reporting do is system
    only. Ids (account, provider, event, invoice, idempotency key) land in keys, so none may contain `#`."""
    _check_ids(ids)
    if method in BILLING_PERSON_METHODS:
        require_person(scope, ids[0], system=True)
    elif method in BILLING_SYSTEM_METHODS:
        require_system(scope)
    else:
        raise _violation()


TENANT_SYSTEM_METHODS = ("create_tenant", "list_tenants")


def check_tenant_call(scope: Scope, method: str, *ids: str) -> None:
    """TenantRepo: create_tenant and list_tenants span every tenant and are system only (legacy: the admin insert and
    the list_tenants() definer function); meta(tenant_id) is that tenant's, or system's."""
    _check_ids(ids)
    if method in TENANT_SYSTEM_METHODS:
        require_system(scope)
    elif method == "meta":
        require_tenant(scope, ids[0], system=True)
    else:
        raise _violation()


def check_tenant_data_call(scope: Scope, *ids: str) -> None:
    """ProjectRepo, FindingRepo, WebhookDeliveryRepo (RLS tenant_isolation on projects, findings, webhook_deliveries):
    the tenant's own (ids: tenant_id, then every other value that lands in a key: project id, repo, package, version,
    advisory, delivery id), or system's (worker, webhook receiver, advisory fan-out)."""
    _check_ids(ids)
    require_tenant(scope, ids[0], system=True)


def check_sync_call(scope: Scope, *ids: str) -> None:
    """SyncRunRepo: upstream data syncs are global, not tenant data; system only (ids: the source name)."""
    _check_ids(ids)
    require_system(scope)


def as_id(v):
    """An id argument as the guards see it: a uuid.UUID becomes its string; anything else is passed through unchanged
    (so None, ints or empty values reach `_check_ids` and are refused, instead of becoming "None")."""
    import uuid
    return str(v) if isinstance(v, uuid.UUID) else v

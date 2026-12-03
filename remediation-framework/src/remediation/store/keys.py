"""Key builders, one per row of the spec 1.2 item-layout tables. Arguments are inserted verbatim: callers pass
already-normalised values (email exact form, hashes, ids). GSI attribute values and rows without their own key
(running-lease index, advisory feed) belong to the repositories that write those items."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from remediation.store.items import ItemKey


def shard(value: str, n: int = 8) -> int:
    """Stable shard number: sha256(value) mod n (Python's hash() is salted per process, so never used here)."""
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest(), 16) % n


def period_of(ts: datetime) -> str:
    """The ledger period `yyyy-mm` of an aware timestamp, in UTC. Naive datetimes are refused as ambiguous."""
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError("period_of needs a timezone-aware datetime")
    return ts.astimezone(timezone.utc).strftime("%Y-%m")


def _main(pk: str, sk: str) -> ItemKey:
    return ItemKey("main", pk, sk)


# main ---------------------------------------------------------------------------------------------------------------
# Partitions and SK prefixes that repositories query (`query("main", tenant_partition(t), sk_prefix=SK_MEMBERSHIP)`).
SK_MEMBERSHIP = "MEM#"
SK_IDENTITY = "IDENT#"
SK_SESSION = "SESS#"
SK_INVITE = "INVITE#"
SK_PROJECT = "PROJ#"
SK_RATE_LIMIT = "RL#"
SK_PAT = "PAT#"
PAT_COUNTER_SK = "PATCOUNT"  # not under SK_PAT: a `PAT#` query lists tokens only


FEEDBACK_PK = "FEEDBACK"              # public landing-page feedback: no tenant, no account
SK_FEEDBACK = "MSG#"


def feedback_key(ts: str, feedback_id: str) -> ItemKey:
    return _main(FEEDBACK_PK, f"{SK_FEEDBACK}{ts}#{feedback_id}")


def feedback_day_key(day: str) -> ItemKey:
    return _main(FEEDBACK_PK, f"DAY#{day}")


def account_partition(a: str) -> str:
    """The person partition `A#a` (profile, identities, memberships, sessions, limits, rate-limit buckets)."""
    return f"A#{a}"


def tenant_partition(t: str) -> str:
    """The organisation partition `T#t` (meta, memberships, invitations, projects, ...)."""
    return f"T#{t}"


def tenant_meta_key(t: str) -> ItemKey:
    return _main(tenant_partition(t), "META")


def membership_tenant_key(t: str, a: str) -> ItemKey:
    return _main(tenant_partition(t), f"{SK_MEMBERSHIP}{a}")


def membership_person_key(a: str, t: str) -> ItemKey:
    return _main(account_partition(a), f"{SK_MEMBERSHIP}{t}")


def account_profile_key(a: str) -> ItemKey:
    return _main(account_partition(a), "PROFILE")


def identity_person_key(a: str, provider: str, subject: str) -> ItemKey:
    return _main(account_partition(a), f"{SK_IDENTITY}{provider}#{subject}")


def email_sentinel_key(email_exact: str) -> ItemKey:
    return _main(f"EMAIL#{email_exact}", "EMAIL")


def identity_sentinel_key(provider: str, subject: str) -> ItemKey:
    return _main(f"IDENT#{provider}#{subject}", "IDENT")


def tombstone_key(key_hash: str, period: str) -> ItemKey:
    return _main(f"TOMB#{key_hash}", f"P#{period}")


def invitation_key(t: str, invite_id: str) -> ItemKey:
    return _main(tenant_partition(t), f"{SK_INVITE}{invite_id}")


def invite_token_key(token_sha256: str) -> ItemKey:
    return _main(f"INVTOK#{token_sha256}", "INVTOK")


def session_key(cookie_sha256: str) -> ItemKey:
    return _main(f"SESS#{cookie_sha256}", "SESS")


def session_person_key(a: str, cookie_sha256: str) -> ItemKey:
    return _main(account_partition(a), f"{SK_SESSION}{cookie_sha256}")


def pat_key(token_sha256: str) -> ItemKey:
    """The lookup item of an MCP personal access token, addressed by the SHA-256 of the raw token only."""
    return _main(f"PAT#{token_sha256}", "PAT")


def pat_person_key(a: str, token_id: str) -> ItemKey:
    return _main(account_partition(a), f"{SK_PAT}{token_id}")


def pat_tenant_key(t: str, token_id: str) -> ItemKey:
    """The organisation's pointer to a token pinned to it (its deletion removes them without a scan)."""
    return _main(tenant_partition(t), f"{SK_PAT}{token_id}")


def pat_counter_key(a: str) -> ItemKey:
    """The person's live (unrevoked) token count, the MAX_ACTIVE cap's condition."""
    return _main(account_partition(a), PAT_COUNTER_SK)


def project_key(t: str, p: str) -> ItemKey:
    return _main(tenant_partition(t), f"{SK_PROJECT}{p}")


def repo_unique_key(t: str, repo: str) -> ItemKey:
    return _main(tenant_partition(t), f"REPO#{repo}")


def connection_key(t: str, c: str) -> ItemKey:
    return _main(tenant_partition(t), f"CONN#{c}")


def finding_key(t: str, p: str, pkg: str, ver: str, advisory: str) -> ItemKey:
    return _main(tenant_partition(t), f"FIND#{p}#{pkg}#{ver}#{advisory}")


def dependency_key(t: str, p: str, eco: str, name: str) -> ItemKey:
    return _main(tenant_partition(t), f"DEP#{p}#{eco}#{name}")


def job_key(t: str, j: str) -> ItemKey:
    return _main(tenant_partition(t), f"JOB#{j}")


def job_idempotency_key(t: str, key: str) -> ItemKey:
    return _main(tenant_partition(t), f"IDEMP#{key}")


def job_event_key(t: str, j: str, ts: str, seq: int | str) -> ItemKey:
    """`seq` orders events of one timestamp: pass it fixed-width (the queue uses 12 digits) so SK order holds."""
    return _main(f"T#{t}#JOB#{j}", f"EV#{ts}#{seq}")


def approval_key(t: str, j: str, kind: str) -> ItemKey:
    return _main(tenant_partition(t), f"APPR#{j}#{kind}")


def webhook_delivery_key(t: str, delivery_id: str) -> ItemKey:
    return _main(tenant_partition(t), f"WHD#{delivery_id}")


def sync_run_key(source: str, finished_at: str, run_id: str) -> ItemKey:
    return _main(f"SYNC#{source}", f"{finished_at}#{run_id}")


# One summary item per sync source `SYNCSRC/SRC#<source>` (last ok / last failed finish times), so `last()` and
# `status()` read every source without a scan. Not in spec 1.2 (Task 36).
SYNC_SOURCES_PARTITION = "SYNCSRC"


def sync_source_key(source: str) -> ItemKey:
    return _main(SYNC_SOURCES_PARTITION, f"SRC#{source}")


def findings_index_pk(t: str) -> str:
    """GSI2 partition of a tenant's findings (`<severity rank>#<first_seen>` sort key)."""
    return f"T#{t}#FIND"


def dependency_index_pk(eco: str, name: str) -> str:
    """GSI1 partition of the cross-tenant dependency inventory (advisory fan-out, system role only)."""
    return f"DEP#{eco}#{name}"


TENANTS_INDEX_PK = "TENANTS"  # GSI1 partition listing every tenant meta (system role only)


def limits_key(a: str) -> ItemKey:
    """Per-person serialisation point for seat and repo limits (spec 2.5): its `v` is bumped by invite / connect."""
    return _main(account_partition(a), "LIMITS")


def rate_limit_key(a: str, bucket: str) -> ItemKey:
    """Token bucket (GCRA `tat`) of one person's rate limit."""
    return _main(account_partition(a), f"{SK_RATE_LIMIT}{bucket}")


def rate_limit_day_key(a: str, bucket: str, day: str) -> ItemKey:
    """Per-UTC-day counter of the same bucket (`yyyy-mm-dd`), when the limit has a daily cap."""
    return _main(account_partition(a), f"{SK_RATE_LIMIT}{bucket}#D#{day}")


# ledger -------------------------------------------------------------------------------------------------------------
def email_counter_key(ek: str, period: str) -> ItemKey:
    return ItemKey("ledger", f"U#E#{ek}", f"P#{period}")


def identity_counter_key(ik: str, period: str) -> ItemKey:
    return ItemKey("ledger", f"U#I#{ik}", f"P#{period}")


def pair_counter_key(ek: str, ik: str, period: str) -> ItemKey:
    return ItemKey("ledger", f"U#P#{ek}#{ik}", f"P#{period}")


def counter_keys(ek: str, ik: str, period: str) -> tuple[ItemKey, ItemKey, ItemKey]:
    """The three counters every ledger transition updates (spec 2.1 inclusion-exclusion): email, identity, pair."""
    return email_counter_key(ek, period), identity_counter_key(ik, period), pair_counter_key(ek, ik, period)


def reservation_key(ek: str, job_id: str) -> ItemKey:
    return ItemKey("ledger", f"U#E#{ek}", f"R#{job_id}")


def usage_event_key(ek: str, ts: str, kind: str, ref: str) -> ItemKey:
    return ItemKey("ledger", f"U#E#{ek}", f"EV#{ts}#{kind}#{ref}")


def usage_request_key(ek: str, request_id: str) -> ItemKey:
    return ItemKey("ledger", f"U#E#{ek}", f"REQ#{request_id}")


def usage_request_ref_key(request_id: str) -> ItemKey:
    """Request id -> its email key (`ek`), so an admin's grant / decline (which only has the id) reads the request
    strongly consistently instead of through the eventually consistent `REQS#` index. Not in spec 1.2 (Task 31)."""
    return ItemKey("ledger", f"REQID#{request_id}", "REQID")


def pending_request_keys(ek: str, ik: str) -> tuple[ItemKey, ItemKey]:
    """Both pending-request sentinels (at most one pending request per person, by either key)."""
    return ItemKey("ledger", f"U#E#{ek}", "REQPENDING"), ItemKey("ledger", f"U#I#{ik}", "REQPENDING")


# billing ------------------------------------------------------------------------------------------------------------
def plan_key(code: str) -> ItemKey:
    return ItemKey("billing", f"PLAN#{code}", "PLAN")


def account_plan_key(a: str) -> ItemKey:
    return ItemKey("billing", account_partition(a), "PLAN")


def billing_customer_key(a: str) -> ItemKey:
    return ItemKey("billing", account_partition(a), "CUSTOMER")


def subscription_key(a: str) -> ItemKey:
    return ItemKey("billing", account_partition(a), "SUB")


def invoice_key(a: str, provider_invoice_id: str) -> ItemKey:
    return ItemKey("billing", account_partition(a), f"INVOICE#{provider_invoice_id}")


def invoice_sentinel_key(provider_invoice_id: str) -> ItemKey:
    """Spec 1.2 names the sentinel PK `INV#<id>` without an SK; `INV` follows the other sentinels (EMAIL, INVTOK)."""
    return ItemKey("billing", f"INV#{provider_invoice_id}", "INV")


def billing_event_key(provider: str, event_id: str) -> ItemKey:
    return ItemKey("billing", f"BEV#{provider}#{event_id}", "BEV")


def usage_report_key(idempotency_key: str) -> ItemKey:
    return ItemKey("billing", f"UREP#{idempotency_key}", "UREP")


# audit --------------------------------------------------------------------------------------------------------------
def chain_head_key(chain: str) -> ItemKey:
    return ItemKey("audit", f"CH#{chain}", "HEAD")


def audit_entry_key(chain: str, seq: int) -> ItemKey:
    return ItemKey("audit", f"CH#{chain}", f"E#{seq:012d}")


# One registry item `CHAINS/CH#<chain>` per chain, written only in its first-append transaction, so `chains()` can
# enumerate chains without a scan or GSI (spec 1.2). The audit-append IAM role (Task 41) needs PutItem on
# `PK = CHAINS` as well as on `CH#*`.
AUDIT_CHAINS_PARTITION = "CHAINS"


def audit_chain_index_key(chain: str) -> ItemKey:
    return ItemKey("audit", AUDIT_CHAINS_PARTITION, f"CH#{chain}")


# advisories ---------------------------------------------------------------------------------------------------------
def advisory_package_key(eco: str, name: str, advisory_id: str) -> ItemKey:
    return ItemKey("advisories", f"PKG#{eco}#{name}", f"ADV#{advisory_id}")


def advisory_head_key(advisory_id: str) -> ItemKey:
    return ItemKey("advisories", f"ADV#{advisory_id}", "META")


def alias_key(alias: str, advisory_id: str) -> ItemKey:
    return ItemKey("advisories", f"ALIAS#{alias}", f"ADV#{advisory_id}")


def enrichment_key(cve_id: str) -> ItemKey:
    return ItemKey("advisories", f"CVE#{cve_id}", "ENRICH")


def feed_index_pk(day: str, shard: int) -> str:
    """GSI1 partition of the advisory change feed: heads ingested on `day` (yyyy-mm-dd) in `shard` (0..7)."""
    return f"FEED#{day}#{shard}"


# One registry item `FEEDDAYS/DAY#<yyyy-mm-dd>` per feed day that ever held a head, so a reader finds the next (or
# newest) non-empty day with one base-table Query instead of walking the calendar. Not in spec 1.2 (Task 37).
FEED_DAYS_PARTITION = "FEEDDAYS"


def feed_day_key(day: str) -> ItemKey:
    return ItemKey("advisories", FEED_DAYS_PARTITION, f"DAY#{day}")


def explanation_key(advisory_id: str, model: str) -> ItemKey:
    """A cached advisory explanation (MCP advisory_explain), shared across tenants."""
    return ItemKey("advisories", f"EXPL#{advisory_id}#{model}", "META")


# The sync job's high-water marks (the item-backed SyncState), one item. Not in spec 1.2 (Task 37).
SYNC_STATE_KEY = ItemKey("advisories", "SYNCSTATE", "STATE")

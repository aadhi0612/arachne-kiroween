import dataclasses
import inspect

import pytest

from remediation.accounts.sessions import SessionStore
from remediation.accounts.store import AccountStore
from remediation.db import Database
from remediation.metering.ledger import Ledger
from remediation.queue import Queue
from remediation.store import errors, ports
from remediation.store.scopes import PersonScope, PreAuthScope, SystemScope, TenantScope


def test_scopes_are_frozen_and_hashable():
    scopes = [TenantScope("t"), TenantScope("t", "a"), PersonScope("a"), PreAuthScope(), SystemScope("reaper")]
    for s in scopes:
        assert dataclasses.is_dataclass(s)
        hash(s)
        with pytest.raises(dataclasses.FrozenInstanceError):
            s.__setattr__("x", 1)
    assert TenantScope("t").account_id is None
    assert TenantScope("t", "a") == TenantScope("t", "a")
    assert len({PreAuthScope(), PreAuthScope()}) == 1


def test_error_hierarchy():
    for cls in (errors.ScopeViolation, errors.ConditionFailed, errors.TransactionConflict, errors.Busy, errors.Unsupported):
        assert issubclass(cls, errors.StoreError)
    assert errors.TransactionConflict(["a", None]).reasons == ["a", None]
    assert errors.Busy(7).retry_after_s == 7


def _public(cls):
    return {n: f for n, f in inspect.getmembers(cls, inspect.isfunction) if not n.startswith("_")}


# Protocol -> legacy class whose every public method must be mirrored with an identical signature.
FULL = [(ports.AccountRepo, AccountStore), (ports.SessionRepo, SessionStore),
        (ports.UsageLedger, Ledger), (ports.JobQueue, Queue)]
# Protocol -> (legacy class, methods the legacy class provides today)
PARTIAL = [(ports.TenantRepo, Database, ["create_tenant", "list_tenants"]),
           (ports.ProjectRepo, Database, ["add_project", "projects"])]


@pytest.mark.parametrize("proto,legacy", FULL)
def test_every_port_method_matches_legacy_signature(proto, legacy):
    mine = _public(proto)
    for name, fn in _public(legacy).items():
        assert name in mine, f"{proto.__name__} lacks {legacy.__name__}.{name}"
        assert inspect.signature(mine[name]) == inspect.signature(fn), name


@pytest.mark.parametrize("proto,legacy,names", PARTIAL)
def test_partial_ports_match_legacy_signature(proto, legacy, names):
    mine = _public(proto)
    for name in names:
        assert inspect.signature(mine[name]) == inspect.signature(getattr(legacy, name)), name


def test_new_methods_declared():
    assert {"is_member", "owned_tenants", "count_owned", "seats", "account_by_identity", "account_by_email"} <= set(_public(ports.AccountRepo))
    assert "claim_specific" in _public(ports.JobQueue)
    assert inspect.signature(ports.JobQueue.claim_specific).parameters["lease_seconds"].default == 300
    assert set(_public(ports.ApprovalRepo)) == {"insert", "decide", "reopen", "list", "get"}
    assert set(_public(ports.SyncRunRepo)) == {"record", "last", "status"}
    assert set(_public(ports.RateLimiter)) == {"take"}
    assert inspect.signature(ports.SessionRepo.revoke_all) == inspect.signature(SessionStore.revoke_all)
    assert "finish_deletions" in _public(ports.AccountRepo)
    assert set(_public(ports.EmailSender)) == {"send"}
    for name in ("PlanRepo", "BillingRepo", "AuditLog", "AdvisoryRepo", "BlobStore", "ConnectionRepo", "FindingRepo",
                 "WebhookDeliveryRepo", "NotificationRepo"):
        assert hasattr(ports, name), name

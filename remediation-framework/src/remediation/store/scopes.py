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

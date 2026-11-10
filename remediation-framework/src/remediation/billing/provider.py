"""Provider-neutral billing contract. No payment processor is named outside the placeholder module."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Protocol


class BadSignature(Exception):
    """A webhook failed authentication (bad, missing, tampered or stale signature)."""


class PaymentsNotEnabled(Exception):
    """No billing provider is configured: money operations are refused."""


class ConfigError(Exception):
    """Billing configuration that must stop startup."""


@dataclass(frozen=True)
class CheckoutSession:
    url: str
    id: str


@dataclass(frozen=True)
class BillingEvent:
    id: str
    type: str
    account_id: str
    plan_code: str | None = None
    status: str | None = None
    period_end: datetime | None = None
    # when the provider created the event (inside the signed payload; a retry keeps the original): the ordering key
    occurred_at: datetime = field(kw_only=True)


class BillingProvider(Protocol):
    name: str

    def create_customer(self, account_id: str, email: str) -> str: ...
    def start_checkout(self, account_id: str, plan_code: str, success_url: str, cancel_url: str) -> CheckoutSession: ...
    def portal_url(self, account_id: str, return_url: str) -> str: ...
    def parse_webhook(self, headers: Mapping[str, str], body: bytes) -> BillingEvent: ...
    def report_usage(self, account_id: str, qty: int, idempotency_key: str) -> None: ...
    def cancel(self, account_id: str) -> None: ...


class NullProvider:
    """Default: payments are off. Every money method refuses; webhooks can never authenticate."""
    name = "none"

    def _off(self, *a, **k):
        raise PaymentsNotEnabled("payments are not enabled")

    create_customer = start_checkout = portal_url = report_usage = cancel = _off

    def parse_webhook(self, headers, body):
        raise BadSignature("payments are not enabled")

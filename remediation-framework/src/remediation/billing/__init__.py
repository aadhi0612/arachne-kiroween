"""Billing: provider-neutral contract and provider selection."""
from __future__ import annotations
import os
from .provider import (BadSignature, BillingEvent, BillingProvider, CheckoutSession, ConfigError, NullProvider,
                       PaymentsNotEnabled)
from ..metering import is_prod

__all__ = ["BadSignature", "BillingEvent", "BillingProvider", "CheckoutSession", "ConfigError", "NullProvider",
           "PaymentsNotEnabled", "build_provider"]


def build_provider(settings=None, secrets=None, db=None) -> BillingProvider:
    """BILLING_PROVIDER in {none (default), placeholder}. The placeholder fake gateway is refused in production."""
    settings = os.environ if settings is None else settings
    kind = settings.get("BILLING_PROVIDER") or "none"
    if kind == "none": return NullProvider()
    if kind == "placeholder":
        if is_prod(settings): raise ConfigError("BILLING_PROVIDER=placeholder is not allowed when PROFILE=prod")
        from .placeholder import PlaceholderProvider
        name = settings.get("BILLING_WEBHOOK_SECRET_NAME", "billing_webhook_secret")
        try:
            secret = secrets.get(name)
        except Exception as e:      # no secret store, or the secret is absent
            raise ConfigError(f"billing webhook secret {name!r} is unavailable") from e
        if not isinstance(secret, str) or not secret.strip():
            raise ConfigError(f"billing webhook secret {name!r} is empty")
        return PlaceholderProvider(secret.strip().encode(), db=db)
    raise ConfigError(f"unknown BILLING_PROVIDER {kind!r}")

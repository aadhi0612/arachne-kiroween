"""WebhookDeliveryRepo on the ItemStore: `T#t/WHD#<delivery_id>` Put `attribute_not_exists` (replaces the
webhook_deliveries primary key), kept 30 days by TTL."""
from __future__ import annotations

import datetime as dt
from collections.abc import Callable

from remediation.store import keys
from remediation.store.errors import ConditionFailed
from remediation.store.item.accounts import _epoch, iso
from remediation.store.items import ItemStore, NotExists, Put
from remediation.store.scopes import Scope, as_id, check_tenant_data_call

DELIVERY_TTL = dt.timedelta(days=30)


class ItemWebhookDeliveryRepo:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def first_seen(self, tenant_id, delivery_id) -> bool:
        """True the first time this tenant sees the delivery id, False on every redelivery."""
        t, d = as_id(tenant_id), as_id(delivery_id)
        check_tenant_data_call(self.scope, t, d)
        now = self.clock()
        try:
            self.items.write(Put(keys.webhook_delivery_key(t, d),
                                 {"type": "webhook_delivery", "received_at": iso(now), "ttl": _epoch(now + DELIVERY_TTL)},
                                 NotExists("PK")))
        except ConditionFailed:
            return False
        return True

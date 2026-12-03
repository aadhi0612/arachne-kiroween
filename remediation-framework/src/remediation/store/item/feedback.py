"""Landing-page feedback: one item per message in the main table, listed oldest first. A daily counter bounds what an
anonymous sender (or many of them) can write."""
from __future__ import annotations

import datetime as dt
import uuid

from remediation.store import keys
from remediation.store.errors import ConditionFailed
from remediation.store.items import Add, ItemStore, Lt, NotExists, Or, Put, Update

DAILY_CAP = 500


class ItemFeedback:
    def __init__(self, items: ItemStore, clock=None, daily_cap: int = DAILY_CAP):
        self.items, self.daily_cap = items, daily_cap
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))

    def add(self, kind: str, message: str, email: str, updates: bool) -> bool:
        """False when today's cap is reached (nothing stored)."""
        now = self.clock().astimezone(dt.timezone.utc)
        try:
            self.items.write(Update(keys.feedback_day_key(now.date().isoformat()), [Add("n", 1)],
                                    Or(NotExists("n"), Lt("n", self.daily_cap))))
        except ConditionFailed:
            return False
        ts, fid = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), uuid.uuid4().hex
        item = {"kind": kind, "message": message, "created_at": ts, "updates": updates}
        if email:
            item["email"] = email
        self.items.write(Put(keys.feedback_key(ts, fid), item))
        return True

    def list(self) -> list[dict]:
        out, start = [], None
        while True:
            page = self.items.query("main", keys.FEEDBACK_PK, sk_prefix=keys.SK_FEEDBACK, start=start)
            out += page.items
            start = page.next
            if start is None:
                return out

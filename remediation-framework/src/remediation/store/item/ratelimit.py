"""RateLimiter on the ItemStore (spec 1.2, 4.2, 6.2): per-person token buckets in the person partition.

A bucket of `per_minute` tokens refilling one every T = 60/per_minute seconds is kept as a GCRA "theoretical arrival
time" `tat` (integer microseconds since the epoch) in `A#a/RL#<bucket>`: a take is allowed when, after it, `tat`
stays within one window (per_minute * T) of now. Two single-item conditional writes, never a read-modify-write
that could lose a concurrent take:
  - bucket idle (`tat <= now`): `SET tat = now + T` with condition `tat` absent or `tat <= now`;
  - bucket in use: `ADD tat T` with condition `now < tat <= now + window - T`; failing it means the bucket is empty.
A condition that fails because another take moved `tat` is re-read and decided again.

A daily cap (`per_day`) is a counter `A#a/RL#<bucket>#D#<yyyy-mm-dd>`: `ADD n 1` with condition `n < per_day`. When the
day cap refuses, the minute token just taken is given back (`ADD tat -T`). TTLs: the bucket 1 h after the last take
(an idle bucket is full after one window, at most a minute); the day counter 1 h after its UTC day ends.
Clocks: a caller whose clock runs ahead by d may take the idle branch early and grant about d/T extra tokens;
negligible with NTP-synchronised hosts.
"""
from __future__ import annotations

import calendar
import datetime as dt
from collections.abc import Callable

from remediation.store import keys
from remediation.store.errors import Busy, ConditionFailed
from remediation.store.items import Add, And, Exists, Gt, ItemStore, Le, Lt, NotExists, Or, Set, Update
from remediation.store.scopes import Scope, check_rate_limit_call

BUCKET_TTL_S = 3600
ATTEMPTS = 10
UTC = dt.timezone.utc


def validate_limits(per_minute, per_day) -> None:
    for v, allow_none in ((per_minute, False), (per_day, True)):
        if v is None and allow_none:
            continue
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError("rate limits must be positive integers")


def interval_us(per_minute: int) -> tuple[int, int]:
    """(T, window) in microseconds: one token every T, at most per_minute tokens (one window) ahead."""
    t = 60_000_000 // per_minute
    return t, t * per_minute


def epoch_us(now: dt.datetime) -> int:
    now = now.astimezone(UTC)
    return calendar.timegm(now.utctimetuple()) * 1_000_000 + now.microsecond


def utc_day(now: dt.datetime) -> tuple[str, int]:
    """(`yyyy-mm-dd`, epoch seconds at the end of that UTC day)."""
    d = now.astimezone(UTC).date()
    return d.isoformat(), calendar.timegm((d + dt.timedelta(days=1)).timetuple())


class ItemRateLimiter:
    def __init__(self, items: ItemStore, scope: Scope, clock: Callable[[], dt.datetime] | None = None):
        self.items, self.scope = items, scope
        self.clock = clock or (lambda: dt.datetime.now(UTC))

    def take(self, account_id: str, bucket: str, per_minute: int, per_day: int | None = None) -> bool:
        check_rate_limit_call(self.scope, account_id, bucket)
        validate_limits(per_minute, per_day)
        now = self.clock()
        t, window = interval_us(per_minute)
        key = keys.rate_limit_key(account_id, bucket)
        if not self._take_token(key, epoch_us(now), t, window, epoch_us(now) // 1_000_000 + BUCKET_TTL_S):
            return False
        if per_day is None:
            return True
        day, day_end = utc_day(now)
        try:
            self.items.write(Update(keys.rate_limit_day_key(account_id, bucket, day),
                                    [Add("n", 1), Set("ttl", day_end + BUCKET_TTL_S)],
                                    Or(NotExists("n"), Lt("n", per_day))))
        except ConditionFailed:
            try:  # the day cap refused: give the minute token back (unless TTL removed the bucket meanwhile)
                self.items.write(Update(key, [Add("tat", -t)], Exists("tat")))
            except ConditionFailed:
                pass
            return False
        return True

    def _take_token(self, key, now: int, t: int, window: int, ttl: int) -> bool:
        for _ in range(ATTEMPTS):
            item = self.items.get(key)
            tat = int(item["tat"]) if item is not None and "tat" in item else None
            try:
                if tat is None or tat <= now:
                    self.items.write(Update(key, [Set("tat", now + t), Set("ttl", ttl)],
                                            Or(NotExists("tat"), Le("tat", now))))
                    return True
                if tat + t - now > window:
                    return False
                self.items.write(Update(key, [Add("tat", t), Set("ttl", ttl)],
                                        And(Gt("tat", now), Le("tat", now + window - t))))
                return True
            except ConditionFailed:
                continue  # another take moved `tat` since the read: decide again
        raise Busy(1)

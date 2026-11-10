"""Placeholder billing provider for development and tests: a fake gateway that signs and verifies its own webhooks
(HMAC-SHA256 over `<timestamp>.<raw body>`). Never selectable in production (see build_provider)."""
from __future__ import annotations
import hashlib
import hmac
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping
from .provider import BadSignature, BillingEvent, CheckoutSession

SIG_HEADER = "x-placeholder-signature"
TS_HEADER = "x-placeholder-timestamp"
MAX_SKEW_SECONDS = 300
_SIG_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
PERIOD_DAYS = 30
_BASE = "https://billing.placeholder.invalid"
_STATUS = {"checkout.completed": "active", "payment.failed": "past_due", "subscription.canceled": "canceled"}


class PlaceholderProvider:
    name = "placeholder"

    def __init__(self, secret: bytes, db=None, clock: Callable[[], float] = time.time):
        if not secret: raise ValueError("secret required")
        self._secret, self._db, self._clock = secret, db, clock
        self._reported: dict[str, int] = {}      # used when no db is given: key -> qty of the first report

    # -- signing ------------------------------------------------------------------------------------------------
    def _sign(self, ts: str, body: bytes) -> str:
        return hmac.new(self._secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()

    def simulate(self, event_type: str, account_id: str, plan_code: str | None = None, now: datetime | None = None,
                 event_id: str | None = None, occurred_at: datetime | None = None) -> tuple[dict[str, str], bytes]:
        """Build a signed webhook as the fake gateway would send it: (headers, raw body). `now` is the signing time;
        `occurred_at` (default: now) is when the event was created and stays the same on a retry signed later."""
        if event_type not in _STATUS: raise ValueError(f"unknown event type {event_type}")
        now = now or datetime.fromtimestamp(self._clock(), timezone.utc)
        created = occurred_at or now
        body = json.dumps({"id": event_id or f"evt_{uuid.uuid4().hex}", "type": event_type, "account_id": str(account_id),
                           "plan_code": plan_code, "status": _STATUS[event_type], "occurred_at": created.isoformat(),
                           "period_end": (created + timedelta(days=PERIOD_DAYS)).isoformat() if event_type == "checkout.completed" else None,
                           }, sort_keys=True).encode()
        ts = str(int(now.timestamp() * 1000))       # milliseconds
        return {TS_HEADER: ts, SIG_HEADER: self._sign(ts, body)}, body

    def parse_webhook(self, headers: Mapping[str, str], body: bytes) -> BillingEvent:
        """Authenticate and decode. Raises BadSignature and nothing else for any malformed or unauthentic input."""
        try:
            return self._parse(headers, body)
        except BadSignature:
            raise
        except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, OverflowError):   # incl. JSON errors; never echo input
            raise BadSignature("malformed webhook") from None

    def _parse(self, headers, body) -> BillingEvent:
        h = {str(k).lower(): v for k, v in headers.items()}
        ts, sig = h.get(TS_HEADER), h.get(SIG_HEADER)
        if not isinstance(ts, str) or not isinstance(sig, str) or not isinstance(body, (bytes, bytearray)):
            raise BadSignature("missing or malformed signature headers")
        if not _SIG_RE.fullmatch(sig) or not (ts.isascii() and ts.isdigit() and len(ts) <= 16):
            raise BadSignature("malformed signature headers")
        if abs(self._clock() * 1000 - int(ts)) > MAX_SKEW_SECONDS * 1000:
            raise BadSignature("timestamp outside tolerance")
        if not hmac.compare_digest(self._sign(ts, bytes(body)).encode(), sig.encode()):
            raise BadSignature("signature mismatch")
        d = json.loads(bytes(body).decode("utf-8"))
        if not isinstance(d, dict): raise BadSignature("malformed payload")
        eid, etype, acct = d["id"], d["type"], d["account_id"]
        plan, status, pe = d.get("plan_code"), d.get("status"), d.get("period_end")
        if (not isinstance(eid, str) or etype not in _STATUS or not isinstance(acct, str)
                or not (plan is None or isinstance(plan, str)) or not (status is None or isinstance(status, str))
                or not (pe is None or isinstance(pe, str))):
            raise BadSignature("malformed payload")
        oa = d["occurred_at"]
        if not isinstance(oa, str): raise BadSignature("malformed payload")
        occurred_at = datetime.fromisoformat(oa)
        period_end = datetime.fromisoformat(pe) if pe else None
        if occurred_at.tzinfo is None or (period_end is not None and period_end.tzinfo is None):
            raise BadSignature("malformed payload")
        return BillingEvent(id=eid, type=etype, account_id=acct, plan_code=plan, status=status, period_end=period_end,
                            occurred_at=occurred_at)

    # -- money methods (all fake) -----------------------------------------------------------------------------
    def create_customer(self, account_id: str, email: str) -> str:
        return f"plc_{account_id}"

    def start_checkout(self, account_id: str, plan_code: str, success_url: str, cancel_url: str) -> CheckoutSession:
        sid = f"cs_{uuid.uuid4().hex}"
        return CheckoutSession(url=f"{_BASE}/checkout/{sid}?plan={plan_code}", id=sid)

    def portal_url(self, account_id: str, return_url: str) -> str:
        return f"{_BASE}/portal/{account_id}"

    def report_usage(self, account_id: str, qty: int, idempotency_key: str) -> None:
        if self._db is None:
            self._reported.setdefault(idempotency_key, qty); return
        from sqlalchemy import text
        with self._db.system() as c:
            c.execute(text("SELECT billing_usage_report(:k, :a, :q)"), {"k": idempotency_key, "a": account_id, "q": qty})

    def cancel(self, account_id: str) -> None:
        return None     # the cancellation itself arrives as a subscription.canceled webhook (simulate)

"""Backend-neutral storage errors."""
from __future__ import annotations


class StoreError(Exception):
    pass


class ScopeViolation(StoreError):
    """The call reached for data outside its scope."""


class ConditionFailed(StoreError):
    """A conditional write found its precondition false."""


class TransactionConflict(StoreError):
    """A multi-item transaction was cancelled; `reasons` holds one cancellation reason per item (None if it was fine)."""

    def __init__(self, reasons: list[str | None]):
        super().__init__(f"transaction cancelled: {reasons}")
        self.reasons = reasons


class Busy(StoreError):
    """Throttled or contended; try again after `retry_after_s` seconds."""

    def __init__(self, retry_after_s: int):
        super().__init__(f"busy, retry after {retry_after_s}s")
        self.retry_after_s = retry_after_s


class Throttled(Busy):
    """The backend kept throttling the request after the adapter's own bounded retries; safe to retry later."""


class Unsupported(StoreError):
    """The backend does not implement this operation."""


class IdempotentParameterMismatch(StoreError):
    """A transaction token was reused, within its validity window, with different actions."""

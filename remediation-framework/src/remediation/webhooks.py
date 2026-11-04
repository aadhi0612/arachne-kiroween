"""Signed webhook verification (GitHub: X-Hub-Signature-256 = sha256 HMAC of the raw body)."""
import hmac, hashlib

MAX_BODY = 1_000_000


def sign(secret: bytes, body: bytes) -> str:
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


def verify(secret: bytes, body: bytes, header: str | None) -> bool:
    if not header or len(body) > MAX_BODY: return False
    return hmac.compare_digest(sign(secret, body), header)

"""Email normalisation, disposable-domain blocklist and identity key hashing."""
import hashlib
import hmac
from functools import lru_cache
from pathlib import Path

_BLOCKLIST_FILE = Path(__file__).parent / "disposable_domains.txt"
_GMAIL = {"gmail.com", "googlemail.com"}


@lru_cache(maxsize=1)
def _disposable_domains() -> frozenset[str]:
    lines = _BLOCKLIST_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(s.lower() for s in (ln.strip() for ln in lines) if s and not s.startswith("#"))


def normalise_email(email: str) -> str:
    """Canonical form: lower-case, +tag stripped, Gmail dots stripped, googlemail.com -> gmail.com."""
    local, sep, domain = email.strip().lower().rpartition("@")
    if not sep:
        return email.strip().lower()
    local = local.split("+", 1)[0]
    if domain in _GMAIL:
        local, domain = local.replace(".", ""), "gmail.com"
    return f"{local}@{domain}"


def is_disposable(email: str) -> bool:
    _, sep, domain = email.strip().lower().rpartition("@")
    return bool(sep) and domain in _disposable_domains()


def identity_key_hash(provider: str, subject: str, email_norm: str, salt: bytes) -> str:
    """Hex HMAC-SHA256 over the length-prefixed identity fields (unambiguous framing)."""
    msg = b"".join(len(p).to_bytes(4, "big") + p for p in (s.encode() for s in (provider, subject, email_norm)))
    return hmac.new(salt, msg, hashlib.sha256).hexdigest()

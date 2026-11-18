"""Small helpers shared by the per-provider "Continue with ..." OAuth routes (GitHub, GitLab): the sealed, short-lived
state/PKCE cookie value (AES-GCM under the session-state key with a per-provider AAD)."""
from __future__ import annotations

import base64
import json
import secrets
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class StateSealer:
    def __init__(self, key: bytes, aad: bytes):
        self._aead, self._aad = AESGCM(key), aad

    def seal(self, d: dict) -> str:
        iv = secrets.token_bytes(12)
        return base64.urlsafe_b64encode(iv + self._aead.encrypt(iv, json.dumps(d).encode(), self._aad)).decode()

    def unseal(self, v: str | None) -> dict | None:
        """The dict, or None when absent, tampered with, sealed for another provider, or past its `e` expiry."""
        if not v: return None
        try:
            raw = base64.urlsafe_b64decode(v.encode())
            d = json.loads(self._aead.decrypt(raw[:12], raw[12:], self._aad))
        except Exception:
            return None
        return d if isinstance(d, dict) and d.get("e", 0) > time.time() else None

"""HTTP client factory: HTTP/2 when h2 is installed (OSV caps HTTP/1.1 responses at 32 MiB), with bounded retries."""
from __future__ import annotations
import time, httpx


def make_client(timeout: float = 60.0, transport=None) -> httpx.Client:
    try:
        import h2  # noqa: F401
        http2 = True
    except ImportError:
        http2 = False
    return httpx.Client(timeout=timeout, http2=http2, transport=transport, follow_redirects=True,
                        headers={"User-Agent": "remediation-sync/1.0"})


def get_with_retry(c: httpx.Client, method: str, url: str, *, retries: int = 4, sleep=time.sleep, **kw) -> httpx.Response:
    last = None
    for attempt in range(retries + 1):
        try:
            r = c.request(method, url, **kw)
        except httpx.TransportError as e:
            last = e; sleep(min(2 ** attempt, 30)); continue
        if r.status_code in (429, 502, 503, 504) or (r.status_code == 403 and r.headers.get("retry-after")):
            wait = float(r.headers.get("retry-after", min(2 ** attempt, 30)))
            if attempt == retries: r.raise_for_status()
            sleep(min(wait, 120)); continue
        return r
    raise last or RuntimeError("retries exhausted")

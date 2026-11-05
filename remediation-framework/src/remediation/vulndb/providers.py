"""Pluggable external providers. OSV live API (via the paginating OSVClient) is the first, optional, integration.
Only records whose id prefix has a reviewed permissive licence are admitted (default deny); results are cached per (eco, name, version)."""
from __future__ import annotations
import httpx
from .models import Advisory
from ..sync import licenses
from ..sync.osv_client import OSVClient


class OSVLiveProvider:
    name = "osv-live"

    def __init__(self, base_url="https://api.osv.dev", client: httpx.Client | None = None):
        self.osv = OSVClient(base_url, client)
        self._cache: dict[tuple, list[Advisory]] = {}

    def query(self, ecosystem, package, version):
        key = (ecosystem, package, version)
        if key not in self._cache:
            out = []
            for v in self.osv.query(ecosystem, package, version):
                lic = licenses.admit(v.get("id", ""))
                if not lic or v.get("withdrawn"): continue
                out.append(Advisory.from_osv(v, "osv-live", lic[0], lic[1], "osv-live"))
            self._cache[key] = out
        return self._cache[key]

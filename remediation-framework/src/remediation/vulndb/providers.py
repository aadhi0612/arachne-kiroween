"""Pluggable external providers. OSV live API is the first (optional) integration."""
from __future__ import annotations
import httpx
from .models import Advisory


class OSVLiveProvider:
    name = "osv-live"
    # OSV aggregates sources with different licences; mark conservatively and let the store enforce.
    def __init__(self, base_url="https://api.osv.dev", client: httpx.Client | None = None):
        self.base = base_url
        self.client = client or httpx.Client(timeout=10)

    def query(self, ecosystem, package, version):
        r = self.client.post(f"{self.base}/v1/query",
                             json={"package": {"name": package, "ecosystem": ecosystem}, "version": version})
        r.raise_for_status()
        out = []
        for v in r.json().get("vulns", []):
            if not v.get("id", "").startswith("GHSA-"):
                continue    # only GitHub Advisory DB (CC-BY-4.0) ids are admitted from the live path
            out.append(Advisory.from_osv(v, "ghsa", "CC-BY-4.0", "GitHub Advisory Database (CC-BY-4.0)",
                                         "osv-live"))
        return out

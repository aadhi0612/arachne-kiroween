"""OSV API client (api.osv.dev). Endpoints used, per the published swagger (snapshot checked in CI):
  POST /v1/query       {package{name,ecosystem,purl}, version, page_token} -> {vulns[], next_page_token}
  POST /v1/querybatch  {queries[<=1000]} -> {results[{vulns[], next_page_token}]}
  GET  /v1/vulns/{id}
Experimental endpoints (/v1experimental/*) are deliberately NOT used. Pagination is always followed."""
from __future__ import annotations
import httpx
from .http import get_with_retry, make_client

MAX_BATCH = 1000


class OSVClient:
    def __init__(self, base_url="https://api.osv.dev", client: httpx.Client | None = None):
        self.base, self.c = base_url.rstrip("/"), client or make_client()

    def _post(self, path, body):
        r = get_with_retry(self.c, "POST", f"{self.base}{path}", json=body)
        r.raise_for_status()
        return r.json()

    @staticmethod
    def _q(package=None, version=None, purl=None):
        q = {}
        if purl: q["package"] = {"purl": purl}
        elif package: q["package"] = {"name": package[1], "ecosystem": package[0]}
        if version: q["version"] = version
        return q

    def query(self, ecosystem=None, name=None, version=None, purl=None) -> list[dict]:
        q = self._q((ecosystem, name) if name else None, version, purl); out = []
        while True:
            d = self._post("/v1/query", q)
            out += d.get("vulns", [])
            tok = d.get("next_page_token")
            if not tok: return out
            q = {**q, "page_token": tok}

    def query_batch(self, queries: list[dict]) -> list[list[dict]]:
        """queries: [{'package': {...}, 'version': ...}]. Returns vulns per query (ids/modified only, per OSV: hydrate with get_vuln)."""
        results: list[list[dict]] = []
        for i in range(0, len(queries), MAX_BATCH):
            chunk = queries[i:i + MAX_BATCH]
            d = self._post("/v1/querybatch", {"queries": chunk})
            res = d.get("results", [])
            if len(res) != len(chunk): raise ValueError(f"querybatch returned {len(res)} results for {len(chunk)} queries")
            for q, r in zip(chunk, res):
                vulns = list(r.get("vulns", [])); tok = r.get("next_page_token")
                while tok:      # follow per-query pagination with single queries
                    more = self._post("/v1/query", {**q, "page_token": tok})
                    vulns += more.get("vulns", []); tok = more.get("next_page_token")
                results.append(vulns)
        return results

    def get_vuln(self, vuln_id: str) -> dict:
        r = get_with_retry(self.c, "GET", f"{self.base}/v1/vulns/{vuln_id}")
        r.raise_for_status()
        return r.json()

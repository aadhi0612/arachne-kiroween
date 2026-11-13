"""GitHub Advisory Database via GraphQL (https://api.github.com/graphql). Requires a token from the SECRET STORE (key github_token).

Field/argument names verified against GitHub's public schema (docs.github.com/public/fpt/schema.docs.graphql):
  Query.securityAdvisories(after, first, orderBy: SecurityAdvisoryOrder{field: UPDATED_AT|PUBLISHED_AT, direction}, updatedSince: DateTime, ...)
  -> SecurityAdvisoryConnection{edges{cursor node}, pageInfo{hasNextPage endCursor}}
  SecurityAdvisory{ghsaId summary description severity publishedAt updatedAt withdrawnAt githubReviewedAt classification
                    identifiers{type value} references{url} vulnerabilities(first, after){nodes{package{ecosystem name}
                    vulnerableVersionRange firstPatchedVersion{identifier}} pageInfo{hasNextPage endCursor}}}
  SecurityAdvisoryClassification has only GENERAL. Reviewed-only is enforced by requiring githubReviewedAt != null.
"""
from __future__ import annotations
import re, time
from . import licenses, shards
from .http import get_with_retry

URL = "https://api.github.com/graphql"
ECO = {"PIP": "PyPI", "NPM": "npm", "MAVEN": "Maven", "GO": "Go", "RUST": "crates.io", "COMPOSER": "Packagist",
       "RUBYGEMS": "RubyGems", "NUGET": "NuGet", "PUB": "Pub", "SWIFT": "SwiftURL", "ERLANG": "Hex", "ACTIONS": "GitHub Actions"}

QUERY = """
query($after: String, $since: DateTime, $first: Int!) {
  securityAdvisories(first: $first, after: $after, orderBy: {field: UPDATED_AT, direction: DESC}, updatedSince: $since) {
    pageInfo { hasNextPage endCursor }
    edges { cursor node {
      ghsaId summary description severity publishedAt updatedAt withdrawnAt githubReviewedAt classification
      identifiers { type value }
      references { url }
      vulnerabilities(first: 100) {
        pageInfo { hasNextPage endCursor }
        nodes { package { ecosystem name } vulnerableVersionRange firstPatchedVersion { identifier } }
      }
    } }
  }
}"""
MORE_VULNS = """
query($id: String!, $after: String) {
  securityAdvisory(ghsaId: $id) { vulnerabilities(first: 100, after: $after) {
    pageInfo { hasNextPage endCursor }
    nodes { package { ecosystem name } vulnerableVersionRange firstPatchedVersion { identifier } } } }
}"""


class GraphQLError(RuntimeError): pass


def range_to_events(rng: str) -> tuple[list[dict], list[str]]:
    """'>= 1.0.0, < 1.2.3' -> OSV events. '= 1.0' -> explicit version. Returns (events, explicit_versions)."""
    intro, events, versions = "0", [], []
    for part in [p.strip() for p in rng.split(",") if p.strip()]:
        m = re.match(r"^(>=|>|<=|<|=)\s*(\S+)$", part)
        if not m: raise ValueError(f"unparsable range {rng!r}")
        op, v = m.groups()
        if op == ">=": intro = v
        elif op == ">": intro = v        # exclusive lower bound approximated as inclusive (conservative: may over-report one version)
        elif op == "<": events.append({"fixed": v})
        elif op == "<=": events.append({"last_affected": v})
        else: versions.append(v)
    if versions and not events: return [], versions
    return [{"introduced": intro}] + (events or []), versions


def to_osv(node: dict) -> dict:
    aff = {}
    for v in node["vulnerabilities"]["nodes"]:
        key = (ECO.get(v["package"]["ecosystem"], v["package"]["ecosystem"]), v["package"]["name"])
        a = aff.setdefault(key, {"package": {"ecosystem": key[0], "name": key[1]}, "ranges": [], "versions": []})
        try: events, versions = range_to_events(v["vulnerableVersionRange"])
        except ValueError: continue
        if events: a["ranges"].append({"type": "SEMVER" if key[0] != "PyPI" else "ECOSYSTEM", "events": events})
        a["versions"] += versions
    return {"id": node["ghsaId"], "aliases": [i["value"] for i in node["identifiers"] if i["type"] == "CVE"],
            "summary": node["summary"], "details": node.get("description") or "", "modified": node["updatedAt"],
            "published": node["publishedAt"], "database_specific": {"severity": node["severity"]},
            "references": [{"type": "WEB", "url": r["url"]} for r in node.get("references", [])],
            "affected": list(aff.values()),
            "_sync": {"source": "ghsa-graphql", "license": "CC-BY-4.0", "attribution": licenses.ADMIT["GHSA"][1]}}


class GhsaGraphQL:
    def __init__(self, token_provider, http, url=URL, page_size=100, sleep=time.sleep):
        self.tp, self.http, self.url, self.page, self.sleep = token_provider, http, url, page_size, sleep

    def _gql(self, query, variables):
        r = get_with_retry(self.http, "POST", self.url, json={"query": query, "variables": variables},
                           headers={"Authorization": f"Bearer {self.tp()}"}, sleep=self.sleep)
        if r.status_code in (401, 403): raise GraphQLError(f"auth/permission failure {r.status_code}")
        r.raise_for_status()
        d = r.json()
        if d.get("errors"): raise GraphQLError(str(d["errors"])[:300])
        return d["data"]

    def fetch_since(self, since: str | None):
        """Yields advisory nodes updated since `since` (RFC3339), newest first, following cursors."""
        after = None
        while True:
            d = self._gql(QUERY, {"after": after, "since": since, "first": self.page})["securityAdvisories"]
            for e in d["edges"]:
                n = e["node"]; vp = n["vulnerabilities"]["pageInfo"]
                while vp["hasNextPage"]:
                    more = self._gql(MORE_VULNS, {"id": n["ghsaId"], "after": vp["endCursor"]})["securityAdvisory"]["vulnerabilities"]
                    n["vulnerabilities"]["nodes"] += more["nodes"]; vp = more["pageInfo"]
                yield n
            if not d["pageInfo"]["hasNextPage"]: return
            after = d["pageInfo"]["endCursor"]


def sync(provider: GhsaGraphQL, data_dir, state, sink=None) -> dict:
    since = state.get("ghsa-graphql", "hwm")
    stats = {"fetched": 0, "admitted": 0, "withdrawn": 0, "skipped_unreviewed": 0, "mode": "incremental" if since else "full"}
    by_eco: dict[str, tuple[list, set]] = {}; newest = since
    whole: list[dict] = []; gone: set[str] = set()   # whole records for the sink: a per-ecosystem split would clobber
    for n in provider.fetch_since(since):
        stats["fetched"] += 1
        newest = max(newest or "", n["updatedAt"])
        if not n.get("githubReviewedAt"): stats["skipped_unreviewed"] += 1; continue
        rec = to_osv(n)
        if n.get("withdrawnAt"):
            stats["withdrawn"] += 1
            for a in rec["affected"]: by_eco.setdefault(a["package"]["ecosystem"], ([], set()))[1].add(rec["id"])
            gone.add(rec["id"])
            continue
        whole.append(rec)
        for a in rec["affected"]:
            one = {**rec, "affected": [a]}
            by_eco.setdefault(a["package"]["ecosystem"], ([], set()))[0].append(one)
        stats["admitted"] += 1
    for eco, (ups, rem) in by_eco.items():
        # multiple affected entries per advisory in one ecosystem are merged by id: keep them together
        merged: dict[str, dict] = {}
        for u in ups:
            m = merged.setdefault(u["id"], {**u, "affected": []}); m["affected"] += u["affected"]
        shards.merge(data_dir, "ghsa-graphql", eco, list(merged.values()), rem)
    if sink and (whole or gone): stats["items"] = sink("ghsa-graphql", whole, gone, bulk=since is None)
    if newest and newest != since: state.set("ghsa-graphql", "hwm", newest)
    return stats

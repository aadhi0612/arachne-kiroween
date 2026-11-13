"""VulnStore provider over the advisories table (spec 4.4): `lookup(eco, pkg, ver)` = one Query of `PKG#eco#name`
through a bound AdvisoryRepo; range evaluation stays in VulnStore, unchanged.

It is AUTHORITATIVE: when the table is the only advisory source, a failed read must surface, not read as "no
vulnerabilities", so VulnStore re-raises its errors instead of skipping it like an optional live provider."""
from __future__ import annotations

from .models import Advisory


class DynamoAdvisoryProvider:
    name = "advisories-table"
    authoritative = True

    def __init__(self, repo):
        self.repo = repo  # an AdvisoryRepo bound to the caller's scope

    def query(self, ecosystem: str, package: str, version: str) -> list[Advisory]:
        return self.repo.by_package(ecosystem, package)

    def get(self, advisory_id: str) -> Advisory | None:
        return self.repo.get(advisory_id)

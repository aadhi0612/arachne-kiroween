"""Deterministic resolver: lowest safe patched version, with supply-chain policy. No LLM involved."""
from __future__ import annotations
import datetime as dt
from dataclasses import dataclass, field
from .registry import VersionInfo
from .vulndb.store import VulnStore
from . import versions as V


@dataclass
class Policy:
    cooldown_days: int = 7
    require_provenance: bool = False
    allow_major_without_approval: bool = False
    max_versions_considered: int = 200
    partial_on_major: bool = False      # opt-in: fix what needs no approval, defer majors (outcome stays "verified" but is labelled PARTIAL)


@dataclass
class Resolution:
    package: str
    ecosystem: str
    current: str
    status: str                       # fix_found | no_fix_known | no_safe_candidate | not_vulnerable
    chosen: str | None = None
    major_bump: bool = False
    advisories: list[str] = field(default_factory=list)
    rejected: list[dict] = field(default_factory=list)
    reason: str = ""
    notes: list = field(default_factory=list)

    def to_dict(self): return self.__dict__.copy()


def resolve(store: VulnStore, ecosystem: str, name: str, current: str, infos: list[VersionInfo],
            policy: Policy, now: dt.datetime | None = None, exclude: frozenset[str] = frozenset(), require=None) -> Resolution:
    """`exclude`: versions already tried and rejected for installability (the clean-room install could not build them);
    they are skipped so the next acceptable version is chosen.
    `require`: a specifier another package demands of this one (a companion pin): a version is then needed even when
    the current one is not vulnerable, and only matching versions qualify."""
    now = now or dt.datetime.now(dt.timezone.utc)
    matches = store.lookup(ecosystem, name, current)
    res = Resolution(name, ecosystem, current, "not_vulnerable", advisories=[m.advisory.id for m in matches])
    if not matches and require is None:
        return res
    if matches and all(m.fix_state.value == "no_fix_known" for m in matches):
        res.status, res.reason = "no_fix_known", "no advisory lists a fixed version"
        return res
    cands = []
    for i in infos:
        try:
            if V.is_prerelease(ecosystem, i.version) or i.yanked: continue
            if V.cmp(ecosystem, i.version, current) <= 0: continue
            if require is not None and not require.contains(i.version, prereleases=True): continue
            cands.append(i)
        except ValueError:
            continue
    cands.sort(key=lambda i: V.parse(ecosystem, i.version))
    cur_major = V.breaking_key(ecosystem, current)
    # same-major candidates first (ascending), then higher majors (need approval)
    ordered = [c for c in cands if V.breaking_key(ecosystem, c.version) == cur_major] + \
              [c for c in cands if V.breaking_key(ecosystem, c.version) != cur_major]
    for c in ordered[: policy.max_versions_considered]:
        if c.version in exclude:
            res.rejected.append({"version": c.version, "why": "failed to install in the clean-room build"}); continue
        left = store.lookup(ecosystem, name, c.version)
        if left:
            res.rejected.append({"version": c.version, "why": "known vulnerable: " + ",".join(m.advisory.id for m in left)}); continue
        if c.published_at and (now - c.published_at).days < policy.cooldown_days:
            res.rejected.append({"version": c.version, "why": f"cooldown: published {(now - c.published_at).days}d ago < {policy.cooldown_days}d"}); continue
        if policy.require_provenance and not c.provenance:
            res.rejected.append({"version": c.version, "why": "no provenance attestation"}); continue
        if c.published_at is None: res.notes.append("cooldown not enforced: registry exposes no publish time for this version")
        res.status, res.chosen = "fix_found", c.version
        res.major_bump = V.breaking_key(ecosystem, c.version) != cur_major
        return res
    res.status, res.reason = "no_safe_candidate", ("no newer version satisfies the requirement and passes policy" if require is not None
                                                   else "advisories have fixes but no registry version passed policy")
    return res


def plain_bump(ecosystem: str, current: str, infos: list[VersionInfo]) -> str | None:
    """Naive baseline for the eval harness: newest stable release. NO vulnerability or policy check."""
    stable = [i for i in infos if not V.is_prerelease(ecosystem, i.version) and not i.yanked]
    if not stable: return None
    best = max(stable, key=lambda i: V.parse(ecosystem, i.version))
    return best.version if V.cmp(ecosystem, best.version, current) > 0 else None

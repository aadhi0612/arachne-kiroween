"""Version parsing/comparison for PyPI (PEP 440) and npm (semver)."""
from __future__ import annotations
import re
from functools import total_ordering
from packaging.version import Version, InvalidVersion

# Lenient on purpose: NuGet and others declare `13.0` or `1.2.3.4`. Missing minor/patch count as 0; a fourth numeric segment
# is accepted and ignored for ordering (a version that cannot be read at all still raises ValueError).
_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.\d+)?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


@total_ordering
class SemVer:
    def __init__(self, raw: str):
        m = _SEMVER.match(raw.strip())
        if not m:
            raise ValueError(f"invalid semver: {raw!r}")
        self.raw = raw
        self.major, self.minor, self.patch = (int(m.group(i) or 0) for i in (1, 2, 3))
        self.pre = m.group(4).split(".") if m.group(4) else None

    def _key(self):
        return (self.major, self.minor, self.patch)

    @staticmethod
    def _pre_cmp(a, b):
        if a is None and b is None:
            return 0
        if a is None:
            return 1
        if b is None:
            return -1
        for x, y in zip(a, b):
            if x == y:
                continue
            xn, yn = x.isdigit(), y.isdigit()
            if xn and yn:
                return -1 if int(x) < int(y) else 1
            if xn:
                return -1
            if yn:
                return 1
            return -1 if x < y else 1
        return (len(a) > len(b)) - (len(a) < len(b))

    def __eq__(self, o):
        return self._key() == o._key() and self._pre_cmp(self.pre, o.pre) == 0

    def __lt__(self, o):
        if self._key() != o._key():
            return self._key() < o._key()
        return self._pre_cmp(self.pre, o.pre) < 0

    def __hash__(self):
        return hash((self._key(), tuple(self.pre or ())))

    @property
    def is_prerelease(self):
        return self.pre is not None


_PRE_RANK = {"dev": 0, "snapshot": 1, "alpha": 2, "a": 2, "beta": 3, "b": 3, "m": 4, "milestone": 4, "preview": 4, "pre": 4,
             "canary": 4, "rc": 5, "cr": 5}
_POST = {"final", "ga", "release", "sp", "p", "patch"}


@total_ordering
class LooseVer:
    """Approximate ordering for Maven / Composer / RubyGems / NuGet versions (numeric parts, then qualifiers).
    NOT a faithful implementation of each scheme (e.g. Maven's full qualifier rules); good enough to rank release versions."""
    def __init__(self, raw: str):
        self.raw = raw
        toks = [t for t in re.split(r"[.\-_+]", raw.strip().lower().lstrip("v")) if t]
        if not toks or not toks[0][0].isdigit(): raise ValueError(f"invalid version: {raw!r}")
        nums, i = [], 0
        while i < len(toks) and toks[i].isdigit(): nums.append(int(toks[i])); i += 1
        qual = [t for t in toks[i:] if t not in _POST]
        self.nums = tuple(nums); self.pre = None
        if qual:
            m = re.match(r"([a-z]+)(\d*)", qual[0])
            name = m.group(1) if m else qual[0]
            self.pre = (_PRE_RANK.get(name, 4), int(m.group(2) or 0) if m else 0)
    def _key(self):
        n = list(self.nums)
        while n and n[-1] == 0: n.pop()
        return (tuple(n), (0, *self.pre) if self.pre else (1, 0, 0))
    def __eq__(self, o): return self._key() == o._key()
    def __lt__(self, o): return self._key() < o._key()
    def __hash__(self): return hash(self._key())
    @property
    def is_prerelease(self): return self.pre is not None
    @property
    def major(self): return self.nums[0]


def parse(ecosystem: str, raw: str):
    if ecosystem.lower() in ("npm", "go", "crates.io", "pub", "hex", "swifturl"):
        return SemVer(raw)
    if ecosystem in ("Maven", "Packagist", "RubyGems", "NuGet"):
        return LooseVer(raw)
    try:
        return Version(raw)
    except InvalidVersion as e:
        raise ValueError(str(e))


def is_prerelease(ecosystem: str, raw: str) -> bool:
    v = parse(ecosystem, raw)
    return v.is_prerelease if hasattr(v, "is_prerelease") else False


def major_of(ecosystem: str, raw: str) -> int:
    v = parse(ecosystem, raw)
    m = v.major
    if ecosystem == "PyPI" and 1990 <= m <= 2100: return -1       # CalVer (certifi 2024.8.30 -> 2026.10.18): a new year is not a breaking major
    return m


def cmp(ecosystem: str, a: str, b: str) -> int:
    x, y = parse(ecosystem, a), parse(ecosystem, b)
    return (x > y) - (x < y)


def breaking_key(ecosystem: str, raw: str):
    """What counts as a potentially breaking boundary: the major version, except semver 0.y.z where the MINOR is the boundary
    (cargo/npm treat 0.1 -> 0.2 as breaking). CalVer years are not boundaries."""
    v = parse(ecosystem, raw)
    m = major_of(ecosystem, raw)
    if m == 0 and isinstance(v, SemVer): return (0, v.minor)
    return (m,)

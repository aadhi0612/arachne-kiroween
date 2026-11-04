"""Version parsing/comparison for PyPI (PEP 440) and npm (semver)."""
from __future__ import annotations
import re
from functools import total_ordering
from packaging.version import Version, InvalidVersion

_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


@total_ordering
class SemVer:
    def __init__(self, raw: str):
        m = _SEMVER.match(raw.strip())
        if not m:
            raise ValueError(f"invalid semver: {raw!r}")
        self.raw = raw
        self.major, self.minor, self.patch = (int(m.group(i)) for i in (1, 2, 3))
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


def parse(ecosystem: str, raw: str):
    if ecosystem.lower() in ("npm",):
        return SemVer(raw)
    try:
        return Version(raw)
    except InvalidVersion as e:
        raise ValueError(str(e))


def is_prerelease(ecosystem: str, raw: str) -> bool:
    v = parse(ecosystem, raw)
    return v.is_prerelease if hasattr(v, "is_prerelease") else False


def major_of(ecosystem: str, raw: str) -> int:
    v = parse(ecosystem, raw)
    return v.major


def cmp(ecosystem: str, a: str, b: str) -> int:
    x, y = parse(ecosystem, a), parse(ecosystem, b)
    return (x > y) - (x < y)

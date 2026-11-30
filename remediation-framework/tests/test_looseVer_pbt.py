"""Property-based tests for versions.LooseVer (Maven / Composer / RubyGems / NuGet ordering) and the CalVer rule."""
from __future__ import annotations

import pytest
from hypothesis import given, settings, strategies as st

from remediation import versions as V
from remediation.versions import LooseVer

LOOSE_ECOSYSTEMS = ["Maven", "Packagist", "RubyGems", "NuGet"]
QUALIFIERS = ["", "-alpha", "-alpha2", ".beta1", "-rc1", ".RC2", "-SNAPSHOT", "-M3", "-final", ".GA", "-sp1", "+build5"]

num = st.integers(min_value=0, max_value=10_000)
version_strings = st.builds(
    lambda nums, q, v: ("v" if v else "") + ".".join(map(str, nums)) + q,
    st.lists(num, min_size=1, max_size=5), st.sampled_from(QUALIFIERS), st.booleans())


def lv(s):
    return LooseVer(s)


def sign(x, y):
    return (x > y) - (x < y)


@given(version_strings, version_strings)
def test_total_ordering_exactly_one_relation(a, b):
    x, y = lv(a), lv(b)
    assert [x < y, x == y, x > y].count(True) == 1
    assert sign(x, y) == -sign(y, x)                        # antisymmetry
    assert (x <= y) == (x < y or x == y) and (x >= y) == (x > y or x == y)


@given(version_strings, version_strings, version_strings)
def test_transitivity(a, b, c):
    x, y, z = lv(a), lv(b), lv(c)
    if x <= y and y <= z:
        assert x <= z
    if x < y and y < z:
        assert x < z
    if x == y and y == z:
        assert x == z


@given(version_strings)
def test_reflexivity(a):
    x = lv(a)
    assert x == x and x <= x and x >= x and not x < x and not x > x
    assert x == lv(a) and hash(x) == hash(lv(a))


@given(st.lists(num, min_size=1, max_size=4), st.integers(1, 4), st.sampled_from(QUALIFIERS))
def test_trailing_zero_components_do_not_change_identity(nums, zeros, q):
    base, padded = lv(".".join(map(str, nums)) + q), lv(".".join(map(str, nums)) + ".0" * zeros + q)
    assert base == padded and hash(base) == hash(padded)


@settings(max_examples=500)
@given(st.text())
def test_arbitrary_text_never_crashes(s):
    """Garbage may be refused with ValueError (the documented contract) but nothing else may escape; accepted text is orderable."""
    try:
        x = LooseVer(s)
    except ValueError:
        return
    assert x == x and not (x < x)
    assert [x < lv("1.0"), x == lv("1.0"), x > lv("1.0")].count(True) == 1
    hash(x)
    x.is_prerelease


@given(st.binary())
def test_arbitrary_bytes_decoded_never_crash(b):
    try:
        LooseVer(b.decode("utf-8", "replace"))
    except ValueError:
        pass


@given(st.lists(version_strings, min_size=1, max_size=12))
def test_sorting_is_consistent(vs):
    s = sorted(lv(v) for v in vs)
    assert all(s[i] <= s[i + 1] for i in range(len(s) - 1))
    assert sorted(reversed(s)) == s


@given(st.lists(num, min_size=1, max_size=4), st.sampled_from(["alpha", "beta", "rc", "m1", "snapshot"]))
def test_prerelease_sorts_before_its_release(nums, qual):
    rel = ".".join(map(str, nums))
    assert lv(f"{rel}-{qual}") < lv(rel)
    assert lv(f"{rel}-{qual}").is_prerelease and not lv(rel).is_prerelease


@given(num, num, num, st.integers(1, 10_000))
def test_numeric_ordering_holds(a, b, c, d):
    assert lv(f"{a}.{b}.{c}") < lv(f"{a}.{b}.{c + d}")
    assert lv(f"{a}.{b}.{c}") < lv(f"{a}.{b + d}.0")
    assert lv(f"{a}.{b}.{c}") < lv(f"{a + d}.0.0")
    assert lv(f"{a}.9999.9999") < lv(f"{a + 1}")


# -- CalVer: a new year is not a breaking major ---------------------------------------------------------------------------

years = st.integers(1990, 2100)


@given(years, st.integers(0, 12), years, st.integers(0, 12), st.sampled_from(["PyPI", *LOOSE_ECOSYSTEMS]))
def test_calver_years_are_not_major_bumps(y1, m1, y2, m2, eco):
    a, b = f"{y1}.{m1}", f"{y2}.{m2}"
    assert V.major_of(eco, a) == V.major_of(eco, b) == -1
    assert V.breaking_key(eco, a) == V.breaking_key(eco, b)


@pytest.mark.parametrize("eco", ["PyPI", *LOOSE_ECOSYSTEMS])
def test_calver_examples(eco):
    assert V.breaking_key(eco, "2024.1") == V.breaking_key(eco, "2026.3")
    assert V.cmp(eco, "2024.1", "2026.3") == -1


@given(st.integers(0, 1989), st.integers(0, 50), st.sampled_from(["PyPI", *LOOSE_ECOSYSTEMS]))
def test_ordinary_majors_still_are_boundaries(major, minor, eco):
    assert V.major_of(eco, f"{major}.{minor}") == major
    assert V.breaking_key(eco, f"{major}.{minor}") != V.breaking_key(eco, f"{major + 1}.0")


# -- semver ordering ------------------------------------------------------------------------------------------------------

sv = st.tuples(num, num, num)


@given(sv, sv)
def test_semver_ordering_matches_tuple_ordering(a, b):
    sa, sb = ".".join(map(str, a)), ".".join(map(str, b))
    assert V.cmp("npm", sa, sb) == sign(a, b)
    assert V.cmp("Maven", sa, sb) == sign(a, b)
    assert V.cmp("PyPI", sa, sb) == sign(a, b)


@given(sv, sv, sv)
def test_semver_transitive_across_ecosystems(a, b, c):
    for eco in ("npm", "Maven", "PyPI"):
        s = [".".join(map(str, t)) for t in (a, b, c)]
        if V.cmp(eco, s[0], s[1]) <= 0 and V.cmp(eco, s[1], s[2]) <= 0:
            assert V.cmp(eco, s[0], s[2]) <= 0


@given(sv)
def test_semver_zero_major_minor_is_the_boundary(t):
    major, minor, patch = t
    if major == 0:
        assert V.breaking_key("npm", f"0.{minor}.{patch}") == (0, minor)
        assert V.breaking_key("npm", f"0.{minor}.{patch}") != V.breaking_key("npm", f"0.{minor + 1}.0")

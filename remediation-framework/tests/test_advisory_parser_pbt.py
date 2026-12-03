"""Property-based tests for the OSV advisory parser (vulndb.models.Advisory.parse_osv / from_osv)."""
from __future__ import annotations

import json

from hypothesis import given, settings, strategies as st

from remediation.vulndb.models import Advisory

META = dict(source="osv-bulk", license="CC-BY-4.0", attribution="OSV")


def parse(raw):
    return Advisory.parse_osv(raw, **META)


json_scalars = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text()
json_values = st.recursive(json_scalars, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4),
                           max_leaves=25)

event = st.dictionaries(st.sampled_from(["introduced", "fixed", "last_affected", "limit", "x"]), json_values, max_size=3)
range_ = st.fixed_dictionaries({}, optional={"type": st.sampled_from(["ECOSYSTEM", "SEMVER", "GIT", None, 5, "x"]),
                                              "events": st.lists(event | json_values, max_size=4) | json_values})
affected = st.fixed_dictionaries({}, optional={
    "package": st.fixed_dictionaries({}, optional={"ecosystem": json_values, "name": json_values}) | json_values,
    "ranges": st.lists(range_ | json_values, max_size=3) | json_values,
    "versions": st.lists(json_values, max_size=4) | json_values})
# keys of a real OSV record, with values of the right *or the wrong* type: structurally valid, semantically wrong
records = st.fixed_dictionaries({}, optional={
    "id": json_values | st.sampled_from(["GHSA-xxxx-yyyy-zzzz", "CVE-2024-1", ""]),
    "aliases": st.lists(json_values, max_size=3) | json_values,
    "summary": json_values, "details": json_values, "modified": json_values,
    "affected": st.lists(affected | json_values, max_size=3) | json_values,
    "database_specific": st.fixed_dictionaries({}, optional={"severity": json_values}) | json_values,
    "references": st.lists(st.fixed_dictionaries({}, optional={"url": json_values}) | json_values, max_size=3) | json_values,
}).map(dict)


def check_result(a):
    assert isinstance(a, Advisory)
    assert isinstance(a.id, str) and a.id
    assert isinstance(a.affected, list)
    assert isinstance(a.aliases, list) and all(isinstance(x, str) for x in a.aliases)
    assert isinstance(a.summary, str) and isinstance(a.details, str) and isinstance(a.severity, str)
    assert isinstance(a.references, list) and all(isinstance(x, str) for x in a.references)
    for af in a.affected:
        assert isinstance(af.ecosystem, str) and isinstance(af.name, str)
        assert isinstance(af.versions, list) and all(isinstance(v, str) for v in af.versions)
        for r in af.ranges:
            assert isinstance(r["events"], list) and all(isinstance(e, dict) for e in r["events"])


@settings(max_examples=500)
@given(st.binary())
def test_never_raises_on_arbitrary_bytes(b):
    r = parse(b)
    assert r is None or isinstance(r, Advisory)


@settings(max_examples=500)
@given(st.text())
def test_never_raises_on_arbitrary_text(s):
    r = parse(s)
    assert r is None or isinstance(r, Advisory)


@settings(max_examples=500)
@given(json_values)
def test_never_raises_on_any_json_document(doc):
    r = parse(json.dumps(doc))
    if r is not None:
        check_result(r)


@settings(max_examples=500)
@given(records)
def test_never_raises_on_structurally_valid_but_wrong_json(rec):
    """from_osv gets the dict directly (the bulk/feed/store call sites); parse_osv gets its serialisation."""
    for call in (lambda: Advisory.parse_osv(json.dumps(rec), **META), lambda: _from_osv_or_none(rec)):
        r = call()
        assert r is None or isinstance(r, Advisory)


def _from_osv_or_none(rec):
    try:
        return Advisory.from_osv(rec, **META)
    except ValueError:                       # the single documented refusal: no usable id
        return None


@settings(max_examples=500)
@given(records)
def test_success_means_id_str_and_affected_list(rec):
    r = parse(json.dumps(rec))
    if r is not None:
        check_result(r)
    elif isinstance(rec.get("id"), str) and rec["id"]:
        raise AssertionError("a record with a usable id must parse")


@settings(max_examples=300)
@given(records | json_values | st.binary() | st.text())
def test_parsing_twice_gives_the_same_result(x):
    raw = x if isinstance(x, (bytes, str)) else json.dumps(x)
    assert parse(raw) == parse(raw)
    assert parse(raw) == parse(raw.encode() if isinstance(raw, str) else raw)


def test_deeply_nested_json_does_not_raise():
    assert parse("[" * 200_000) is None
    assert parse(b'{"id":"X","a":' + b"[" * 200_000) is None


def test_recorded_osv_record_roundtrips():
    from pathlib import Path
    raw = (Path(__file__).parent / "recorded" / "osv_vuln.json").read_bytes()
    a = parse(raw)
    assert a is not None and a.id == "GHSA-9hjg-9r4m-mvj7" and a.affected


def test_bom_and_surrogates():
    assert parse(b"\xef\xbb\xbf" + b'{"id":"A-1"}') is None or parse(b"\xef\xbb\xbf" + b'{"id":"A-1"}').id == "A-1"
    assert parse('{"id":"\\ud800"}') is None or isinstance(parse('{"id":"\\ud800"}').id, str)

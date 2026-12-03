"""A fix that needs a newer, non-vulnerable companion pin must move that pin itself (flask 3 + itsdangerous==2.1.2)."""
import json, shutil
import pytest
from remediation.mirror import Mirror
from remediation.pipeline import run, Strategy
from remediation.registry import MirrorMetaClient
from conftest import FX, REPOS


def packages(tmp_path, helper_versions, needs):
    """The fixture packages, plus acme-helper, with acme-yamlish 1.0.1+ declaring `needs`."""
    d = tmp_path / "packages"; shutil.copytree(FX / "packages", d)
    reg = json.loads((d / "registry.json").read_text())
    reg["pypi/acme-helper"] = {v: "2023-01-01" for v in helper_versions}
    (d / "registry.json").write_text(json.dumps(reg))
    for v in helper_versions:
        p = d / "pypi/acme-helper" / v / "acme_helper"; p.mkdir(parents=True); (p / "__init__.py").write_text("")
    for v in ("1.0.1", "1.1.0", "2.0.0"):
        (d / "pypi/acme-yamlish" / v / "REQUIRES").write_text(needs + "\n")
    return d


def go(ctx, tmp_path, helper_versions=("2.0.0", "2.1.0", "2.2.0"), needs="acme-helper>=2.1", approved=()):
    r = tmp_path / "r"; shutil.copytree(REPOS / "py-yamlish", r)
    (r / "requirements.txt").write_text("acme-yamlish==1.0.0\nacme-helper==2.0.0\n")
    with Mirror(packages(tmp_path, helper_versions, needs)) as m:
        ctx.registry, ctx.registry_url, ctx.approved_majors = MirrorMetaClient(m.url), m.url, set(approved)
        return run(r, ctx, Strategy("resolver", False))


def test_companion_pin_is_raised_to_the_lowest_version_that_satisfies_the_fix(ctx, tmp_path):
    ev = go(ctx, tmp_path)
    assert ev["outcome"] == "verified", ev
    assert ev["versions"]["acme-helper"] == {"from": "2.0.0", "to": "2.1.0"}
    assert ev["versions"]["acme-yamlish"]["to"] == "1.0.1"          # the security fix itself is not downgraded or skipped
    assert "acme-helper==2.1.0" in ev["changed_files"]["requirements.txt"]
    plan = next(p for p in ev["plan"] if p["package"] == "acme-helper")
    assert plan["advisories"] == [] and "acme-yamlish" in plan["reason"]
    from remediation.evidence import render_markdown
    assert "acme-yamlish" in next(l for l in render_markdown(ev, "j").splitlines() if l.startswith("- `acme-helper`"))


def test_companion_needing_a_major_bump_waits_for_approval(ctx, tmp_path):
    ev = go(ctx, tmp_path, helper_versions=("2.0.0", "3.0.0"), needs="acme-helper>=3")
    assert ev["outcome"] == "needs_approval" and ev["needs_approval_for"] == ["acme-helper"]


def test_companion_major_bump_goes_through_once_approved(ctx, tmp_path):
    ev = go(ctx, tmp_path, helper_versions=("2.0.0", "3.0.0"), needs="acme-helper>=3", approved=("acme-helper",))
    assert ev["outcome"] == "verified" and ev["versions"]["acme-helper"]["to"] == "3.0.0"

"""Target discovery: OSV index, scoring rules and scope integration -- offline fixtures only."""
import json
import zipfile

import yaml

from vulnflow import discover as d


def _osv(tmp_path):
    recs = {
        "GHSA-aaaa-bbbb-cccc.json": {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1", "PYSEC-2026-1"],
                                     "published": "2026-05-01T00:00:00Z", "summary": "Zip slip in extract()",
                                     "database_specific": {"cwe_ids": ["CWE-22"], "severity": "HIGH"},
                                     "affected": [{"package": {"ecosystem": "PyPI", "name": "Zippy_Lib"},
                                                   "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}]}],
                                     "references": [{"type": "FIX", "url": "https://github.com/o/zippy/commit/abc1234"}]},
        "PYSEC-2026-1.json": {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-1", "GHSA-aaaa-bbbb-cccc"],
                              "affected": [{"package": {"ecosystem": "PyPI", "name": "zippy-lib"}}]},
        "MAL-2026-9.json": {"id": "MAL-2026-9", "affected": [{"package": {"ecosystem": "PyPI", "name": "evil"}}]},
        "GHSA-wwww-wwww-wwww.json": {"id": "GHSA-wwww-wwww-wwww", "withdrawn": "2026-01-01",
                                     "affected": [{"package": {"ecosystem": "PyPI", "name": "zippy-lib"}}]},
    }
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as z:
        for n, r in recs.items():
            z.writestr(n, json.dumps(r))
    return path


def test_index_dedupes_aliases_skips_malware_and_withdrawn(tmp_path):
    idx = d.build_index(_osv(tmp_path))
    assert set(idx) == {"zippy-lib"}
    [a] = idx["zippy-lib"]
    assert a["id"].startswith("GHSA") and a["classes"] == ["path-traversal"] and a["cve"] == "CVE-2026-1"
    assert a["fixed"] == ["1.2"] and a["fixes"] == ["https://github.com/o/zippy/commit/abc1234"]


def test_variant_scoring_is_explained_and_penalises_saturation(tmp_path):
    idx = d.build_index(_osv(tmp_path))
    dl = {"zippy-lib": (2000, 3_000_000), "boto3": (1, 2_000_000_000), "other": (50, 900_000_000)}
    [c] = d.candidates_for("variant", ["path-traversal"], idx, dl, set())
    assert c.name == "zippy-lib" and c.score == round(sum(p for p, _ in c.breakdown), 1)
    assert any("bugs cluster" in why for _, why in c.breakdown)
    top = d.Candidate("famous", rank=10, downloads=10**9, advisories=[{}] * 3)
    d.prescore(top, "surface")
    assert any("heavily audited" in why for _, why in top.breakdown)


def test_enrichment_rewards_disclosability_and_excludes_archived():
    c = d.Candidate("x", repo="o/x", pushed_at="2099-01-01T00:00:00Z", pvr=True, language="Python")
    d.enrich_score(c)
    reasons = " ".join(w for _, w in c.breakdown)
    assert "private vulnerability reporting" in reasons and "Python" in reasons and c.score > 0
    gone = d.Candidate("y", repo="o/y", archived=True)
    d.enrich_score(gone)
    assert gone.excluded
    ml = d.Candidate("torch-thing", repo="o/t", summary="LLM agent toolkit")
    d.enrich_score(ml)
    assert any("huntr" in label for label, _ in ml.bounty)


def test_surface_profile_skips_stub_and_sdk_packages(tmp_path):
    dl = {"types-requests": (5, 10**8), "mypy-boto3-s3": (6, 10**8), "tarball-extractor": (900, 10**6)}
    names = [c.name for c in d.candidates_for("surface", list(d.CLASSES), {}, dl, set())]
    assert names == ["tarball-extractor"]


def test_repo_from_pypi_prefers_source_url():
    info = {"project_urls": {"Funding": "https://github.com/sponsors/me", "Homepage": "https://x.org",
                             "Source": "https://github.com/me/proj.git"}}
    assert d.repo_from_pypi(info) == "me/proj"


def test_add_target_appends_to_scope_and_keeps_comments(tmp_path, monkeypatch, workspace):
    def fake_clone(cmd, **kw):
        (tmp_path / "clones" / "zippy-lib").mkdir(parents=True)
    monkeypatch.setattr(d.subprocess, "run", fake_clone)
    scope = workspace / "scope.yml"
    scope.write_text("# keep me\n" + scope.read_text())
    d.add_target("Zippy_Lib", scope, tmp_path / "clones", repo="o/zippy")
    text = scope.read_text()
    assert text.startswith("# keep me")
    names = [t["name"] for t in yaml.safe_load(text)["targets"]]
    assert names[-1] == "zippy-lib"
    d.add_target("zippy-lib", scope, tmp_path / "clones", repo="o/zippy")       # idempotent
    assert [t["name"] for t in yaml.safe_load(scope.read_text())["targets"]].count("zippy-lib") == 1

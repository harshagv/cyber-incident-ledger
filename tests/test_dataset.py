"""Dataset-wide checks: duplicates, date order, and the repository's real data and docs."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from conftest import NOW
from test_pipeline import base_incident

from pipeline import store, validate

ROOT = Path(__file__).resolve().parents[1]


def entry(eid: str, date: str, **over) -> dict:
    return base_incident(id=f"{date[:7]}-{eid}", date_disclosed=date, **over)


# --------------------------------------------------------------------------- duplicates


def test_same_title_and_date_is_a_duplicate():
    a = entry("a", "2026-11-10")
    b = entry("b", "2026-11-10", title="EXAMPLE CORP  data-breach!")
    found = validate.duplicates([a, b])
    assert set(found) == {a["id"], b["id"]}
    assert "same title and date" in found[a["id"]][0]


def test_same_victim_and_type_within_30_days_is_a_duplicate():
    a = entry("a", "2026-11-01", title="Example Corp breach")
    b = entry("b", "2026-11-25", title="Example Corporation customer data stolen")
    b["victims"] = [{"name": "Example Corporation", "sector": "retail", "country_iso2": "US"}]
    assert "same victim" in validate.duplicates([a, b])[a["id"]][0]


def test_same_cves_and_type_within_30_days_is_a_duplicate():
    kev = {"incident_types": ["exploited-vulnerability"], "victims": [], "cves": ["CVE-2026-0001"]}
    a = entry("a", "2026-11-01", title="Exploited flaw in Widget", **kev)
    b = entry("b", "2026-11-20", title="Widget vulnerability exploited", **kev)
    assert "same CVEs" in validate.duplicates([a, b])[b["id"]][0]


@pytest.mark.parametrize(
    "change",
    [
        {"date_disclosed": "2026-12-20"},  # same victim and type, but more than 30 days apart
        {"incident_types": ["ransomware"]},  # same victim, different kind of incident
        {"victims": [{"name": "Other Ltd", "sector": "retail", "country_iso2": "GB"}]},
    ],
)
def test_related_but_separate_incidents_are_not_duplicates(change):
    a = entry("a", "2026-11-10", title="Example Corp breach")
    change = dict(change)
    b = entry("b", change.pop("date_disclosed", "2026-11-12"), title="Another report", **change)
    assert validate.duplicates([a, b]) == {}


def test_a_worm_and_a_later_kev_listing_of_its_cve_are_related_not_duplicates():
    worm = entry(
        "worm", "2008-11-01", title="Worm", incident_types=["malware"], cves=["CVE-2008-4250"], victims=[]
    )
    kev = entry(
        "kev",
        "2026-05-20",
        title="Exploited Windows flaw",
        incident_types=["exploited-vulnerability"],
        cves=["CVE-2008-4250"],
        victims=[],
    )
    assert validate.duplicates([worm, kev]) == {}


def test_reviewed_pairs_are_not_reported(tmp_path):
    a = entry("a", "2026-11-01", title="Example Corp breach")
    b = entry("b", "2026-11-25", title="Example Corp second breach")
    path = tmp_path / "distinct.yaml"
    path.write_text(yaml.safe_dump({"distinct": [{"ids": [a["id"], b["id"]], "reason": "separate systems"}]}))
    assert validate.duplicates([a, b], validate.reviewed_distinct(path)) == {}


def test_reviewed_pairs_need_a_reason(tmp_path):
    path = tmp_path / "distinct.yaml"
    path.write_text(yaml.safe_dump({"distinct": [{"ids": ["x", "y"]}]}))
    with pytest.raises(ValueError, match="reason"):
        validate.reviewed_distinct(path)


def test_validate_all_reports_duplicates_across_files(tmp_path):
    a = entry("example-corp-data-breach", "2026-11-10")
    b = entry("example-corp-breach-again", "2026-11-10")
    for inc in (a, b):
        store.write(inc, tmp_path)
    problems = validate.validate_all(tmp_path)
    assert len(problems) == 2
    assert all(any("possible duplicate" in e for e in errs) for errs in problems.values())


# --------------------------------------------------------------------------- dates


@pytest.mark.parametrize(("occurred", "ok"), [("2026-11-09", True), ("2026-11", True), ("2026-11-11", False)])
def test_date_occurred_cannot_follow_disclosure(occurred, ok):
    errs = validate.validate_incident(base_incident(date_occurred=occurred), now=NOW)
    assert (not any("date_occurred" in e for e in errs)) is ok


# --------------------------------------------------------------------------- the real dataset


def test_repository_dataset_is_valid():
    assert validate.validate_all() == {}


def test_repository_generated_files_are_current(capsys):
    from pipeline import render

    assert render.main(["--check"]) == 0, capsys.readouterr().out


def test_repository_ledger_is_chronological():
    text = (ROOT / "INCIDENTS.md").read_text()
    # "Latest additions" repeats new entries in the same format; the ledger proper follows the contents
    text = text.split("\n## Contents", 1)[1]
    dates = re.findall(r"^- \*\*(\d{4}(?:-\d{2}){0,2})\*\*", text, flags=re.M)
    data = json.loads((ROOT / "data" / "incidents.json").read_text())
    assert len(dates) == data["count"] == len(data["incidents"])
    # month or year precision is shown as 2025-08 or 2025; compare as the first day of the period
    full = [d + "-01" * (2 - d.count("-")) for d in dates]
    assert full == sorted(full)


# --------------------------------------------------------------------------- documentation links

DOCS = [ROOT / "README.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").rglob("*.md"))]
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")
SITE = "https://cyber-incident-ledger.harshagv.me"


def slug(heading: str) -> str:
    """GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    text = re.sub(r"```.*?```", "", path.read_text(), flags=re.S)
    return {slug(h) for h in re.findall(r"^#{1,6}\s+(.+?)\s*#*\s*$", text, flags=re.M)}


def links(path: Path):
    text = re.sub(r"```.*?```", "", path.read_text(), flags=re.S)
    return LINK.findall(text)


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_and_anchors_resolve(doc):
    broken = []
    for href in links(doc):
        if re.match(r"^[a-z]+:", href):
            continue
        target, _, frag = href.partition("#")
        path = (doc.parent / target).resolve() if target else doc
        missing_anchor = bool(frag) and path.suffix == ".md" and path.exists() and frag not in anchors(path)
        if not path.exists() or missing_anchor:
            broken.append(href)
    assert not broken, f"broken links in {doc.name}: {broken}"


def test_links_to_the_ledger_point_at_real_entries_and_filters():
    ids = {p.stem for p in (ROOT / "data" / "incidents").rglob("*.yaml")}
    types = set(
        json.loads((ROOT / "schema" / "incident.schema.json").read_text())["$defs"]["incidentType"]["enum"]
    )
    bad = []
    for doc in DOCS:
        for href in links(doc):
            if not href.startswith(SITE):
                continue
            if m := re.match(rf"{re.escape(SITE)}/incidents/([^/]+)/$", href):
                ok = m.group(1) in ids
            elif m := re.match(rf"{re.escape(SITE)}/explore/\?type=([a-z-]+)$", href):
                ok = m.group(1) in types
            else:
                ok = True
            if not ok:
                bad.append((doc.name, href))
    assert not bad


def test_response_guide_has_no_leftover_reference_pack_names():
    guide = ROOT / "docs" / "incident-response"
    for path in guide.rglob("*.md"):
        assert not re.search(r"sectemplates|security\s*templates", path.read_text(), flags=re.I), path.name

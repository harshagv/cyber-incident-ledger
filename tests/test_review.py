"""The review list points editors at likely official disclosures and asserts nothing itself."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from collectors.base import Candidate
from collectors.runner import RunOutput
from pipeline import review, run
from pipeline.dedupe import MergeLog

NOW = datetime(2026, 12, 22, 9, tzinfo=UTC)


def report(*names, url="https://news.example.org/1", days_ago=1, records=None, **signals):
    day = (NOW - timedelta(days=days_ago)).date()
    return Candidate(
        source="itnews",
        tier=3,
        kind="news",
        url=url,
        source_title="iTnews report",
        title=f"{' and '.join(names)} data breach",
        date_disclosed=day,
        summary="iTnews reported a data breach. Not yet confirmed by an authoritative source.",
        victims=[{"name": n, "sector": "retail", "country_iso2": None} for n in names],
        incident_types=["data-breach"],
        records_affected=records,
        status="alleged",
        role="discovery",
        signals={"outlet": "iTnews", "incident": True, "disclosed": False, "region": None, **signals},
        key=f"news:{url}",
    )


def entry(name, days_ago):
    return {
        "date_disclosed": (NOW - timedelta(days=days_ago)).date().isoformat(),
        "victims": [{"name": name}],
    }


def test_lists_likely_disclosures_with_the_criterion_to_check():
    cands = [
        report("Example Grocer", disclosed=True),
        report("Department of Examples", url="https://news.example.org/2"),
        report("Plain Retail", url="https://news.example.org/3"),
        report("Local Mart", url="https://news.example.org/4", region="AU"),
    ]
    items = {i["organisation"]: i for i in review.update(None, cands, {}, NOW)["items"]}
    assert set(items) == {"Example Grocer", "Department of Examples", "Local Mart"}
    assert items["Example Grocer"]["check"] == ["C7"]
    assert items["Department of Examples"]["check"] == ["C10"]
    assert items["Local Mart"]["check"] == ["C7"]


def test_a_headline_naming_two_organisations_lists_both():
    out = review.update(None, [report("Kmart", "Aldi Australia", disclosed=True)], {}, NOW)
    assert [i["organisation"] for i in out["items"]] == ["Aldi Australia", "Kmart"]


def test_reports_accumulate_and_a_rerun_adds_nothing():
    first = review.update(None, [report("Example Grocer", disclosed=True, days_ago=3)], {}, NOW)
    second = report("Example Grocer", url="https://news.example.org/2", disclosed=True)
    both = review.update(first, [second], {}, NOW)
    assert len(both["items"]) == 1 and len(both["items"][0]["reports"]) == 2
    assert review.update(both, [second], {}, NOW) == both


def test_leaves_the_list_when_an_entry_exists_or_it_goes_stale():
    listed = review.update(None, [report("Example Grocer", disclosed=True)], {}, NOW)
    assert review.update(listed, [], {"x": entry("Example Grocer Ltd", 5)}, NOW)["items"] == []
    assert review.update(listed, [], {"x": entry("Example Grocer Ltd", 300)}, NOW)["items"]
    assert review.update(listed, [], {}, NOW + timedelta(days=90))["items"] == []


def test_malformed_rows_are_dropped_not_fatal():
    bad = {"items": [{"organisation": "X"}, "text", {"organisation": "Y", "first_reported": "soon"}]}
    assert review.update(bad, [], {}, NOW)["items"] == []


def test_listing_never_creates_an_entry_and_several_names_never_merge_into_one():
    a = report("Kmart", "Aldi Australia", disclosed=True, records=2_000_000)
    b = report(
        "Kmart", "Aldi Australia", url="https://other.example.org/2", records=2_000_000, outlet="Other"
    )
    b.source = "other"
    records = run.build_records(RunOutput(), NOW, set(), [a, b])
    entries, out = run.process({}, records, NOW, MergeLog(Path("/dev/null"), NOW))
    assert entries == {} and out.review_queue[0]["reason"] == "names several organisations"

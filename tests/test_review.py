"""The review list points editors at likely official disclosures and asserts nothing itself."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from collectors.base import Candidate
from collectors.runner import RunOutput
from pipeline import moved, review, run, store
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


def test_lists_every_named_organisation_with_the_criterion_to_check():
    cands = [
        report("Example Grocer", disclosed=True),
        report("Department of Examples", url="https://news.example.org/2"),
        report("Plain Retail", url="https://news.example.org/3"),
        report("Local Mart", url="https://news.example.org/4", region="AU"),
    ]
    items = {i["organisation"]: i for i in review.update(None, cands, {}, NOW)["items"]}
    assert set(items) == {"Example Grocer", "Department of Examples", "Plain Retail", "Local Mart"}
    assert items["Plain Retail"]["check"] == []  # finding an incident and judging it are separate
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
    bad = {"items": [{"id": "x"}, "text", {"id": "y", "organisation": "Y", "first_reported": "soon"}]}
    assert review.update(bad, [], {}, NOW)["items"] == []


def ids(listed):
    return [i["id"] for i in listed["items"]]


def test_a_large_figure_is_listed_even_without_a_name():
    c = report(url="https://news.example.org/tax", records=8_500_000)
    (item,) = review.update(None, [c], {}, NOW)["items"]
    assert item["id"].startswith("report-") and item["check"] == ["C1"]
    assert item["organisation"] == review.UNNAMED
    assert review.update(None, [report(url="https://news.example.org/x")], {}, NOW)["items"] == []


def test_ten_outlets_repeating_one_statement_are_one_origin():
    same = [
        report("Example Grocer", url=f"https://o{n}.example/1", disclosed=True, outlet=f"O{n}", origin=o)
        for n, o in enumerate([review.STATEMENT, review.STATEMENT, review.STATEMENT])
    ]
    assert review.update(None, same, {}, NOW)["items"][0]["separate_origins"] == 1
    credited = [
        {"outlet": "iTnews", "origin": "BleepingComputer"},
        {"outlet": "BleepingComputer", "origin": review.NOT_STATED},
        {"outlet": "The Record", "origin": review.NOT_STATED},
    ]
    assert review.separate_origins(credited) == 2


def test_differing_figures_are_flagged():
    a = report("Example Grocer", records=2_000_000, records_claimed=2_000_000)
    b = report("Example Grocer", url="https://b.example/2", records=5_000_000, records_claimed=5_000_000)
    assert review.update(None, [a, b], {}, NOW)["items"][0]["figures_differ"] is True
    assert review.update(None, [a], {}, NOW)["items"][0]["figures_differ"] is False


def decision(outcome, days_ago=0, **kw):
    checked = (NOW - timedelta(days=days_ago)).date()
    return {
        "example-grocer": {
            "id": "example-grocer",
            "decision": outcome,
            "checked_on": checked,
            "considered": ["C7"],
            "reason": "Checked its site.",
            **kw,
        }
    }


def test_rejected_lead_stays_away_until_something_new():
    c = report("Example Grocer", disclosed=True)
    assert ids(review.update(None, [c], {}, NOW, decision("rejected"))) == []
    bigger = report("Example Grocer", url="https://b.example/2", disclosed=True, records=3_000_000)
    back = review.update(None, [bigger], {}, NOW, decision("rejected"))
    assert ids(back) == ["example-grocer"] and back["items"][0]["last_check"]["decision"] == "rejected"
    assert ids(review.update(None, [c], {}, NOW, decision("rejected", days_ago=40))) == ["example-grocer"]


def test_waiting_lead_stays_below_unchecked_ones():
    cands = [
        report("Example Grocer", disclosed=True, origin=review.STATEMENT),
        report("Other Bank", url="https://b.example/2", disclosed=True, days_ago=9),
    ]
    listed = review.update(None, cands, {}, NOW, decision("waiting"))
    assert ids(listed) == ["other-bank", "example-grocer"]
    assert listed["items"][1]["last_check"]["reason"] == "Checked its site."


@pytest.mark.parametrize(
    ("row", "problem"),
    [
        ("{id: a, decision: maybe, checked_on: 2026-12-01, reason: x}", "decision must be"),
        ("{id: a, decision: rejected, checked_on: 2026-12-01}", "needs a reason"),
        ("{id: a, decision: rejected, checked_on: soon, reason: x}", "must be a date"),
        ("{id: a, decision: added, checked_on: 2026-12-01, reason: x}", "needs its entry"),
        ("{id: A b, decision: rejected, checked_on: 2026-12-01, reason: x}", "needs the id"),
        (
            "{id: a, decision: added, checked_on: 2026-12-01, reason: x, entry: nope, "
            "official_url: 'https://e.example/1'}",
            "there is no entry",
        ),
    ],
)
def test_decision_file_problems_are_reported(tmp_path, row, problem):
    path = tmp_path / review.DECISIONS
    path.write_text(f"decisions:\n- {row}\n")
    assert problem in "; ".join(review.decision_problems(path, {}))


def test_added_needs_an_official_source_of_that_entry(tmp_path):
    path = tmp_path / review.DECISIONS
    path.write_text(
        "decisions:\n- {id: a, decision: added, checked_on: 2026-12-01, reason: x, entry: e1, "
        "official_url: 'https://e.example/1'}\n"
    )
    source = {"url": "https://e.example/1", "kind": "news"}
    assert "not an official source" in review.decision_problems(path, {"e1": {"sources": [source]}})[0]
    source["kind"] = "victim-statement"
    assert review.decision_problems(path, {"e1": {"sources": [source]}}) == []


def test_command_records_a_decision_and_keeps_the_file_comments(tmp_path, capsys):
    today = datetime.now(UTC).replace(microsecond=0)
    c = report("Example Grocer", disclosed=True)
    c.date_disclosed = today.date()
    store.write_json(tmp_path / review.REVIEW_LIST, review.update(None, [c], {}, today))
    path = tmp_path / review.DECISIONS
    path.write_text("# keep me\ndecisions: []\n")
    base = ["--data", str(tmp_path)]
    assert review.main(base) == 0 and "example-grocer" in capsys.readouterr().out
    assert review.main([*base, "decide", "nobody", "rejected", "--reason", "x"]) == 1
    # an added lead without an entry is refused and leaves the file alone
    assert review.main([*base, "decide", "example-grocer", "added", "--reason", "x"]) == 1
    assert path.read_text() == "# keep me\ndecisions: []\n"
    assert (
        review.main([*base, "decide", "example-grocer", "rejected", "--reason", "Too small: 40 people."]) == 0
    )
    assert path.read_text().startswith("# keep me\n")
    saved = review.load_decisions(path)["example-grocer"]
    assert saved["considered"] == ["C7"] and saved["reason"] == "Too small: 40 people."
    assert store.read_json(tmp_path / review.REVIEW_LIST)["items"] == []


def test_the_repository_decisions_are_valid():
    old_ids = moved.load(store.DATA / moved.MOVED)
    assert review.decision_problems(store.DATA / review.DECISIONS, store.load_all(), old_ids) == []


def test_listing_never_creates_an_entry():
    a = report("Example Grocer", disclosed=True, records=2_000_000)
    b = report("Example Grocer", url="https://other.example.org/2", records=2_000_000, outlet="Other")
    b.source = "other"
    records = run.build_records(RunOutput(), NOW, set(), [a, b])
    entries, out = run.process({}, records, NOW, MergeLog(Path("/dev/null"), NOW))
    assert entries == {} and out.created == [] and all(r.held for r in records)


def test_one_headline_in_many_does_not_set_the_country():
    # "Google breach: what Indian users should know" once put Google in India
    cands = [report("Example Search", url=f"https://news.example.org/{n}") for n in range(3)]
    cands.append(report("Example Search", url="https://news.example.org/9", country="IN"))
    assert review.update(None, cands, {}, NOW)["items"][0]["country"] is None
    assert review.update(None, cands[2:], {}, NOW)["items"][0]["country"] == "IN"  # half of them
    named = [report("Example Search Japan", country="IN")]
    assert review.update(None, named, {}, NOW)["items"][0]["country"] == "JP"


def test_a_name_that_a_newer_rule_refuses_leaves_the_list_and_is_logged():
    listed = review.update(None, [report("Example Grocer")], {}, NOW)
    row = listed["items"][0]
    for n, wrong in enumerate(("Beispiellose Welle", "Navidad", "Japón")):
        listed["items"].append({**row, "id": f"wrong-{n}", "organisation": wrong})
    dropped = []
    after = review.update(listed, [], {}, NOW, dropped=dropped)
    assert [i["organisation"] for i in after["items"]] == ["Example Grocer"]
    assert {d["reason"] for d in dropped} == {review.NO_NAME} and len(dropped) == 3


def test_a_blocked_page_is_dropped_from_leads_already_listed():
    listed = review.update(None, [report("Leaked.cx", official_url="https://leaked.cx/")], {}, NOW)
    assert listed["items"][0]["official_pages"] == []
    listed["items"][0]["official_pages"] = ["https://leaked.cx/"]  # as published on 30 December
    after = review.update(listed, [], {}, NOW)["items"][0]
    assert after["official_pages"] == [] and after["verification"] == "reported"

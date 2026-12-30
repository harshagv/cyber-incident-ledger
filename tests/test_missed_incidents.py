"""The incidents the ledger missed in December 2026 stay found.

Each case in tests/fixtures/missed_incidents.yaml goes through the real collectors, matcher and
review list. These tests cover recognition and handling. Whether a source carries a report on the
day is measured by the pipeline on every run (see tests/test_metrics.py), not assumed here.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from xml.sax.saxutils import escape

import pytest
import yaml
from conftest import CONFIGS, ROOT, make

from collectors.runner import RunOutput
from pipeline import criteria, rejections, review, run
from pipeline.dedupe import MergeLog

NOW = datetime(2026, 12, 30, 13, 5, tzinfo=UTC)  # 31 December, 00:05 in Sydney
DATA = yaml.safe_load((ROOT / "tests/fixtures/missed_incidents.yaml").read_text(encoding="utf-8"))
CASES = {c["id"]: c for c in DATA["cases"]}
FOUND = [i for i, c in CASES.items() if c["expect"]]

# The baseline. A group may gain cases and may never be dropped.
GROUPS = {
    "Google (Gemini AI models)",
    "Synnex Australia",
    "Golf Australia (CONNECT)",
    "HelloFresh Australia",
    "NSW Police Force",
    "Phoenix Contact (Germany)",
    "Omnia Agents and Fnac España (Spain)",
    "Indian banking sector",
    "University of Queensland",
}


def url_of(case_id: str, n: int) -> str:
    return f"https://news.example.org/{case_id}/{n}"


def collect(source: str, reports: list[dict]):
    """Run reports through the collector of a real source, in that source's own format."""
    c = make(source, since=date(2024, 12, 30), now=NOW)
    if source == "gdelt":
        rows = []
        for r in reports:
            when = datetime.fromisoformat(r["published"].replace("Z", "+00:00"))
            rows.append(
                {
                    "url": r["url"],
                    "title": r["headline"],
                    "seendate": f"{when:%Y%m%dT%H%M%SZ}",
                    "domain": "news.example.org",
                    "language": "English",
                    "sourcecountry": "Australia",
                }
            )
        return c, c.parse(json.loads(json.dumps(rows)))
    if CONFIGS[source].format == "atom":
        entries = "".join(
            f"<entry><title>{escape(r['headline'])}</title><id>{r['url']}</id><link href='{r['url']}'/>"
            f"<updated>{r['published']}</updated><summary>{escape(r.get('summary', ''))}</summary></entry>"
            for r in reports
        )
        feed = f"<feed xmlns='http://www.w3.org/2005/Atom'><title>t</title>{entries}</feed>"
    else:
        items = "".join(
            f"<item><title>{escape(r['headline'])}</title><link>{r['url']}</link>"
            f"<pubDate>{r['published']}</pubDate>"
            f"<description>{escape(r.get('summary', ''))}</description></item>"
            for r in reports
        )
        feed = f"<rss version='2.0'><channel><title>t</title>{items}</channel></rss>"
    return c, c.parse(feed.encode())


def candidates(case_id: str):
    out = []
    for n, r in enumerate(CASES[case_id]["reports"], 1):
        out += collect(r["source"], [{**r, "url": url_of(case_id, n)}])[1]
    return out


def sec_filing():
    """The Form 8-K under Item 1.05 that Alphabet filed on 29 December, as EDGAR search returns it."""
    hit = {
        "_id": "0001652044-26-000091:goog-20261224.htm",
        "_source": {
            "ciks": ["0001652044"],
            "display_names": ["Alphabet Inc.  (GOOGL, GOOG)  (CIK 0001652044)"],
            "file_date": "2026-12-29",
            "biz_states": ["CA"],
            "sics": ["7370"],
            "form": "8-K",
            "adsh": "0001652044-26-000091",
            "items": ["1.05"],
        },
    }
    c = make("sec_edgar", since=date(2024, 12, 30), now=NOW)
    return c.parse(json.dumps({"hits": {"total": {"value": 1}, "hits": [hit]}}).encode())


def put_through(cands, tmp_path, existing=None):
    records = run.build_records(RunOutput(), NOW, set(existing or {}), cands)
    return run.process(existing or {}, records, NOW, MergeLog(tmp_path / "log", NOW))


# --------------------------------------------------------------------------- the baseline


def test_no_baseline_incident_has_been_dropped_from_the_suite():
    assert {c["group"] for c in CASES.values()} == GROUPS
    banks = {i for i, c in CASES.items() if c["group"] == "Indian banking sector"}
    assert len(banks) == 6
    assert all(c["reports"] for c in CASES.values())


@pytest.mark.parametrize("case_id", FOUND)
def test_the_report_becomes_a_lead_with_the_right_facts(case_id):
    want = CASES[case_id]["expect"]
    listed = review.update(None, candidates(case_id), {}, NOW)["items"]
    lead = next((i for i in listed if i["organisation"] == want["organisation"]), None)
    assert lead, [i["organisation"] for i in listed]
    assert lead["country"] == want["country"]
    assert lead["last_reported"] == want["day"].isoformat()
    assert set(want["how"]) <= set(lead["how"])
    assert lead["check"] == want["check"]
    assert lead["verification"] == want["verification"]
    # the reports that led to it are kept, with who published them
    assert lead["reports"] and all(r["outlet"] and r["url"] for r in lead["reports"])


@pytest.mark.parametrize("case_id", FOUND)
def test_reports_of_one_incident_make_one_lead_and_lose_no_source(case_id):
    reports = CASES[case_id]["reports"]
    listed = review.update(None, candidates(case_id) * 2, {}, NOW)["items"]
    apart = sum(bool(r.get("separate_lead")) for r in reports)
    assert len(listed) == 1 + apart
    urls = [r["url"] for i in listed for r in i["reports"]]
    assert sorted(urls) == sorted(url_of(case_id, n) for n in range(1, len(reports) + 1))


@pytest.mark.parametrize("case_id", FOUND)
def test_news_alone_never_publishes_an_entry(case_id, tmp_path):
    entries, out = put_through(candidates(case_id), tmp_path)
    assert entries == {} and out.created == []


def test_a_technical_fault_is_not_taken_for_an_attack():
    c, out = collect("gdelt", [{**CASES["hdfc-bank"]["reports"][0], "url": url_of("hdfc-bank", 1)}])
    assert out == [] and c.skipped == {"not about an incident": 1}


# --------------------------------------------------------------------------- Google: official filing


def test_the_google_filing_creates_an_entry_and_news_only_adds_links(tmp_path):
    entries, out = put_through(sec_filing(), tmp_path)
    (entry,) = entries.values()
    assert out.created == [entry["id"]] and not out.errors
    assert entry["criteria_met"] == ["C7"] and entry["status"] == "confirmed"
    assert entry["date_disclosed"] == "2026-12-29"
    assert criteria.has_official_source(entry)
    assert entry["sources"][0]["url"] == CASES["google"]["official_url"]


def test_a_searched_report_is_a_duplicate_and_never_a_source(tmp_path):
    filing = sec_filing()
    _, found = collect(
        "gdelt",
        [
            {
                "headline": "Alphabet Inc confirms data breach",
                "url": url_of("google", 9),
                "published": "2026-12-29T20:00:00Z",
            }
        ],
    )
    entries, out = put_through([*filing, *found], tmp_path)
    (entry,) = entries.values()
    assert len(entry["sources"]) == 1
    assert out.per_source["gdelt"]["duplicates"] == 1
    assert review.update(None, found, entries, NOW)["items"] == []


# --------------------------------------------------------------------------- nothing vanishes


@pytest.mark.parametrize("row", DATA["once_dropped_silently"], ids=lambda r: r["headline"][:40])
def test_reports_once_dropped_silently_are_listed_or_logged(row):
    published = (
        "2026-12-28T10:00:00Z"
        if CONFIGS[row["source"]].format == "atom"
        else "Mon, 28 Dec 2026 10:00:00 +0000"
    )
    c, out = collect(
        row["source"], [{"headline": row["headline"], "url": url_of("dropped", 1), "published": published}]
    )
    dropped = list(c.rejected)
    listed = review.update(None, out, {}, NOW, dropped=dropped)["items"]
    if row["lead"]:
        assert [i["organisation"] for i in listed] == [row["lead"]]
    else:
        assert listed == []
        (logged,) = rejections.update(None, dropped, NOW, set())["items"]
        assert logged["reason"] == "no organisation recognised in the headline"
        assert logged["url"] == url_of("dropped", 1)
        assert ("headline" in logged) == CONFIGS[row["source"]].store_headline


def test_a_late_report_is_still_listed():
    """An article about an incident disclosed weeks earlier must not fall outside a window."""
    old = {
        "headline": "Example Insurance confirms data breach",
        "url": url_of("late", 1),
        "published": f"{NOW - timedelta(days=45):%a, %d %b %Y %H:%M:%S} +0000",
    }
    _, out = collect("the_record", [old])
    assert [i["organisation"] for i in review.update(None, out, {}, NOW)["items"]] == ["Example Insurance"]


@pytest.mark.parametrize(
    ("published", "day"),
    [
        ("Tue, 29 Dec 2026 08:00:00 +1100", "2026-12-28"),  # morning in Sydney, the day before in UTC
        ("Mon, 28 Dec 2026 21:30:00 -0500", "2026-12-29"),  # evening in New York, the day after in UTC
        ("Thu, 31 Dec 2026 00:04:00 +1100", "2026-12-30"),  # a minute before the run, "tomorrow" in UTC
    ],
)
def test_dates_are_compared_in_utc(published, day):
    report = {
        "headline": "Example Insurance confirms data breach",
        "url": url_of("tz", 1),
        "published": published,
    }
    (c,) = collect("the_record", [report])[1]
    assert c.date_disclosed.isoformat() == day

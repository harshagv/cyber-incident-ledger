"""Coverage rules added after a review of missed incidents (December 2026).

- widely deployed products that were missing from C2 (PHP2Shell);
- C9, theft of at least US$100 million;
- C10, confirmed compromise of a national government body;
- news reports held between runs until an official source creates the entry.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from conftest import NOW
from test_pipeline import base_incident

from collectors.base import Candidate
from collectors.runner import RunOutput
from pipeline import criteria, run, scoring, store, validate
from pipeline.dedupe import MergeLog

# --------------------------------------------------------------------------- C2 product list


def test_php2shell_now_meets_c2():
    inc = base_incident(
        affected_products=[{"vendor": "PHP Group", "product": "PHP"}],
        cves=["CVE-2026-109618"],
        cve_metrics=[{"id": "CVE-2026-109618", "kev": True, "cvss": 9.2}],
    )
    assert criteria.c2_met(inc)


@pytest.mark.parametrize(
    ("vendor", "product"),
    [
        ("Synacor", "Zimbra Collaboration Suite (ZCS)"),
        ("Hewlett Packard Enterprise (HPE)", "Juniper Session Smart Router"),
        ("Atlassian", "Multiple Products"),
        ("WordPress", "Core"),
        ("Meta", "React Server Components"),
    ],
)
def test_vendor_names_used_by_kev_match(vendor, product):
    inc = base_incident(
        affected_products=[{"vendor": vendor, "product": product}],
        cves=["CVE-2026-0001"],
        cve_metrics=[{"id": "CVE-2026-0001", "kev": True, "cvss": 9.8}],
    )
    assert criteria.c2_met(inc)


def test_niche_products_still_need_another_criterion():
    inc = base_incident(
        affected_products=[{"vendor": "Langflow", "product": "Langflow"}],
        cves=["CVE-2026-0001"],
        cve_metrics=[{"id": "CVE-2026-0001", "kev": True, "cvss": 9.8}],
    )
    assert not criteria.c2_met(inc)


# --------------------------------------------------------------------------- C9 theft


def theft(amount, kind="victim-statement", tier=2, **over):
    src = {
        "name": "Exchange statement",
        "url": "https://exchange.example.com/security-incident",
        "tier": tier,
        "kind": kind,
        "retrieved_at": "2026-11-10T00:00:00Z",
    }
    inc = base_incident(
        incident_types=["financial-theft"],
        records_affected=None,
        funds_stolen_usd=amount,
        sources=[src],
        criteria_met=["C9"],
        **over,
    )
    inc["severity"] = scoring.severity(inc)
    return inc


def test_c9_needs_an_official_amount_of_at_least_100_million():
    assert "C9" in criteria.derive(theft(6_300_000_000), {})
    assert "C9" not in criteria.derive(theft(50_000_000), {})
    assert "C9" not in criteria.derive(theft(6_300_000_000, kind="news", tier=3, status="alleged"), {})


def test_c9_entry_validates_and_scores_the_amount():
    inc = theft(6_300_000_000)
    assert validate.validate_incident(inc, now=NOW) == []
    assert ("funds stolen >= US$1B", 3) in scoring.score(inc)[1]
    missing = theft(6_300_000_000)
    missing.pop("funds_stolen_usd")
    assert validate.validate_incident(missing, now=NOW)


# --------------------------------------------------------------------------- C10 government


@pytest.mark.parametrize(
    ("url", "gov"),
    [
        ("https://www.dol.gov/newsroom/releases/x", True),
        ("https://www.fincen.gov/news/x", True),
        ("https://www.consilium.europa.eu/en/press/x", True),
        ("https://www.caas.gov.sg/x", True),
        ("https://www.cyber.gov.au/x", True),
        ("https://www.ncsc.govt.nz/x", True),
        ("https://www.gov.uk/x", True),
        ("https://www.go.example.com/x", False),
        ("https://government-news.example.com/x", False),
        ("https://auspost.com.au/x", False),
    ],
)
def test_government_urls(url, gov):
    assert criteria.is_government_url(url) is gov


def agency(**over):
    fields = {
        "victims": [{"name": "Example Agency", "sector": "government", "country_iso2": "US"}],
        "incident_types": ["other"],
        "records_affected": None,
        "criteria_met": ["C10"],
        "sources": [
            {
                "name": "Agency statement",
                "url": "https://www.example-agency.gov/news/incident",
                "tier": 1,
                "kind": "government-advisory",
                "retrieved_at": "2026-11-10T00:00:00Z",
            }
        ],
    }
    fields.update(over)
    inc = base_incident(**fields)
    inc["severity"] = scoring.severity(inc)
    return inc


def test_c10_is_kept_when_claimed_and_supported():
    inc = agency()
    assert "C10" in criteria.derive(inc, {})
    assert validate.validate_incident(inc, now=NOW) == []


def test_c10_is_never_derived_without_an_editor_claim():
    inc = agency(criteria_met=["C7"])
    assert "C10" not in criteria.derive(inc, {})


def test_c10_needs_a_government_source_and_victim():
    news = agency()
    news["sources"][0].update(url="https://news.example.com/agency-hacked", tier=3, kind="news")
    assert "C10" not in criteria.derive(news, {})
    assert any("C10" in p for p in criteria.verify(news))
    company = agency(victims=[{"name": "Example Corp", "sector": "retail", "country_iso2": "US"}])
    assert any("C10" in p for p in criteria.verify(company))


# --------------------------------------------------------------------------- news memory


def news(outlet, source, day, url):
    headline = "Example Retail says hackers stole data on 2 million customers"
    return Candidate(
        source=source,
        tier=3,
        kind="news",
        url=url,
        source_title=f"{outlet}: {headline}",
        title="Example Retail data breach",
        date_disclosed=day,
        summary=f"{outlet} reported a data breach at Example Retail. Not yet confirmed officially.",
        victims=[{"name": "Example Retail", "sector": "retail", "country_iso2": None}],
        incident_types=["data-breach"],
        records_affected=2_000_000,
        status="alleged",
        role="discovery",
        signals={
            "outlet": outlet,
            "records_claimed": 2_000_000,
            "outage": False,
            "sectors": ["retail"],
            "nation_state": None,
            "match_text": f"{headline}. Long article text that must never be stored.",
            "headline": headline,
        },
        key=f"news:{url}",
        article="Long article text that must never be stored.",
    )


def one_run(cands, existing=None):
    records = run.build_records(RunOutput(), NOW, set(existing or {}), cands)
    entries, out = run.process(existing or {}, records, NOW, MergeLog(Path("/dev/null"), NOW))
    return entries, out, run.held_news(cands, records, NOW)


def test_news_never_creates_an_entry_however_many_outlets_carry_it(tmp_path):
    first = news(
        "BleepingComputer", "bleepingcomputer", (NOW - timedelta(days=5)).date(), "https://a.example/1"
    )
    entries, out, pending = one_run([first])
    assert not out.created and len(pending["items"]) == 1
    stored = pending["items"][0]
    assert "match_text" not in stored["signals"] and "article" not in stored
    assert "never be stored" not in str(stored)

    path = tmp_path / run.NEWS_PENDING
    store.write_json(path, pending)
    second = news("The Record", "the_record", NOW.date(), "https://b.example/2")
    third = news("Dark Reading", "dark_reading", NOW.date(), "https://c.example/3")
    carried = run.load_pending(path, NOW, {second.url})
    assert [c.url for c in carried] == [first.url]

    entries, out, pending = one_run([second, third, *carried], entries)
    assert entries == {} and out.created == [] and len(pending["items"]) == 3


def test_held_news_attaches_once_an_official_source_creates_the_entry():
    report = news("The Record", "the_record", NOW.date(), "https://b.example/2")
    official = news("Regulator", "hibp", NOW.date(), "https://regulator.example.gov/1")
    official.tier, official.kind, official.role, official.status = (
        2,
        "regulatory-filing",
        "primary",
        "confirmed",
    )
    official.records_affected = 1_500_000
    entries, _, pending = one_run([report, official])
    (inc,) = entries.values()
    assert {s["kind"] for s in inc["sources"]} == {"news", "regulatory-filing"}
    assert inc["records_affected"] == 1_500_000, "the figure is the filing's, not the news report's"
    assert pending["items"] == [] and validate.validate_incident(inc, now=NOW) == []


def test_held_report_gets_a_name_that_is_recognised_later(tmp_path):
    c = news("BleepingComputer", "bleepingcomputer", NOW.date(), "https://a.example/q")
    c.victims, c.signals["headline"] = (
        [],
        "Quest Diagnostics breach exposes health data of 2.45 million patients",
    )
    _, _, pending = one_run([c])
    path = tmp_path / run.NEWS_PENDING
    store.write_json(path, pending)
    assert [v["name"] for v in run.load_pending(path, NOW, set())[0].victims] == ["Quest Diagnostics"]


def test_held_reports_expire_and_skip_known_urls(tmp_path):
    old = news(
        "BleepingComputer", "bleepingcomputer", (NOW - timedelta(days=20)).date(), "https://a.example/old"
    )
    recent = news("BleepingComputer", "bleepingcomputer", NOW.date(), "https://a.example/new")
    path = tmp_path / run.NEWS_PENDING
    store.write_json(path, {"items": [run.pending_snapshot(old), run.pending_snapshot(recent)]})
    assert [c.url for c in run.load_pending(path, NOW, set())] == [recent.url]
    assert run.load_pending(path, NOW, {recent.url}) == []
    path.write_text('{"items": [{"url": 3}]}')
    assert run.load_pending(path, NOW, set()) == []


def test_c6_accepts_attribution_from_any_government_site():
    actor = {
        "name": "Shahid Kaveh",
        "aliases": [],
        "attribution_source_url": "https://us.diplomatie.gouv.fr/en/declaration-attribution-iran",
        "confidence": "high",
    }
    assert criteria.attributed_actor(base_incident(threat_actors=[actor]))
    actor["attribution_source_url"] = "https://threat-blog.example.com/iran"
    assert not criteria.attributed_actor(base_incident(threat_actors=[actor]))


def test_company_filings_on_sec_gov_are_not_government_attribution():
    actor = {
        "name": "Lapsus$",
        "aliases": [],
        "attribution_source_url": "https://www.sec.gov/Archives/edgar/data/1/0001/ex99-1.htm",
        "confidence": "medium",
    }
    assert not criteria.attributed_actor(base_incident(threat_actors=[actor]))
    assert criteria.government_statement("https://www.fbi.gov/news/press-releases/x")
    assert not criteria.government_statement("https://www.sec.gov/Archives/edgar/data/1/x.htm")


def test_seed_keeps_funds_stolen():
    from pipeline import seed

    checked_at, entries = seed.load()
    bybit = next(e for e in entries if e["id"] == "2025-02-bybit-exchange-theft-tradertraitor")
    inc = seed.build(bybit, checked_at, None, NOW, None)
    assert inc["funds_stolen_usd"] == 1_500_000_000
    assert {"C6", "C8", "C9"} <= set(inc["criteria_met"])

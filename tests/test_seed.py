"""Tests for the landmark seed (criterion C8)."""

from __future__ import annotations

import copy
from datetime import UTC, datetime

import yaml

from collectors.base import safe_url
from pipeline import seed, store, validate

LATER = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def built() -> dict[str, dict]:
    entries: dict[str, dict] = {}
    seed.apply(entries, LATER)
    return entries


def test_seed_file_is_well_formed():
    data = yaml.safe_load(seed.SEED_PATH.read_text())
    ids = [e["id"] for e in data["incidents"]]
    assert len(ids) == len(set(ids)) >= 30
    for e in data["incidents"]:
        assert e["id"][:7] == str(e["date_disclosed"])[:7], e["id"]
        assert "severity" not in e and "criteria_met" not in e, "computed fields must not be curated"
        for s in e["sources"]:
            assert s["url"].startswith("https://"), s["url"]
            assert safe_url(s["url"]) == s["url"], s["url"]


def test_every_landmark_validates_and_is_at_least_high():
    entries = built()
    for eid, inc in entries.items():
        assert validate.validate_incident(inc, now=LATER) == [], eid
        assert "C8" in inc["criteria_met"]
        assert inc["severity"] in {"high", "critical"}
        assert inc["status"] == "confirmed"


def test_reapplying_an_unchanged_seed_changes_nothing():
    entries = built()
    before = copy.deepcopy(entries)
    later = LATER.replace(day=20)
    assert seed.apply(entries, later) == ([], [])
    assert entries == before


def test_collector_sources_and_epss_survive_a_refresh():
    entries = built()
    inc = entries["2021-12-log4shell-apache-log4j-rce"]
    extra = {
        "name": "Extra",
        "url": "https://www.ncsc.gov.uk/news/example",
        "tier": 1,
        "kind": "government-advisory",
        "retrieved_at": "2026-12-18T00:00:00Z",
    }
    inc["sources"].append(extra)
    created, updated = seed.apply(
        entries, LATER, epss={"CVE-2021-44228": {"epss": 0.97, "epss_percentile": 0.99}}
    )
    inc = entries["2021-12-log4shell-apache-log4j-rce"]
    assert updated == ["2021-12-log4shell-apache-log4j-rce"] and created == []
    assert extra in inc["sources"]
    assert inc["cve_metrics"][0]["epss"] == 0.97
    # without fresh EPSS data the stored score is kept, so the entry does not change
    assert seed.apply(entries, LATER) == ([], [])
    assert entries["2021-12-log4shell-apache-log4j-rce"]["cve_metrics"][0]["epss"] == 0.97


def test_seed_edits_win_over_stored_values():
    entries = built()
    entries["2017-09-equifax-data-breach"]["records_affected"] = 1
    _, updated = seed.apply(entries, LATER)
    assert updated == ["2017-09-equifax-data-breach"]
    assert entries["2017-09-equifax-data-breach"]["records_affected"] == 145_000_000


def test_seed_cves_are_passed_to_epss():
    cves = seed.seed_cves()
    assert "CVE-2021-44228" in cves and "CVE-2024-3094" in cves


def test_a_source_can_carry_its_own_checked_date():
    entry = {
        "id": "2016-10-x",
        "title": "X",
        "sources": [
            {"name": "old", "url": "https://a.example/1", "tier": 1, "kind": "government-advisory"},
            {
                "name": "new",
                "url": "https://a.example/2",
                "tier": 1,
                "kind": "government-advisory",
                "checked_at": "2026-12-22T00:00:00Z",
            },
        ],
    }
    now = datetime(2026, 12, 23, tzinfo=UTC)
    got = seed.build(entry, "2026-12-18T00:00:00Z", None, now, None)["sources"]
    assert [s["retrieved_at"] for s in got] == ["2026-12-18T00:00:00Z", "2026-12-22T00:00:00Z"]
    assert all("checked_at" not in s for s in got)


def test_the_stored_entries_match_the_seed():
    """A landmark edited by hand, not through the seed, would be overwritten on the next run."""
    created, updated = seed.apply(store.load_all(), datetime(2026, 12, 23, tzinfo=UTC))
    assert (created, updated) == ([], [])

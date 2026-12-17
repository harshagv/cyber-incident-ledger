"""Tests for enrichment: CVE metrics, OSV aliases and ATT&CK actor recognition."""

from __future__ import annotations

from conftest import NOW
from test_pipeline import base_incident

from pipeline import enrich
from pipeline.normalise import Record, iso

MITRE = {
    "actors": [
        {
            "id": "G0007",
            "name": "APT28",
            "aliases": ["Fancy Bear", "Snake"],
            "url": "https://attack.mitre.org/groups/G0007",
        },
        {
            "id": "G1017",
            "name": "Volt Typhoon",
            "aliases": [],
            "url": "https://attack.mitre.org/groups/G1017",
        },
    ]
}


def gov_record(text: str, url="https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-001a"):
    inc = base_incident(
        threat_actors=[
            {
                "name": "Russia state-sponsored actors",
                "aliases": [],
                "attribution_source_url": url,
                "confidence": "high",
            }
        ]
    )
    inc["sources"] = [
        {"name": "CISA", "url": url, "tier": 1, "kind": "government-advisory", "retrieved_at": iso(NOW)}
    ]
    return Record(inc, signals={"match_text": text})


def test_actor_from_government_text_is_high_confidence_and_replaces_placeholder():
    r = gov_record("Fancy Bear actors exploited routers.")
    enrich.match_actors([r], MITRE)
    names = [a["name"] for a in r.incident["threat_actors"]]
    assert names == ["APT28"]
    assert r.incident["threat_actors"][0]["confidence"] == "high"
    assert "Fancy Bear" in r.incident["threat_actors"][0]["aliases"]


def test_ambiguous_alias_and_partial_words_do_not_match():
    r = gov_record("A snake in the grass; APT281 is not a group; volt typhoon lower case.")
    enrich.match_actors([r], MITRE)
    assert [a["name"] for a in r.incident["threat_actors"]] == ["Russia state-sponsored actors"]


def test_news_mentions_are_low_confidence():
    r = gov_record("Volt Typhoon returns", url="https://news.example.org/story")
    enrich.match_actors([r], MITRE)
    vt = next(a for a in r.incident["threat_actors"] if a["name"] == "Volt Typhoon")
    assert vt["confidence"] == "low" and vt["attribution_source_url"].startswith("https://attack.mitre.org/")


def test_cve_metrics_fill_only_gaps():
    inc = base_incident(cves=["CVE-2026-1"], cve_metrics=[{"id": "CVE-2026-1", "kev": True, "cvss": 9.1}])
    r = Record(inc)
    enrich.apply_cve_metrics(
        [r],
        {"CVE-2026-1": {"cvss": 7.0, "cvss_version": "3.1"}},
        {"CVE-2026-1": {"epss": 0.7, "epss_percentile": 0.99}},
    )
    m = r.incident["cve_metrics"][0]
    assert m["cvss"] == 9.1 and m["cvss_version"] == "3.1" and m["epss"] == 0.7


def test_osv_aliases_add_cves_and_packages():
    inc = base_incident(cves=[])
    r = Record(inc, signals={"ghsa": "GHSA-aaaa-bbbb-cccc"})
    enrich.apply_osv(
        [r],
        {
            "GHSA-aaaa-bbbb-cccc": {
                "aliases": ["CVE-2026-55555", "MAL-2026-1"],
                "packages": [{"vendor": "npm", "product": "left-pad"}],
            }
        },
    )
    assert r.incident["cves"] == ["CVE-2026-55555"]
    assert r.incident["affected_products"] == [{"vendor": "npm", "product": "left-pad"}]

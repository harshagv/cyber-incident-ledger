"""Tests for normalisation, criteria, scoring, dedupe, validation and the run orchestrator."""

from __future__ import annotations

import copy
import json
import shutil
from datetime import date, timedelta
from pathlib import Path

import pytest
from conftest import FIX, NOW
from offline import offline_run

from collectors.base import CollectorResult
from collectors.runner import RunOutput
from pipeline import criteria, run, scoring, store, validate
from pipeline.dedupe import Index, MergeLog, merge
from pipeline.normalise import Record, iso, make_id, name_variants

NEWS = (FIX / "news_synthetic/feed0.xml").read_bytes()


def base_incident(**over) -> dict:
    inc = {
        "id": "2026-11-example-corp-data-breach",
        "title": "Example Corp data breach",
        "date_disclosed": "2026-11-10",
        "date_occurred": None,
        "date_precision": "day",
        "victims": [{"name": "Example Corp", "sector": "retail", "country_iso2": "US"}],
        "incident_types": ["data-breach"],
        "threat_actors": [],
        "cves": [],
        "records_affected": 2_000_000,
        "impact_summary": "Example Corp reported a breach affecting two million customers.",
        "severity": "notable",
        "status": "confirmed",
        "criteria_met": ["C1"],
        "sources": [
            {
                "name": "Regulator notice",
                "url": "https://regulator.example.gov/notice/1",
                "tier": 2,
                "kind": "regulatory-filing",
                "retrieved_at": iso(NOW),
            }
        ],
        "first_seen": iso(NOW),
        "last_updated": iso(NOW),
    }
    inc.update(over)
    return inc


def rec(inc: dict, **kw) -> Record:
    defaults = {"role": "primary", "origin": "test", "candidate_status": inc["status"], "tier": 2}
    defaults.update(kw)
    return Record(copy.deepcopy(inc), **defaults)


# --------------------------------------------------------------------------- ids


def test_make_id_is_unique_and_slugged():
    taken = {"2026-12-exploited-thing"}
    assert make_id("2026-12-09", "Exploited Thing!", taken) == "2026-12-exploited-thing-2"


def test_name_variants_handles_brands_and_dba():
    assert "gyazo" in name_variants("Helpfeel Inc. (Gyazo)")
    assert name_variants("Healthcents Holdings, LLC d/b/a PayrHealth") >= {"healthcents", "payrhealth"}
    assert name_variants("Multiple organisations") == set()


# --------------------------------------------------------------------------- scoring


def kev_metric(cve, cvss, epss=None, ransomware="Unknown"):
    return {"id": cve, "cvss": cvss, "kev": True, "epss": epss, "kev_ransomware_use": ransomware}


def test_scoring_worked_example_equifax():
    inc = base_incident(
        records_affected=147_000_000,
        cves=["CVE-2017-5638"],
        cve_metrics=[kev_metric("CVE-2017-5638", 10.0)],
        victims=[{"name": "Equifax", "sector": "finance", "country_iso2": "US"}],
    )
    total, parts = scoring.score(inc)
    assert total == 8, parts
    assert scoring.severity(inc) == "critical"


def test_scoring_worked_example_vpn_kev():
    inc = base_incident(
        records_affected=None,
        victims=[],
        cves=["CVE-2026-1"],
        affected_products=[{"vendor": "Fortinet", "product": "FortiOS"}],
        cve_metrics=[kev_metric("CVE-2026-1", 9.8, epss=0.9)],
        criteria_met=["C2"],
    )
    assert scoring.score(inc)[0] == 5
    assert scoring.severity(inc) == "high"


def test_scoring_landmark_floor_and_status_penalty():
    inc = base_incident(records_affected=None, criteria_met=["C8"])
    assert scoring.severity(inc) == "high"
    alleged = base_incident(status="alleged")
    assert dict(scoring.score(alleged)[1])["status alleged"] == -1


# --------------------------------------------------------------------------- criteria


def test_c2_requires_cvss_and_widely_deployed():
    inc = base_incident(
        records_affected=None,
        cves=["CVE-2026-1"],
        affected_products=[{"vendor": "Synology", "product": "DSM"}],
        cve_metrics=[kev_metric("CVE-2026-1", 9.8)],
    )
    assert "C2" not in criteria.derive(inc, {})
    inc["affected_products"] = [{"vendor": "Microsoft", "product": "Exchange Server"}]
    assert "C2" in criteria.derive(inc, {})
    inc["cve_metrics"] = [kev_metric("CVE-2026-1", 8.8)]
    assert "C2" not in criteria.derive(inc, {})


def test_c3_needs_listed_agency_and_active_signal():
    inc = base_incident(
        records_affected=None,
        sources=[
            {
                "name": "CISA",
                "url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-001a",
                "tier": 1,
                "kind": "government-advisory",
                "retrieved_at": iso(NOW),
            }
        ],
    )
    assert "C3" not in criteria.derive(inc, {})
    assert "C3" in criteria.derive(inc, {"active_campaign": True})
    inc["sources"][0]["url"] = "https://www.fbi.gov/x"
    assert "C3" not in criteria.derive(inc, {"active_campaign": True})


def test_c6_needs_government_or_vendor_attribution():
    actor = {
        "name": "Example Panda",
        "aliases": [],
        "confidence": "high",
        "attribution_source_url": "https://news.example.org/story",
    }
    inc = base_incident(threat_actors=[actor])
    assert "C6" not in criteria.derive(inc, {"nation_state": "China"})
    actor["attribution_source_url"] = "https://www.microsoft.com/en-us/security/blog/x"
    assert "C6" in criteria.derive(inc, {"nation_state": "China"})


def test_verify_flags_unsupported_claims():
    inc = base_incident(records_affected=10, criteria_met=["C1", "C4"])
    problems = criteria.verify(inc)
    assert any("C1" in p for p in problems) and any("C4" in p for p in problems)


# --------------------------------------------------------------------------- dedupe


def test_same_victim_within_window_matches():
    old = base_incident()
    idx = Index({old["id"]: old})
    new = base_incident(
        id="2026-11-example-corp-inc-breach",
        title="Example Corp, Inc. hacked",
        date_disclosed="2026-11-14",
        victims=[{"name": "Example Corp, Inc.", "sector": "retail", "country_iso2": "US"}],
    )
    assert idx.match(rec(new))[0] == old["id"]


def test_same_victim_outside_window_does_not_match():
    old = base_incident()
    idx = Index({old["id"]: old})
    new = base_incident(
        id="2026-12-example-corp-again", title="Example Corp breach again", date_disclosed="2026-12-30"
    )
    new["sources"][0]["url"] = "https://regulator.example.gov/notice/2"
    assert idx.match(rec(new)) is None
    assert idx.match(rec(new, window=400)) is not None  # e.g. an SEC amendment


def filing(regulator: str, day: str, victim: str, eid: str) -> dict:
    url = {
        "HHS": "https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf",
        "SEC": f"https://www.sec.gov/Archives/edgar/data/1/{day.replace('-', '')}/8k.htm",
    }[regulator]
    source = {"name": f"{regulator} filing", "url": url, "tier": 2, "kind": "regulatory-filing"}
    return base_incident(
        id=eid,
        title=f"{victim} discloses incident",
        date_disclosed=day,
        victims=[{"name": victim, "sector": "healthcare", "country_iso2": "US"}],
        incident_types=["other"] if regulator == "SEC" else ["data-breach"],
        sources=[{**source, "retrieved_at": "2026-11-20T00:00:00Z"}],
    )


@pytest.mark.parametrize("sec_first", [True, False])
@pytest.mark.parametrize(
    ("parent", "unit", "sec_day", "hhs_day"),
    [  # the longest wait seen, and a parent and a unit with different names
        ("Conduent Inc", "Conduent Business Services LLC", "2025-04-14", "2025-10-08"),
        ("iRhythm Holdings, Inc.", "iRhythm Technologies, Inc.", "2026-06-15", "2026-10-03"),
        ("AdaptHealth Corp.", "AdaptHealth, LLC", "2026-07-02", "2026-08-14"),
    ],
)
def test_filings_with_two_regulators_are_one_incident(sec_first, parent, unit, sec_day, hhs_day):
    pair = [filing("SEC", sec_day, parent, "sec"), filing("HHS", hhs_day, unit, "hhs")]
    old, new = pair if sec_first else pair[::-1]
    entries = {old["id"]: copy.deepcopy(old)}
    hit = Index(entries).match(rec(copy.deepcopy(new)))
    assert hit and hit[0] == old["id"]
    merged = entries[old["id"]]
    merge(merged, rec(copy.deepcopy(new)), NOW)
    assert merged["date_disclosed"] == sec_day and len(merged["sources"]) == 2
    assert len(merged["victims"]) == 1  # one company under two names
    # the next run meets both filings again and still finds the one entry
    for again in pair:
        assert Index(entries).match(rec(copy.deepcopy(again)))
        assert merge(merged, rec(copy.deepcopy(again)), NOW) == []


@pytest.mark.parametrize(
    ("victim", "hhs_day"),
    [
        ("Conduent Business Services LLC", "2025-12-20"),  # too long after to be the same incident
        ("Conduent Business Services LLC", "2025-02-01"),  # reported before it
        ("Another Health Services LLC", "2025-06-01"),  # another company
    ],
)
def test_unrelated_filings_with_two_regulators_stay_apart(victim, hhs_day):
    old = filing("SEC", "2025-04-14", "Conduent Inc", "sec")
    assert Index({"sec": old}).match(rec(filing("HHS", hhs_day, victim, "hhs"))) is None


def test_an_advisory_that_is_published_again_joins_its_entry():
    # the FBI lists an updated advisory under the same title and a new date
    def advisory(day, title, url):
        source = {"name": "FBI", "url": url, "tier": 1, "kind": "government-advisory"}
        return base_incident(
            id=f"{day[:7]}-x",
            title=title,
            date_disclosed=day,
            victims=[],
            incident_types=["espionage"],
            sources=[{**source, "retrieved_at": "2026-11-20T00:00:00Z"}],
        )

    def joined(first, second, days, window=400):
        when = (date(2026, 4, 7) + timedelta(days=days)).isoformat()
        old = advisory("2026-04-07", first, "https://www.cisa.gov/news-events/cybersecurity-advisories/a")
        new = advisory(when, second, "https://www.ic3.gov/CSA/2026/n.pdf")
        return Index({"a": old}).match(rec(new, window=window)) is not None

    # two criminal groups, whose advisories differ by one word, on any two dates
    akira, gunra = "#StopRansomware: Akira Ransomware", "#StopRansomware: Gunra Ransomware"
    assert not joined(akira, gunra, 270) and not joined(akira, gunra, 2)
    assert joined(akira, akira, 270) and not joined(akira, akira, 401)
    iran = "Government of Iran Cyber Actors Deploy Telegram C2 to Push Malware to Identified Targets"
    update = iran.replace("Actors Deploy", "Actors' Deployment of").replace("Gov", "Update on Gov")
    assert joined(iran, update, 179)

    title = "Example State Cyber Actors Exploit Programmable Logic Controllers"
    old = advisory("2026-04-07", title, "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-097a")
    again = advisory("2026-07-22", title, "https://www.ic3.gov/CSA/2026/260722.pdf")
    other = advisory("2026-07-22", "Example State Cyber Actors Target Email", "https://www.ic3.gov/CSA/2.pdf")
    index = Index({"a": old})
    assert index.match(rec(again, window=400)) == ("a", "same title")
    assert index.match(rec(again)) is None  # other agencies do not repeat a title for an update
    assert index.match(rec(other, window=400)) is None
    again["sources"][0]["kind"] = "regulatory-filing"  # nor is it so for other kinds of source
    assert index.match(rec(again, window=400)) is None


NEWS_SOURCE = {
    "name": "Example News",
    "url": "https://news.example.org/n",
    "tier": 3,
    "kind": "news",
    "retrieved_at": "2026-12-17T00:00:00Z",
}


def valid_incident(**kw):
    inc = base_incident(**kw)
    inc["severity"] = scoring.severity(inc)
    return inc


def test_an_entry_needs_an_official_source():
    assert validate.validate_incident(valid_incident(), now=NOW) == []
    inc = valid_incident(
        status="alleged", sources=[NEWS_SOURCE, NEWS_SOURCE | {"url": "https://b.example/2"}]
    )
    assert any("no official source" in e for e in validate.validate_incident(inc, now=NOW))
    tracker = NEWS_SOURCE | {"kind": "leak-site-tracker", "tier": 2}
    inc = valid_incident(status="alleged", sources=[tracker])
    assert any("no official source" in e for e in validate.validate_incident(inc, now=NOW))


@pytest.mark.parametrize(
    ("url", "refused"),
    [
        ("https://cybertrackerau.com/incident/1", True),
        ("https://www.IronSights.com.au/australian-data-breach-tracker", True),
        ("https://notcybertrackerau.com/x", False),
        ("https://example.org/?ref=cybertrackerau.com", False),
    ],
)
def test_trackers_are_refused_as_sources(url, refused):
    inc = valid_incident()
    inc["sources"].append(NEWS_SOURCE | {"url": url})
    errs = validate.validate_incident(inc, now=NOW)
    assert any("tracker site" in e for e in errs) is refused


def test_news_sets_no_fact_even_on_an_alleged_entry():
    old = base_incident(status="alleged", records_affected=None, date_occurred=None)
    news = base_incident(
        status="alleged", records_affected=5_000_000, date_occurred="2026-01", sources=[NEWS_SOURCE]
    )
    merge(old, rec(news, tier=3, role="corroboration", candidate_status="alleged"), NOW)
    assert old["records_affected"] is None and old["date_occurred"] is None
    assert NEWS_SOURCE["url"] in {s["url"] for s in old["sources"]}


def test_a_word_in_the_news_earns_no_criterion():
    old = base_incident(incident_types=["ransomware"])
    old["victims"][0]["sector"] = "healthcare"
    new = base_incident(incident_types=["ransomware"], sources=[NEWS_SOURCE])
    r = rec(new, tier=3, role="discovery", candidate_status="alleged", signals={"outage": True})
    entries, _ = run.process({old["id"]: old}, [r], NOW, MergeLog(Path("/dev/null"), NOW))
    (inc,) = entries.values()
    assert len(inc["sources"]) == len(base_incident()["sources"]) + 1
    assert "C5" not in inc["criteria_met"]


def test_later_news_follows_an_entry_for_thirty_days():
    old = base_incident()
    idx = Index({old["id"]: old})
    start = date.fromisoformat(old["date_disclosed"])

    def at(days):
        new = base_incident(
            title="Example Corp says more data was taken",
            date_disclosed=(start + timedelta(days=days)).isoformat(),
        )
        new["sources"][0]["url"] = f"https://news.example.org/{days}"
        return rec(new)

    assert idx.match(at(14)) is None  # other records keep the 7-day window
    hit = idx.match(at(14), follow_up=True)
    assert hit[0] == old["id"] and "follow-up 14 days later" in hit[1]
    assert "follow-up" not in idx.match(at(3), follow_up=True)[1]
    assert idx.match(at(31), follow_up=True) is None
    assert idx.match(at(-14), follow_up=True) is None  # a report from before is not a follow-up


def test_report_attaches_to_the_closest_of_two_incidents():
    first = base_incident()
    start = date.fromisoformat(first["date_disclosed"])
    second = base_incident(id=first["id"] + "-2", date_disclosed=(start + timedelta(days=12)).isoformat())
    second["sources"][0]["url"] = "https://regulator.example.gov/second"
    idx = Index({first["id"]: first, second["id"]: second})
    new = base_incident(title="More on it", date_disclosed=(start + timedelta(days=14)).isoformat())
    new["sources"][0]["url"] = "https://news.example.org/more"
    assert idx.match(rec(new), follow_up=True)[0] == second["id"]


def test_department_is_matched_without_its_prefix():
    assert "home affairs" in name_variants("Department of Home Affairs")
    assert "health" not in name_variants("Department of Health")


def test_different_victims_do_not_match_on_similar_titles():
    old = base_incident()
    idx = Index({old["id"]: old})
    new = base_incident(
        id="2026-11-other",
        title="Example Corp data breach",
        victims=[{"name": "Totally Different Bank", "sector": "finance", "country_iso2": "US"}],
    )
    new["sources"][0]["url"] = "https://regulator.example.gov/notice/3"
    assert idx.match(rec(new)) is None


def test_shared_cve_matches():
    old = base_incident(cves=["CVE-2026-1234"], victims=[])
    idx = Index({old["id"]: old})
    new = base_incident(
        id="2026-11-x",
        title="Unrelated wording",
        cves=["CVE-2026-1234"],
        victims=[],
        date_disclosed="2026-11-30",
    )
    new["sources"][0]["url"] = "https://www.ncsc.gov.uk/news/x"
    assert idx.match(rec(new)) == (old["id"], "shared CVE")


def test_merge_upgrades_status_and_logs(tmp_path):
    old = base_incident(
        status="alleged",
        records_affected=None,
        criteria_met=["C5"],
        impact_summary="Outlet reported on 1 Nov a breach at Example Corp. "
        "Not yet confirmed by an authoritative source.",
        sources=[
            {
                "name": "News",
                "url": "https://news.example.org/a",
                "tier": 3,
                "kind": "news",
                "retrieved_at": iso(NOW),
            }
        ],
    )
    new = base_incident(date_disclosed="2026-11-08")
    changed = merge(old, rec(new), NOW + timedelta(days=1))
    assert old["status"] == "confirmed"
    assert old["date_disclosed"] == "2026-11-08", "earliest disclosure date wins"
    assert old["records_affected"] == 2_000_000
    assert old["impact_summary"] == new["impact_summary"], "news summary replaced on upgrade"
    assert len(old["sources"]) == 2
    assert {"status", "sources"} <= set(changed)
    log = MergeLog(tmp_path / "merge_log.jsonl", NOW)
    log.write("merge", old["id"], rec(new), fields=changed)
    log.flush()
    assert json.loads((tmp_path / "merge_log.jsonl").read_text())["action"] == "merge"


def test_merge_never_downgrades_or_touches_disputed():
    confirmed = base_incident()
    merge(confirmed, rec(base_incident(status="alleged")), NOW)
    assert confirmed["status"] == "confirmed"
    disputed = base_incident(status="disputed")
    merge(disputed, rec(base_incident()), NOW)
    assert disputed["status"] == "disputed"


def test_news_cannot_set_count_on_confirmed_entry():
    old = base_incident(records_affected=None)
    news = base_incident(status="alleged", records_affected=99_000_000)
    news["sources"] = [
        {
            "name": "News",
            "url": "https://news.example.org/b",
            "tier": 3,
            "kind": "news",
            "retrieved_at": iso(NOW),
        }
    ]
    merge(old, rec(news, tier=3, role="corroboration", candidate_status="alleged"), NOW)
    assert old["records_affected"] is None


# --------------------------------------------------------------------------- validation


def test_validate_catches_cross_field_problems():
    inc = base_incident(id="2026-10-example-corp-data-breach", severity="critical")
    errs = validate.validate_incident(inc, now=NOW)
    assert any("id prefix" in e for e in errs)
    assert any("severity" in e for e in errs)
    inc["severity_override_reason"] = "Editors judged the impact critical because of X."
    inc["id"] = "2026-11-example-corp-data-breach"
    assert validate.validate_incident(inc, now=NOW) == []


def test_validate_rejects_blocked_hosts():
    inc = base_incident()
    inc["sources"].append(
        {
            "name": "Paste",
            "url": "https://pastebin.com/abc",
            "tier": 3,
            "kind": "news",
            "retrieved_at": iso(NOW),
        }
    )
    assert any("blocked" in e for e in validate.validate_incident(inc, now=NOW))


def test_store_round_trip(tmp_path):
    inc = base_incident(severity=scoring.severity(base_incident()))
    path = store.write(inc, tmp_path)
    assert path == tmp_path / "2026" / f"{inc['id']}.yaml"
    loaded = store.load_file(path)
    assert loaded == inc
    assert validate.validate_incident(loaded, path, now=NOW) == []


# --------------------------------------------------------------------------- end to end (offline)


def offline_process(existing=None):
    data = offline_run(news_extra=NEWS)
    records = run.build_records(data, NOW, set(existing or {}))
    return run.process(existing or {}, records, NOW, MergeLog(Path("/dev/null"), NOW))


def test_offline_pipeline_produces_valid_entries():
    entries, out = offline_process()
    assert out.created and not out.errors
    for eid in out.created:
        assert validate.validate_incident(entries[eid], now=NOW) == []
    # a KEV CVE also named by NCSC-UK and CERT-EU becomes one entry with three agencies' sources
    net = next(e for e in entries.values() if "CVE-2026-142748" in e["cves"])
    assert {"C2", "C3"} <= set(net["criteria_met"])
    assert len({s["url"].split("/")[2] for s in net["sources"]}) >= 3
    # two outlets carry the synthetic incidents, and still no entry rests on news
    assert all(criteria.has_official_source(e) for e in entries.values())
    assert not any("Jane Smith" in v["name"] for e in entries.values() for v in e["victims"])
    # SEC amendments for one company fold into a single entry
    river = [
        e for e in entries.values() if e["victims"] and e["victims"][0]["name"] == "River Financial Corp"
    ]
    assert len(river) == 1 and len(river[0]["sources"]) >= 2


def test_offline_pipeline_is_idempotent():
    entries, _first = offline_process()
    again, second = offline_process(copy.deepcopy(entries))
    assert second.created == [] and second.updated == []
    assert again == entries


def test_main_writes_outputs(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_collectors", lambda **kw: offline_run(news_extra=NEWS))
    monkeypatch.setattr(run, "datetime", type("D", (), {"now": staticmethod(lambda tz=None: NOW)}))
    assert run.main(["--data", str(tmp_path)]) == 0
    files = list((tmp_path / "incidents").glob("*/*.yaml"))
    assert files
    assert json.loads((tmp_path / "source_health.json").read_text())["sources"]
    report = json.loads((tmp_path / "run_report.json").read_text())
    assert report["commit_message"].startswith(f"data: +{len(files)} new, 0 updated")
    assert (tmp_path / ".last_run").read_text().strip() == iso(NOW)
    assert (tmp_path / "merge_log.jsonl").exists()
    # running again changes nothing
    assert run.main(["--data", str(tmp_path)]) == 0
    assert json.loads((tmp_path / "run_report.json").read_text())["commit_message"].startswith(
        "data: +0 new, 0 updated"
    )


def test_main_renders_when_the_project_config_is_present(tmp_path, monkeypatch):
    # a run skips rendering without the settings file, so a wrong path would go unnoticed
    shutil.copytree(store.ROOT / "config", tmp_path / "config")
    monkeypatch.setattr(run, "run_collectors", lambda **kw: offline_run(news_extra=NEWS))
    monkeypatch.setattr(run, "datetime", type("D", (), {"now": staticmethod(lambda tz=None: NOW)}))
    assert run.main(["--data", str(tmp_path / "data")]) == 0
    for name in ("INCIDENTS.md", "feed.xml", "data/incidents.json"):
        assert (tmp_path / name).stat().st_size


def test_main_aborts_when_all_tier1_fail(tmp_path, monkeypatch):
    failed = RunOutput()
    failed.results["cisa_kev"] = CollectorResult("cisa_kev", 1, "failed", error="boom")
    failed.results["hibp"] = CollectorResult("hibp", 2, "ok")
    monkeypatch.setattr(run, "run_collectors", lambda **kw: failed)
    assert run.main(["--data", str(tmp_path)]) == 2
    assert not (tmp_path / "incidents").exists()


def test_main_aborts_on_validation_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_collectors", lambda **kw: offline_run())
    real = validate.validate_incident
    monkeypatch.setattr(validate, "validate_incident", lambda inc, *a, **k: ["forced"] if inc else real(inc))
    assert run.main(["--data", str(tmp_path)]) == 3
    assert not list(tmp_path.glob("**/*.yaml"))


@pytest.mark.parametrize(("months", "expected"), [(24, "2024-12-17"), (1, "2026-11-17"), (12, "2025-12-17")])
def test_months_before(months, expected):
    assert run.months_before(NOW, months).isoformat() == expected


def test_long_lists_are_clamped_to_schema_limits():
    from pipeline.normalise import clamp

    inc = base_incident(affected_products=[{"vendor": "npm", "product": f"pkg-{i}"} for i in range(80)])
    clamp(inc)
    assert len(inc["affected_products"]) == 50


def test_exclusion_counts_are_not_capped():
    from pipeline.run import MAX_EXCLUDED_EXAMPLES, Outcome, _exclude

    out = Outcome()
    rec = Record(base_incident(), origin="cisa_kev")
    for _ in range(MAX_EXCLUDED_EXAMPLES + 5):
        _exclude(out, rec, "meets no inclusion criterion")
    assert out.excluded_reasons["meets no inclusion criterion"] == MAX_EXCLUDED_EXAMPLES + 5
    assert len(out.excluded) == MAX_EXCLUDED_EXAMPLES


def test_merge_that_only_adds_past_a_list_cap_is_not_a_change():
    products = [{"vendor": "npm", "product": f"pkg-{i}"} for i in range(50)]
    existing = base_incident(affected_products=products)
    before = copy.deepcopy(existing)
    rec = Record(base_incident(affected_products=[{"vendor": "npm", "product": "pkg-99"}]), role="primary")
    rec.incident["sources"] = existing["sources"]
    assert merge(existing, rec, NOW) == []
    assert existing == before


def test_a_record_excluded_early_attaches_once_a_later_record_links_it():
    """KEV item B meets no criterion alone and shares a CVE only with a later advisory C."""

    def rec(title, cves, day, url, records, origin):
        inc = base_incident(title=title, cves=cves, date_disclosed=day, victims=[], records_affected=records)
        inc["sources"] = [
            {"name": title, "url": url, "tier": 1, "kind": "vulnerability-database", "retrieved_at": iso(NOW)}
        ]
        return Record(inc, role="primary", origin=origin)

    a = rec(
        "Alpha flaw exploited", ["CVE-2026-1001"], "2026-12-09", "https://a.example.gov/1", 2_000_000, "kev"
    )
    b = rec("Bravo bug in widget", ["CVE-2026-1002"], "2026-12-10", "https://b.example.gov/2", None, "kev")
    c = rec(
        "Charlie advisory on two issues",
        ["CVE-2026-1001", "CVE-2026-1002"],
        "2026-12-11",
        "https://c.example.gov/3",
        None,
        "cert_eu",
    )
    assert criteria.derive(b.incident, {}) == set(), "fixture: B alone must meet no criterion"
    entries, out = run.process({}, [a, b, c], NOW, MergeLog(Path("/dev/null"), NOW))
    assert "meets no inclusion criterion" not in out.excluded_reasons
    (entry,) = entries.values()
    assert "https://b.example.gov/2" in {s["url"] for s in entry["sources"]}


def test_llm_rewrite_touches_only_new_entries_with_source_text():
    from pipeline import llm_summary

    data = offline_run(news_extra=NEWS)
    records = run.build_records(data, NOW, set())
    entries, out = run.process({}, records, NOW, MergeLog(Path("/dev/null"), NOW))
    before = {eid: e["impact_summary"] for eid, e in entries.items()}
    with_text = {r.incident["id"] for r in records if r.article and r.incident.get("id") in out.created}
    assert with_text, "fixtures should include advisories with body text"
    assert all(r.origin != "news" and r.tier < 3 for r in records if r.article)

    new = "Agencies warned that state-linked actors exploited edge devices to reach several networks."
    s = llm_summary.Summariser(call=lambda title, article: json.dumps({"summary": new}), limit=100)
    outcomes = run.rewrite_summaries(records, entries, out, NOW, s)
    assert outcomes.get("llm") == len(with_text)
    for eid, e in entries.items():
        assert e["impact_summary"] == (new if eid in with_text else before[eid])
        assert validate.validate_incident(e, now=NOW) == []


def test_llm_rewrite_reverts_when_the_entry_no_longer_validates(monkeypatch):
    from pipeline import llm_summary

    data = offline_run(news_extra=NEWS)
    records = run.build_records(data, NOW, set())
    entries, out = run.process({}, records, NOW, MergeLog(Path("/dev/null"), NOW))
    before = {eid: e["impact_summary"] for eid, e in entries.items()}
    monkeypatch.setattr(run.validate, "validate_incident", lambda inc, now=None: ["forced failure"])
    s = llm_summary.Summariser(call=lambda t, a: json.dumps({"summary": "A fine summary of the advisory."}))
    outcomes = run.rewrite_summaries(records, entries, out, NOW, s)
    assert outcomes.get("failed validation")
    assert {eid: e["impact_summary"] for eid, e in entries.items()} == before

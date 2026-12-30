"""Parser tests for every source, run against recorded (or, where marked, synthetic) fixtures."""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime

import pytest
from conftest import CONFIGS, FIX, SINCE, make, sec_filings

from collectors import signals as sig
from collectors.base import Candidate, FormatMismatch, SourceError


# How to load each source's fixture as the payload its parse() expects.
def _feeds(name: str):
    files = sorted((FIX / name).glob("feed*.xml"))
    return [f.read_bytes() for f in files] if len(files) > 1 else files[0].read_bytes()


PAYLOADS = {
    "cisa_kev": lambda: (FIX / "cisa_kev/kev.json").read_bytes(),
    "nvd": lambda: (FIX / "nvd/page.json").read_bytes(),
    "github_advisories": lambda: [(FIX / "github_advisories/advisories.json").read_bytes()],
    "osv": lambda: {p.stem: p.read_bytes() for p in (FIX / "osv").glob("*.json")},
    "epss": lambda: [(FIX / "epss/epss.json").read_bytes()],
    "cisa_advisories": lambda: {
        "feed": (FIX / "cisa_advisories/feed0.xml").read_bytes(),
        "pages": [
            (
                "https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-100a",
                (FIX / "cisa_advisories/page_aa26-100a.html").read_bytes(),
            )
        ],
    },
    "acsc": lambda: _feeds("acsc"),
    "fbi_ic3": lambda: [(FIX / f"fbi_ic3/csa_{year}.html").read_bytes() for year in (2026, 2025)],
    "ncsc_uk": lambda: _feeds("ncsc_uk"),
    "cert_eu": lambda: _feeds("cert_eu"),
    "enisa": lambda: (FIX / "enisa/sitemap.xml").read_bytes(),
    "jpcert": lambda: _feeds("jpcert"),
    "mitre_attack": lambda: (FIX / "mitre_attack/bundle.json").read_bytes(),
    "hibp": lambda: (FIX / "hibp/breaches.json").read_bytes(),
    "sec_edgar": lambda: [(FIX / "sec_edgar/search_8k.json").read_bytes()],
    "hhs_ocr": lambda: (FIX / "hhs_ocr/report.csv").read_bytes(),
    "maine_ag": lambda: {
        "rows": __import__("collectors.maine_ag", fromlist=["x"]).parse_list(
            (FIX / "maine_ag/list.html").read_bytes(),
            "https://www.maine.gov/agviewer/content/ag/x/list.html",
        ),
        "details": {
            "https://www.maine.gov/agviewer/content/ag/x/viewer.html?id=1001": (
                FIX / "maine_ag/detail_1001.html"
            ).read_bytes(),
            "https://www.maine.gov/agviewer/content/ag/x/viewer.html?id=1002": (
                FIX / "maine_ag/detail_1002.html"
            ).read_bytes(),
        },
    },
    "oaic_ndb": lambda: (FIX / "oaic_ndb/page.html").read_bytes(),
    "vcdb": lambda: (FIX / "vcdb/vcdb.json.zip").read_bytes(),
    "gdelt": lambda: json.loads((FIX / "gdelt/articles.json").read_bytes())["articles"],
    "ransomware_live": lambda: (FIX / "ransomware_live/recentvictims.json").read_bytes(),
}
for _name, _cfg in CONFIGS.items():
    if _cfg.parser == "collectors.news_rss":
        PAYLOADS.setdefault(_name, lambda n=_name: _feeds(n) if (FIX / n).exists() else None)

ENRICHERS = {"nvd", "epss", "osv", "mitre_attack"}


def parse(name: str, payload=None):
    c = make(name)
    return c, c.parse(PAYLOADS[name]() if payload is None else payload)


def test_every_source_has_a_fixture():
    missing = [n for n in CONFIGS if n not in PAYLOADS]
    assert not missing, f"no fixture for {missing}"


@pytest.mark.parametrize("name", sorted(n for n in CONFIGS if n not in ENRICHERS))
def test_candidate_contract(name):
    payload = PAYLOADS[name]()
    if payload is None:  # disabled news source with no recording (SecurityWeek)
        pytest.skip(f"{name} has no recorded fixture: {CONFIGS[name].disabled_reason}")
    _, out = parse(name, payload)
    cfg = CONFIGS[name]
    for c in out:
        assert isinstance(c, Candidate)
        assert c.source == name and c.tier == cfg.tier
        assert re.match(r"^https?://", c.url) and ".onion" not in c.url
        assert c.date_disclosed >= SINCE or c.role == "corroboration"
        assert len(c.summary.split()) <= 50, c.summary
        assert "[text removed" not in c.summary + c.title
        assert "<" not in c.title + c.summary
        assert 5 <= len(c.title) <= 140
        assert c.status in {"confirmed", "alleged"}
        for cve in c.cves:
            assert re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve)
        if cfg.tier == 3:
            assert c.status == "alleged", "news alone never confirms"


@pytest.mark.parametrize("name", sorted(ENRICHERS))
def test_enrichers_return_mappings(name):
    _, out = parse(name)
    assert isinstance(out, dict) and out


# --------------------------------------------------------------------------- per source


def test_kev_groups_same_day_same_product_and_skips_old():
    c, out = parse("cisa_kev")
    assert c.items_seen == 8
    grouped = [x for x in out if len(x.cves) > 1]
    assert grouped, "the fixture has a same-day pair that should be grouped"
    assert all(x.cve_metrics[cve]["kev"] for x in out for cve in x.cves)
    assert all(x.date_disclosed >= SINCE for x in out)
    assert any("ransomware" in x.incident_types for x in out)


def test_nvd_prefers_newest_cvss_version():
    from collectors.nvd import best_cvss

    metrics = {
        "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 10.0, "version": "2.0"}}],
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 9.1, "version": "3.1"}},
            {"type": "Primary", "cvssData": {"baseScore": 8.8, "version": "3.1"}},
        ],
    }
    assert best_cvss(metrics) == (8.8, "3.1")
    _, out = parse("nvd")
    assert all(v["cvss"] is None or 0 <= v["cvss"] <= 10 for v in out.values())


def test_github_advisories_need_a_cve():
    c, out = parse("github_advisories")
    assert c.items_seen == 5 and len(out) == 3
    assert all(x.cves and "supply-chain" in x.incident_types for x in out)


def test_cisa_advisories_feed_and_backfill_page():
    _, out = parse("cisa_advisories")
    titles = {x.title for x in out}
    assert "Russian State-Sponsored Cyber Actors Exploit Example VPN Flaw" in titles
    page = next(x for x in out if x.url.endswith("aa26-100a"))
    assert page.date_disclosed == date(2026, 4, 10)
    assert page.cves == ["CVE-2026-44444"], "CVE inside <script> must be ignored"
    assert page.threat_actors[0]["name"] == "Russia state-sponsored actors"
    stop = next(x for x in out if x.title.startswith("#StopRansomware: SafePay"))
    assert stop.threat_actors[0]["name"] == "SafePay"


def test_date_from_aa_id():
    from collectors.cisa_advisories import date_from_aa

    assert date_from_aa("https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-022a") == date(
        2025, 1, 22
    )
    assert date_from_aa("https://example.org/aa25-022a") is None


def test_acsc_alerts_as_a_browser_showed_them():
    c, out = parse("acsc")
    assert c.items_seen == 13
    roles = {x.title[:50]: x.role for x in out}
    assert roles == {
        "Australian businesses targeted with fake IT suppor": "primary",
        # names its CVE, so it can join the entry that CISA's catalogue created
        "Critical vulnerability in Microsoft .NET Framework": "corroboration",
        # exploited, but without a CVE it would list NCSC-UK's and CISA's incident a second time
        "Critical vulnerabilities in Citrix NetScaler ADC a": "corroboration",
    }


def test_fbi_list_is_read_with_dates_and_links():
    c, out = parse("fbi_ic3")
    assert c.items_seen == 19
    found = {x.title: x for x in out}
    router = found["Improve Router Hygiene to Protect Against Russian State-Sponsored Targeting"]
    assert router.url == "https://www.ic3.gov/CSA/2026/260713.pdf"
    assert router.date_disclosed == date(2026, 7, 13) and router.signals["nation_state"] == "Russia"
    assert router.summary.startswith("FBI published an advisory on 13 July 2026")
    assert not any("FBI Cyber Strategy" in t for t in found), "a strategy is not an advisory"
    with pytest.raises(FormatMismatch):
        c.parse([b"<!doctype html><html><body><p>Checking your browser</p></body></html>"])


class Years:
    """Answers for some of the FBI's yearly lists and refuses the others."""

    def __init__(self, *years):
        self.years, self.asked = years, []

    def get(self, url):
        self.asked.append(url)
        if url[-4:] not in self.years:
            raise SourceError("HTTP 500 from www.ic3.gov")
        page = (FIX / f"fbi_ic3/csa_{url[-4:]}.html").read_bytes()
        return type("Response", (), {"content": page})


def test_fbi_reads_each_year_and_says_which_one_failed():
    c = make("fbi_ic3", since=date(2025, 12, 17))
    site = Years("2026", "2025")
    assert len(c.fetch(site)) == 2 and c.warnings == []
    assert site.asked == ["https://www.ic3.gov/CSA/2026", "https://www.ic3.gov/CSA/2025"]
    assert len(c.fetch(Years("2026"))) == 1 and "the 2025 list could not be read" in c.warnings[0]
    with pytest.raises(SourceError):
        c.fetch(Years())


def test_ncsc_skips_speeches():
    _, out = parse("ncsc_uk")
    assert not any(x.title.startswith("Cyber chief") for x in out)


def test_cert_eu_and_jpcert_titles_are_tidied():
    _, eu = parse("cert_eu")
    assert all(not re.match(r"^\d{4}-\d{3}:", x.title) for x in eu)
    assert all(re.match(r"^\d{4}-\d{3}:", x.source_title) for x in eu if "Vulnerab" in x.source_title)
    _, jp = parse("jpcert")
    assert all(not x.title.startswith("Security Alert") for x in jp)


def test_mitre_skips_revoked():
    _, out = parse("mitre_attack")
    names = {a["name"] for a in out["actors"]}
    assert {"APT28", "APT29", "Volt Typhoon"} <= names
    assert all(a["url"].startswith("https://attack.mitre.org/") for a in out["actors"])
    assert out["campaigns"]


def test_hibp_filters_and_statuses():
    _c, out = parse("hibp")
    assert all(x.records_affected >= 1_000_000 for x in out)
    assert all(not re.search(r"\(\d{4}\)$", v["name"]) for x in out for v in x.victims)
    assert any(x.status == "alleged" for x in out), "unverified breach should be alleged"
    import json

    flagged = {
        b["Name"]
        for b in json.loads((FIX / "hibp/breaches.json").read_bytes())
        if b.get("IsStealerLog") or b.get("IsMalware") or b.get("IsSensitive")
    }
    assert flagged, "fixture should include a flagged breach"
    assert not flagged & {x.key.split(":", 1)[1] for x in out}


YEAR_END = datetime(2026, 12, 31, 12, tzinfo=UTC)


def test_sec_search_finds_original_filings_and_not_only_amended_ones():
    # until 31 December 2026 the search asked for "8-K,8-K/A" and never saw an original filing
    c, out = sec_filings(YEAR_END)
    assert len(out) == 47 and sum(not x.signals["amended"] for x in out) == 36
    assert c.warnings == []
    names = {x.victims[0]["name"] for x in out}
    assert {"Alphabet Inc. (Google)", "Coinbase Global, Inc.", "F5, Inc.", "AGCO Corp"} <= names
    for x in out:
        assert x.url.startswith("https://www.sec.gov/Archives/edgar/data/")
        assert x.victims[0]["name"] and not x.victims[0]["name"].isupper()
        # some filers say that they have found no material impact, so the entry must not say so
        assert "material" not in x.title and "a material" not in x.summary


def test_sec_warns_when_only_amended_filings_come_back():
    c, out = parse("sec_edgar", [(FIX / "sec_edgar/search.json").read_bytes()])
    assert out and all(x.signals["amended"] for x in out)
    assert c.warnings == ["the search returned amended filings only; the originals are missing"]


def test_sec_filings_about_one_incident_reach_each_other():
    _, out = sec_filings(YEAR_END)
    reach = {(x.victims[0]["name"], x.date_disclosed.isoformat()): x.match_window_days for x in out}
    assert reach["Alphabet Inc. (Google)", "2026-12-29"] == 7  # nothing else to join
    assert reach["Wytec International Inc", "2025-08-29"] == 158  # amended five months later
    assert reach["Data I/O Corp", "2025-09-10"] == 20  # an update, but not filed as amended
    assert reach["Park Dental Partners, Inc.", "2026-10-13"] == 42
    assert all(x.match_window_days == 400 for x in out if x.signals["amended"])


def test_sec_skips_without_contact_user_agent():
    from collectors.base import SkipSource

    c = make("sec_edgar")
    with pytest.raises(SkipSource):
        c.fetch(None)


def test_sec_company_name_cleanup():
    from collectors.sec_edgar import company_name

    assert company_name("BANK OF AMERICA CORP /DE/  (BAC)  (CIK 0000070858)") == "Bank of America Corp"
    assert company_name("DATA I/O CORP  (DAIO)  (CIK 0000351998)") == "Data I/O Corp"
    assert company_name("LEE ENTERPRISES, Inc  (LEE)  (CIK 0000058361)") == "Lee Enterprises, Inc"
    assert company_name("Alphabet Inc.  (GOOG, GOOGL, GOOGM, GOOGN)  (CIK 0001652044)") == "Alphabet Inc."


def test_hhs_keeps_only_million_plus():
    c, out = parse("hhs_ocr")
    assert c.items_seen == 6 and len(out) == 3
    assert all(x.victims[0]["sector"] == "healthcare" for x in out)


def test_hhs_rejects_html_instead_of_csv():
    with pytest.raises(FormatMismatch):
        parse("hhs_ocr", b"<html><body>error</body></html>")


def test_maine_synthetic_threshold_and_bad_link():
    _, out = parse("maine_ag")
    assert [x.victims[0]["name"] for x in out] == ["Example Mutual Insurance Co"]
    assert out[0].records_affected == 2_450_000


def test_oaic_returns_nothing():
    _, out = parse("oaic_ndb")
    assert out == []


def test_vcdb_is_corroboration_only():
    _, out = parse("vcdb")
    assert out and all(x.role == "corroboration" and x.status == "alleged" for x in out)
    assert all(x.records_affected >= 1_000_000 for x in out)


def test_vcdb_links_use_the_file_name_not_the_shared_incident_id():
    shared = "E4DA3B7F-BBCE-2345-D777-2B0674A318D5"
    _, sample = parse("vcdb")
    year = sample[0].date_disclosed.year

    def record(master, victim):
        return {
            "incident_id": shared,
            "plus": {"master_id": master, "analysis_status": "Validated"},
            "victim": {"victim_id": victim, "country": ["US"]},
            "attribute": {"confidentiality": {"data_total": 2_000_000}},
            "timeline": {"incident": {"year": year, "month": 3}},
        }

    _, out = parse(
        "vcdb",
        [
            record("03C65528-E57E-44DD-988F-B8D7458209E5", "Vietnam Airlines"),
            record("F6EC1EFD-0012-4135-BCB8-107B96A01C3F", "Cox Enterprises"),
        ],
    )
    urls = sorted(x.url for x in out)
    assert urls == [
        "https://github.com/vz-risk/VCDB/blob/master/data/json/validated/03C65528-E57E-44DD-988F-B8D7458209E5.json",
        "https://github.com/vz-risk/VCDB/blob/master/data/json/validated/F6EC1EFD-0012-4135-BCB8-107B96A01C3F.json",
    ]


def test_ransomware_live_never_links_leak_site():
    _, out = parse("ransomware_live")
    assert len(out) == 1
    x = out[0]
    assert x.status == "alleged" and x.kind == "leak-site-tracker"
    assert "onion" not in x.url and x.url.startswith("https://www.ransomware.live/")


def test_news_synthetic_signals():
    _, out = parse("bleepingcomputer", (FIX / "news_synthetic/feed0.xml").read_bytes())
    by_url = {x.url: x for x in out}
    hosp = by_url["https://news.example.org/2026/12/example-health-ransomware"]
    assert hosp.victims[0]["name"] == "Example Health Systems"
    assert hosp.signals["outage"] and "ransomware" in hosp.incident_types
    tel = by_url["https://news.example.org/2026/12/sample-telecom-breach"]
    assert tel.records_affected == 12_500_000
    sc = by_url["https://news.example.org/2026/12/npm-supply-chain"]
    assert "supply-chain" in sc.incident_types and sc.cves == ["CVE-2026-33333"]
    # people, evergreen articles and onion links never come through
    assert (
        "https://news.example.org/2026/12/person" not in by_url
        or not by_url["https://news.example.org/2026/12/person"].victims
    )
    assert not any("onion" in u for u in by_url)
    assert all(x.status == "alleged" for x in out)


@pytest.mark.parametrize(
    ("headline", "victim"),
    [
        ("Luxury watchmaker OMEGA discloses data breach impacting customers", "OMEGA"),
        ("US Justice Department confirms cyberattack amid AI hacking wave", "US Justice Department"),
        ("Hostelworld data breach exposes guest bookings, contact details", "Hostelworld"),
        ("Ransomware attack disrupts Example County Council services", "Example County Council"),
        ("Jane Smith says hackers stole her data", None),
        ("Switzerland cyberattack hits rail operator", None),
        ("How to choose a password manager", None),
        # names the first version missed
        ("Coles launches investigation into cyber incident", "Coles"),
        ("Aldi Australia confirms security incident", "Aldi Australia"),
        ("Home Affairs department takes forms offline over cyber attack", "Home Affairs"),
        ('Home Affairs "non-core online services" hit by cyber attack', "Home Affairs"),
        ("Australia\u2019s Department of Home Affairs hit by cyber attack", "Department of Home Affairs"),
        ("nib hit by cyber breach", "nib"),
        ("AMP Bank home loan customers caught in data breach", "AMP Bank"),
        ("Stolen Woolworths data left on open server for days", "Woolworths"),
        ("Ivanti shuts down ITSM cloud services after AI-driven cyberattack", "Ivanti"),
        ("Quest Diagnostics breach exposes health data of 2.45 million patients", "Quest Diagnostics"),
        # still not organisations
        ("Side-channel attack recovers keys", None),
        ("Jordan Smith confirms data breach", None),
        ("Western Australia hit by cyber attack", None),
        ("New Zealand hit by cyberattack", None),
        ("US Government Agencies Hit by AI-Driven Attacks", None),
        ("iPhone data breach explained", None),
    ],
)
def test_victim_from_headline(headline, victim):
    from collectors.signals import victim_from_headline

    assert victim_from_headline(headline) == victim


def test_headline_naming_two_organisations_gives_both():
    from collectors.signals import victims_from_headline

    assert victims_from_headline("Kmart and Aldi Australia disclose cyberattacks") == [
        "Kmart",
        "Aldi Australia",
    ]
    assert victims_from_headline("Marks & Spencer confirms data breach") == ["Marks & Spencer"]
    assert victims_from_headline("Marks & Spencer say hackers stole data") == ["Marks & Spencer"]
    # an unrecognised name is dropped, not glued to its neighbour
    assert victims_from_headline("Jordan Smith and Example Bank disclose cyberattacks") == ["Example Bank"]


def test_outlet_without_reuse_rights_keeps_no_headline():
    _, out = parse("itnews", (FIX / "itnews/feed0.xml").read_bytes())
    assert not CONFIGS["itnews"].store_headline
    assert len(out) == 3  # the item that is not about an incident is dropped
    for c in out:
        assert c.source_title == "iTnews report (17 December 2026)"
        assert c.signals["headline"] == "" and not c.article
        assert "takes forms offline" not in f"{c.title} {c.summary}"
    grocer = out[0]
    assert grocer.signals["disclosed"] and grocer.signals["region"] == "AU"
    assert [v["name"] for v in out[1].victims] == ["Samplemart", "Example Stores Australia"]


def test_origin_of_a_report():
    from collectors.signals import ATTACKER, NOT_STATED, STATEMENT, origin_of

    def origin(text, outlet="iTnews"):
        return origin_of(text, outlet)

    assert origin("Coles told the ASX it is investigating") == STATEMENT
    assert origin("Aldi Australia confirms security incident after hackers claim theft") == STATEMENT
    assert origin("Kmart and Aldi Australia disclose cyberattacks") == STATEMENT
    assert origin("ShinyHunters claims to hold 5 million Acme records") == ATTACKER
    assert origin("Acme data stolen, according to BleepingComputer.") == "BleepingComputer"
    assert origin("Acme data stolen, according to BleepingComputer.", "BleepingComputer") == NOT_STATED
    assert origin("Acme cyberattack: what we know") == NOT_STATED


def test_records_estimate():
    from collectors.signals import records_estimate

    assert records_estimate("breach affects 1.2 billion records") == 1_200_000_000
    assert records_estimate("4,5 million people") is not None
    assert records_estimate("nothing here") is None


@pytest.mark.parametrize(
    "text,nation",
    [
        ("Ghost actors, located in China, conduct these widespread attacks to obtain financial gain.", None),
        (
            "Affiliates advertise LummaC2 on Russian-language forums; actors steal data.",
            None,
        ),
        ("Chinese companies sell products used by many actors.", None),
        ("PRC state-sponsored cyber actors compromised telecommunications providers.", "China"),
        ("Iranian government-affiliated cyber actors targeted PLCs.", "Iran"),
        ("Russian General Staff Main Intelligence Directorate (GRU) unit 26165", "Russia"),
        ("cyber actors sponsored by the Russian government", "Russia"),
        ("China-nexus actors operate covert networks", "China"),
        ("North Korean state-sponsored actors stole cryptocurrency", "North Korea"),
    ],
)
def test_body_attribution_needs_nation_and_state_wording_together(text, nation):
    assert sig.nation_of(text, strict=True) == nation


def test_stopransomware_advisories_never_get_a_state_attribution():
    c = make("cisa_advisories")
    cand = c.candidate_from_item(
        {
            "title": "#StopRansomware: Ghost (Cring) Ransomware",
            "link": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-050a",
            "date": "2025-02-19",
            "text": "Ghost actors, located in China, exploit flaws. PRC state-sponsored groups too.",
        }
    )
    assert cand is not None
    assert cand.signals["nation_state"] is None
    assert all("state-sponsored" not in a["name"] for a in cand.threat_actors)
    assert cand.incident_types[0] == "ransomware"


@pytest.mark.parametrize(
    "headline,nation",
    [
        ("China-Based Artificial Intelligence Companies Conducting Distillation Campaigns", None),
        ("North Korean IT workers infiltrate companies", None),
        ("Iranian Cyber Targeting of Dissidents, Activists, and Journalists", "Iran"),
        ("China-linked malicious actors called out by UK and partners", "China"),
        ("Russian GRU Targeting Western Logistics Entities", "Russia"),
        ("Improve router hygiene to protect against Russian state cyber threats", "Russia"),
        ("Chinese hackers breach US telecoms", "China"),
    ],
)
def test_headline_attribution_needs_the_state_word_next_to_the_nation(headline, nation):
    assert sig.nation_of(headline) == nation


def test_government_awareness_is_not_state_sponsorship():
    text = "Likely with Chinese government awareness, the companies ran distillation campaigns."
    assert sig.nation_of(text, strict=True) is None


def test_executive_summary_pages_get_the_advisory_title():
    c = make("ncsc_uk")
    cand = c.candidate_from_item(
        {
            "title": "Executive Summary: Defending against China-nexus covert networks",
            "link": "https://www.ncsc.gov.uk/news/executive-summary-defending",
            "date": "2025-04-23",
            "text": "China-nexus actors compromise devices.",
        }
    )
    assert cand is not None and cand.title == "Defending against China-nexus covert networks"

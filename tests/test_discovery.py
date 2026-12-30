"""Discovery: reading feeds back to the last run, searching GDELT, and losing nothing on the way."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from conftest import CONFIGS, NOW, make
from test_collectors import PAYLOADS

from collectors import gdelt, languages
from collectors import signals as sig
from collectors.base import SourceError
from collectors.news_rss import official_link
from pipeline import store

NEWS = sorted(n for n, c in CONFIGS.items() if c.parser == "collectors.news_rss" and c.enabled)


class Answer:
    def __init__(self, content: bytes):
        self.content = content


class Site:
    """Stands in for the fetcher: answers from a list and records what was asked."""

    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def get(self, url, params=None, **kw):
        self.asked.append((url, params))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return Answer(answer)


def feed(*hours_ago: float, start=0) -> bytes:
    items = "".join(
        f"<item><title>Example Foods suffers data breach</title>"
        f"<link>https://n.example.org/{start + n}</link>"
        f"<pubDate>{NOW - timedelta(hours=h):%a, %d %b %Y %H:%M:%S} +0000</pubDate></item>"
        for n, h in enumerate(hours_ago)
    )
    return f"<rss version='2.0'><channel><title>t</title>{items}</channel></rss>".encode()


def paged(last_ok_hours: float | None):
    ok = {"databreaches_net": NOW - timedelta(hours=last_ok_hours)} if last_ok_hours else {}
    return make("databreaches_net", context={"last_ok": ok})


# --------------------------------------------------------------------------- feeds


def test_older_pages_are_read_until_the_last_run_is_reached():
    c = paged(26)
    site = Site(feed(1, 10), feed(12, 20, start=2), feed(22, 40, start=4), feed(50, start=6))
    out = c.parse(c.fetch(site))
    assert [u for u, _ in site.asked] == [
        "https://databreaches.net/feed/",
        "https://databreaches.net/feed/?paged=2",
        "https://databreaches.net/feed/?paged=3",
    ]
    assert len(out) == 6 and c.warnings == []


def test_a_feed_that_reaches_the_last_run_is_read_once():
    c = paged(26)
    site = Site(feed(1, 30))
    c.parse(c.fetch(site))
    assert len(site.asked) == 1


def test_a_feed_that_cannot_reach_the_last_run_says_so():
    c = make("the_record", context={"last_ok": {"the_record": NOW - timedelta(hours=27)}})
    c.parse(c.fetch(Site(feed(1, 8))))
    assert c.warnings == ["the feed starts 19 h after the last successful run"]


def test_a_failing_older_page_keeps_the_first():
    c = paged(48)
    out = c.parse(c.fetch(Site(feed(1, 10), SourceError("HTTP 404"))))
    assert len(out) == 2
    assert any("older page 2" in w for w in c.warnings)


@pytest.mark.parametrize("name", NEWS)
def test_every_item_read_is_accounted_for(name):
    """No report disappears: it is a candidate, or it is counted with a reason."""
    payload = PAYLOADS[name]()
    assert payload is not None, f"{name} is enabled and has no fixture"
    c = make(name)
    out = c.parse(payload)
    assert len(out) + sum(c.skipped.values()) == c.items_seen
    for row in c.rejected:
        assert row["reason"] and row["url"] and row["stage"] == "extraction"


# --------------------------------------------------------------------------- GDELT


def article(n: int, when: datetime, title="Example Bank detects cyber incident") -> dict:
    return {
        "url": f"https://news.example.org/{n}",
        "title": f"{title} {n}",
        "seendate": f"{when:%Y%m%dT%H%M%SZ}",
        "domain": "news.example.org",
    }


def page(*articles) -> bytes:
    return json.dumps({"articles": list(articles)}).encode()


def full_page(newest: datetime, hours: float) -> bytes:
    step = timedelta(hours=hours) / gdelt.PAGE
    return page(*(article(n, newest - step * (n + 1)) for n in range(gdelt.PAGE)))


def asked(site, key: str) -> list[str]:
    return [params[key] for _, params in site.asked]


def test_a_full_answer_is_continued_after_every_search_has_had_its_turn():
    c = make("gdelt", context={"last_ok": {"gdelt": NOW - timedelta(hours=10)}})
    site = Site(full_page(NOW, 7), page(), b"", page(article(1, NOW - timedelta(hours=9))))
    assert len(c.fetch(site)) == gdelt.PAGE + 1 and c.warnings == []
    queries = asked(site, "query")
    assert queries == [*gdelt.QUERIES.values(), queries[0]]
    ends = asked(site, "enddatetime")
    assert ends[:3] == [f"{NOW:%Y%m%d%H%M%S}"] * 3 and ends[3] == f"{NOW - timedelta(hours=7):%Y%m%d%H%M%S}"


@pytest.mark.parametrize(("last_ok_hours", "searched_hours"), [(24, 48), (60, 62), (500, 96), (None, 48)])
def test_the_search_covers_two_nights_or_back_to_the_last_run(last_ok_hours, searched_hours):
    ok = {"gdelt": NOW - timedelta(hours=last_ok_hours)} if last_ok_hours else {}
    site = Site(page(), page(), page())
    make("gdelt", context={"last_ok": ok}).fetch(site)
    assert set(asked(site, "startdatetime")) == {f"{NOW - timedelta(hours=searched_hours):%Y%m%d%H%M%S}"}


def test_when_time_runs_out_each_search_left_says_so(monkeypatch):
    clock = iter([0, 1, gdelt.MAX_SECONDS + 1, gdelt.MAX_SECONDS + 2])
    monkeypatch.setattr(gdelt.time, "monotonic", lambda: next(clock))
    c = make("gdelt")
    assert len(c.fetch(Site(page(article(1, NOW - timedelta(hours=1)))))) == 1
    assert len(c.warnings) == 2 and all(w.endswith("not run") for w in c.warnings)


def test_a_search_cut_short_by_the_budget_says_so():
    c = make("gdelt", context={"last_ok": {"gdelt": NOW - timedelta(hours=90)}})
    pages = [full_page(NOW - timedelta(hours=n), 1) for n in range(gdelt.MAX_REQUESTS)]
    site = Site(*pages)
    c.fetch(site)
    assert len(site.asked) == gdelt.MAX_REQUESTS
    assert len(c.warnings) == len(gdelt.QUERIES) and all("stopped early" in w for w in c.warnings)


def test_one_refused_search_does_not_lose_the_others():
    c = make("gdelt")
    site = Site(SourceError("HTTP 429"), page(article(1, NOW - timedelta(hours=1))), page())
    assert len(c.fetch(site)) == 1
    assert c.warnings == ["search 'incidents' failed: HTTP 429"]


def test_the_source_fails_when_every_search_is_refused():
    with pytest.raises(SourceError):
        make("gdelt").fetch(Site(*[SourceError("HTTP 429")] * 3))


def test_search_results_are_leads_without_headlines_and_trackers_are_left_out():
    c = make("gdelt", context={"tracker_sites": {"ransomlook.io"}})
    out = c.parse(PAYLOADS["gdelt"]())
    assert [x.victims[0]["name"] for x in out] == ["Example Bank", "Ejemplo Moda España"]
    assert all(x.signals["lead_only"] and not x.signals["headline"] for x in out)
    assert not any("detects" in x.source_title + x.title + x.summary for x in out)
    assert c.skipped["a tracker's page"] == 1 and c.skipped["repeats another search result"] == 1
    assert len(out) + sum(c.skipped.values()) == c.items_seen


def test_odd_answers_do_not_break_the_search():
    c = make("gdelt")
    odd = [
        {},
        {"title": None, "url": "javascript:alert(1)"},
        {"title": "x", "url": "https://a.example", "seendate": "soon"},
    ]
    assert c.parse(odd) == [] and c.skipped["incomplete search result"] == 3
    assert make("gdelt").search(Site(b'["not", "an", "object"]'), "q", NOW, NOW) == []


# --------------------------------------------------------------------------- wording


@pytest.mark.parametrize(
    "headline",
    [
        "Example Ltd confirms unauthorised access to systems",
        "Example Ltd: customer accounts hit by credential stuffing attack",
        "Example Ltd staff tricked in social engineering attack",
        "Example Ltd targeted in supply chain attack",
        "Example Ltd reports network intrusion",
        "Example Ltd discloses account takeover",
        "Example Ltd investigates suspicious activity",
        "Un ciberataque paraliza Ejemplo SA",
        "Vazamento de dados atinge Exemplo SA",
        "Exemple SA victime d'une fuite de données",
        "Hackerangriff auf die Beispiel AG",
        "Attacco informatico alla Esempio SpA",
        "Datalek bij Voorbeeld BV",
        "サンプル社に不正アクセス",
        "예시은행 해킹 사고",
        "範例公司遭駭客攻擊",
        "Кибератака на компанию Пример",
        "هجوم سيبراني على شركة مثال",
        "उदाहरण बैंक पर साइबर हमला",
    ],
)
def test_incident_wording_is_recognised(headline):
    assert sig.INCIDENT.search(headline)


@pytest.mark.parametrize(
    "headline",
    [
        "Example Ltd opens a new office",
        "Example Ltd merchant app hit by technical glitch",
        "Neue Version der Bürosoftware erschienen",
        "Cómo elegir un gestor de contraseñas",
        "新しいスマートフォンを発売",
    ],
)
def test_other_news_is_not(headline):
    assert not sig.INCIDENT.search(headline)


@pytest.mark.parametrize(
    ("headline", "name"),
    [
        ("Ejemplo Moda España alerta de una brecha de seguridad", "Ejemplo Moda España"),
        ("Exemple Mutuelle victime d’une cyberattaque", "Exemple Mutuelle"),
        ("Cyberangriff auf Beispiel Werke: Kundendaten betroffen", "Beispiel Werke"),
        ("Hackerangriff: Beispielbank verliert Millionen", "Beispielbank"),
        ("Datalek Voorbeeld Cash raakt klanten", "Voorbeeld Cash"),
        ("不正アクセスで個人情報が流出 - サンプル商事", "サンプル商事"),
        ("不正アクセスの対策とは - 今すぐできること", None),
        ("Sicherheitsvorfall bei Dienstleister", None),
    ],
)
def test_names_in_other_languages(headline, name):
    assert sig.victim_from_headline(headline) == name
    assert languages.is_incident(headline)


@pytest.mark.parametrize(
    "headline",
    [
        "Jane Smith hacked",
        "Priya Example says her account was hacked",
        "Maria Muster Opfer von Hackerangriff",
        "Zebedee Quill hit by hackers",  # a rare given name, and nothing that points to a company
    ],
)
def test_people_are_never_named(headline):
    assert sig.victim_from_headline(headline) is None


@pytest.mark.parametrize(
    ("name", "headline", "country"),
    [
        ("Golf Australia", "", "AU"),
        ("Example AG", "German maker Example AG hit by cyberattack", "DE"),
        ("Fnac España", "", "ES"),
        ("Example Bank", "Example Bank hit as attacks on Indian and Pakistani lenders grow", None),
        ("Example", "Example confirms breach", None),
        ("University of Queensland", "", "AU"),
    ],
)
def test_country_hint(name, headline, country):
    assert sig.country_of(name, headline) == country


def test_an_outlets_own_country_is_not_given_to_the_organisation():
    item = (
        "<rss version='2.0'><channel><title>t</title><item>"
        "<title>Example Search says hacker stole code</title>"
        "<link>https://www.itnews.com.au/news/1</link>"
        "<pubDate>Wed, 16 Dec 2026 09:00:00 +1100</pubDate>"
        "<description>A security breach was found.</description></item></channel></rss>"
    )
    for c in make("itnews").parse(item.encode()):
        assert c.signals["country"] is None and c.victims[0]["country_iso2"] is None


@pytest.mark.parametrize(
    ("headline", "name"),
    [
        ("Hackers Breach Example Testing Environment and Steal Code", "Example"),
        ("Unbefugter Zugriff auf Beispiel-Sandboxes: API-Schlüssel in Gefahr", "Beispiel"),
    ],
)
def test_the_name_stops_before_the_system_that_was_breached(headline, name):
    assert sig.victim_from_headline(headline) == name


def test_a_link_to_the_organisation_or_a_regulator_is_offered_as_a_starting_point():
    item = (
        "<rss version='2.0'><channel><title>t</title><item><title>Example Foods confirms data breach</title>"
        "<link>https://therecord.media/example-foods</link><pubDate>Wed, 16 Dec 2026 09:00:00 +0000</pubDate>"
        '<description>&lt;a href="https://www.cisa.gov/kev"&gt;KEV&lt;/a&gt; '
        '&lt;a href="https://therecord.media/other"&gt;more&lt;/a&gt; '
        '&lt;a href="https://www.examplefoods.com/notice"&gt;notice&lt;/a&gt;</description></item></channel></rss>'
    )
    (c,) = make("the_record").parse(item.encode())
    assert c.signals["official_url"] == "https://www.examplefoods.com/notice"
    assert datetime(2026, 12, 16, tzinfo=UTC).date() == c.date_disclosed


@pytest.mark.parametrize(
    ("headline", "names"),
    [
        ("Beispiellose Welle von Cyberangriffen trifft Frankreich", []),
        ("Neue Welle von Cyberangriffen in Frankreich", []),
        ("Un ciberataque en Japón habría expuesto información de ciudadanos", []),
        ("Google revela que sufrió un ciberataque en Navidad", ["Google"]),
        ("Cyberattack targets Hamburg hacker conference", []),
        ("Cyberattack hits Hamburg", ["Hamburg"]),
        # an advert for clients names the law firm, which was not breached; this one was
        (
            "Example Tax Data Breach Investigation: Smith Jones LLP Probes Class Action Claims",
            ["Example Tax"],
        ),
        ("Smith Jones LLP confirms data breach", ["Smith Jones LLP"]),
        ("Golf Australia confirms data breach", ["Golf Australia"]),
        ("Ciberataque al Gobierno de Chile", ["Gobierno de Chile"]),
    ],
)
def test_common_words_and_adverts_are_not_taken_for_victims(headline, names):
    assert sig.victims_from_headline(headline) == names


@pytest.mark.parametrize(
    ("headline", "names"),
    [
        # who was attacked, not who looks into it
        ("Example Corp and FBI investigate cyberattack", ["Example Corp"]),
        ("Example Corp and FBI investigating cyberattack", ["Example Corp"]),
        ("Example Corp, FBI Investigate Cyberattack", ["Example Corp"]),
        ("FBI investigates cyberattack on Example Health", ["Example Health"]),
        ("FBI and CISA investigate breach at Example Bank", ["Example Bank"]),
        ("FBI and CISA say hackers breached Example Telecom", ["Example Telecom"]),
        ("FBI, CISA investigate breach of telecom networks", []),
        ("Police investigate cyberattack on Example School", ["Example School"]),
        ("NSW Police investigating data breach at Example Clinic", ["Example Clinic"]),
        ("OAIC launches investigation into Example Bank data breach", ["Example Bank"]),
        ("Attorney General investigates Example Health breach", ["Example Health"]),
        ("CISA confirms ExampleVPN flaw now exploited in attacks", []),
        # they are attacked too
        ("FBI confirms cyberattack", ["FBI"]),
        ("FBI hit by data breach", ["FBI"]),
        ("FBI investigating suspicious activity on its own network after breach", ["FBI"]),
        ("CISA Confirms Security Incident Affecting Its Example Tool", ["CISA"]),
        ("NSW Police takes online services offline following suspected data breach", ["NSW Police"]),
        # an organisation looking into its own incident is still the victim
        ("Example Health Group Investigates Cyberattack", ["Example Health Group"]),
        ("City of Example investigating claimed cyberattack", ["City of Example"]),
        ("Marks & Spencer say hackers stole data", ["Marks & Spencer"]),
    ],
)
def test_an_investigator_is_not_taken_for_the_victim(headline, names):
    assert sig.victims_from_headline(headline) == names


@pytest.mark.parametrize(
    "headline",
    [
        "Police Warn AI-Assisted Hackers Broke Into Finance Software, Stole Company Accounts",
        "Hackers Breach Cloud Services",
        "Cyberattack Hits Hospital Systems",
        "Cyberattack on Energy Company",
        "Health Insurance Provider Hacked",
        "Hospital hit by cyberattack",
        "Company confirms data breach",
        "Cyberattack on Monday knocks out phones",
        "Example Wiper Targets Israeli Security Ecosystem",
        "' hacked",  # nothing is left once the punctuation is gone
    ],
)
def test_a_description_is_not_a_name(headline):
    assert sig.victims_from_headline(headline) == []


@pytest.mark.parametrize(
    "name",
    [
        # bodies in the ledger's own sources whose names are made of common words
        "Government Digital Service",
        "Indian Health Service",
        "University Health System",
        "Cloud Software Group",
        "Network Solutions",
        "Monday.com",
        "US Justice Department",
        "Home Affairs",
    ],
)
def test_real_names_made_of_common_words_are_kept(name):
    assert not sig.names_nobody(name)
    assert sig.victims_from_headline(f"{name} hit by data breach") == [name]


def test_no_victim_in_the_ledger_would_be_refused():
    names = {v["name"] for i in store.load_all().values() for v in i["victims"]}
    # two entries describe their victims ("... companies") because the sources name none
    refused = [n for n in names if sig.names_nobody(n) and not n.endswith((" agencies", " companies"))]
    assert len(names) > 200 and refused == []


@pytest.mark.parametrize(
    ("name", "site", "about"),
    [
        ("Leaked.cx", "https://leaked.cx/", "Leaked.cx shut down after a breach."),
        (
            "Example.cx",
            "https://example.cx/",
            "Example.cx, a forum and marketplace for music, shut.",
        ),
        (
            "Example.cx",
            "https://example.cx/",
            "Example.cx is the biggest closed forum for stolen cards.",
        ),
    ],
)
def test_a_site_that_trades_in_leaks_is_never_linked(name, site, about):
    entry = {"summary": f'<p>{about} <a href="{site}">site</a></p>'}
    assert official_link(entry, [name], "https://news.example.org/1") is None


def test_an_ordinary_victims_site_is_still_linked_when_a_forum_sells_its_data():
    entry = {
        "summary": '<a href="https://www.examplegrocer.com/notice">Example Grocer</a>, a market leader, '
        "said that its data was offered on a hacking forum."
    }
    link = official_link(entry, ["Example Grocer"], "https://news.example.org/1")
    assert link == "https://www.examplegrocer.com/notice"

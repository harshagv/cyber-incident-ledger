"""Reputable security news (RSS) -> discovery and corroboration (Tier 3).

Rules from the README:

* We keep the headline, the link and facts we derive (victim organisation,
  incident type, a record count). Article text is read in memory for those
  signals and then thrown away. Summaries are generated from templates.
* A news item alone never makes a `confirmed` entry. News items attach to
  existing entries as corroboration; an entry is created from news only when
  at least two different outlets report the same incident and it meets a
  criterion (see pipeline/run.py), and it stays `alleged`.
"""

from __future__ import annotations

import feedparser

from . import signals as sig
from .base import (
    Candidate,
    Collector,
    FormatMismatch,
    check_format,
    clean_text,
    extract_cves,
    human_date,
    parse_date,
    safe_url,
)


def describe(victim: str | None, types: list[str], records: int | None, outage: bool) -> str:
    who = victim or "an unnamed organisation"
    if "ransomware" in types and outage:
        return f"a ransomware attack that disrupted services at {who}"
    if "ransomware" in types:
        return f"a ransomware attack on {who}"
    if "wiper" in types:
        return f"a destructive attack on {who}"
    if "supply-chain" in types:
        return f"a supply-chain compromise involving {who}"
    if records:
        return f"a data breach at {who} said to affect about {records:,} people or records"
    if "data-breach" in types:
        return f"a data breach at {who}"
    if outage:
        return f"a cyberattack that disrupted services at {who}"
    return f"a security incident involving {who}"


def title_phrase(types: list[str]) -> str:
    for t, phrase in (
        ("ransomware", "ransomware attack"),
        ("wiper", "destructive attack"),
        ("supply-chain", "supply-chain compromise"),
        ("data-breach", "data breach"),
    ):
        if t in types:
            return phrase
    return "cyberattack"


class SourceCollector(Collector):
    def parse(self, payload: bytes) -> list[Candidate]:
        check_format(payload, "rss")
        feed = feedparser.parse(payload, sanitize_html=True, resolve_relative_uris=False)
        if feed.bozo and not feed.entries:
            raise FormatMismatch(f"unparseable feed: {type(feed.bozo_exception).__name__}")
        self.items_seen = len(feed.entries)
        outlet = self.config.title
        out = []
        for e in feed.entries:
            headline = clean_text(e.get("title"), 200)
            url = safe_url(e.get("link"))
            when = parse_date(e.get("published_parsed") or e.get("updated_parsed") or e.get("published"))
            if not headline or not url or not self.in_window(when):
                continue
            body = clean_text(e.get("summary") or e.get("description") or "", 4000)
            text = f"{headline}. {body}"
            cves = extract_cves(text)
            records = sig.records_estimate(text)
            outage = bool(sig.OUTAGE.search(text))
            nation = sig.nation_of(headline)
            types = sig.incident_types(text, nation=nation)
            victim = sig.victim_from_headline(headline)
            sectors = sig.sectors_in(text)
            signal = (
                bool(cves)
                or bool(records and records >= 1_000_000)
                or "supply-chain" in types
                or ({"ransomware", "wiper"} & set(types) and outage)
            )
            exploited = bool(sig.EXPLOITED.search(headline))
            if not (signal or victim or exploited):
                continue
            what = describe(victim, types, records, outage)
            out.append(
                Candidate(
                    source=self.config.name,
                    tier=3,
                    kind="news",
                    url=url,
                    source_title=f"{outlet}: {headline}",
                    title=clean_text(f"{victim} {title_phrase(types)}" if victim else headline, 140),
                    date_disclosed=when,
                    summary=f"{outlet} reported on {human_date(when)} {what}. "
                    f"Not yet confirmed by an authoritative source.",
                    victims=[
                        {"name": victim, "sector": sectors[0] if sectors else "other", "country_iso2": None}
                    ]
                    if victim
                    else [],
                    incident_types=types,
                    cves=cves[:20],
                    records_affected=records,
                    status="alleged",
                    role="discovery" if (signal or victim) else "corroboration",
                    signals={
                        "outlet": outlet,
                        "records_claimed": records,
                        "outage": outage,
                        "sectors": sectors,
                        "nation_state": nation,
                        "match_text": text,
                        "headline": headline,
                    },
                    key=f"news:{url}",
                )
            )
        return out
